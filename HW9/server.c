#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <time.h>
#include <sys/stat.h>

#define MAX_CLIENTS 32
#define BUF_SIZE 4096
#define ACCOUNT_FILE "account.txt"

typedef struct {
    int sock;
    char username[64];
    int logged_in;
    pthread_t thread;
} client_t;

client_t *clients[MAX_CLIENTS];
pthread_mutex_t clients_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t acc_mutex = PTHREAD_MUTEX_INITIALIZER;


int send_all(int sock, const void *buf, size_t len) {
    const char *p = buf;
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t n = send(sock, p, remaining, 0);
        if (n <= 0) return -1;
        p += n;
        remaining -= n;
    }
    return 0;
}


int send_frame(int sock, const unsigned char *data, uint32_t len) {
    uint32_t nlen = htonl(len);
    if (send_all(sock, &nlen, 4) < 0) return -1;
    if (send_all(sock, data, len) < 0) return -1;
    return 0;
}

int recv_frame(int sock, unsigned char **out, uint32_t *out_len) {
    uint32_t nlen;
    ssize_t r = recv(sock, &nlen, 4, MSG_WAITALL);
    if (r <= 0) return -1;
    uint32_t len = ntohl(nlen);
    if (len == 0 || len > 50*1024*1024) return -1; // 50MB cap
    unsigned char *buf = malloc(len + 1);
    if (!buf) return -1;
    r = recv(sock, buf, len, MSG_WAITALL);
    if (r <= 0) { free(buf); return -1; }
    buf[len] = 0;
    *out = buf;
    *out_len = len;
    return 0;
}

int derive_key(const char *password, const char *salt, unsigned char *key /*32 bytes*/) {
    const EVP_MD *md = EVP_sha256();
    if (!PKCS5_PBKDF2_HMAC(password, strlen(password),
                           (unsigned char*)salt, strlen(salt),
                           10000, md, 32, key)) return -1;
    return 0;
}

// AES decrypt: plaintext allocated by this function (must free) 
int aes_decrypt(unsigned char *ciphertext, int ciphertext_len, unsigned char *key,
                unsigned char *iv, unsigned char **plaintext, int *plaintext_len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len;
    int ret = -1;
    unsigned char *out = malloc(ciphertext_len + 16);
    if (!out) goto end;
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) goto end;
    if (1 != EVP_DecryptUpdate(ctx, out, &len, ciphertext, ciphertext_len)) goto end;
    int total = len;
    if (1 != EVP_DecryptFinal_ex(ctx, out + len, &len)) goto end;
    total += len;
    *plaintext = out;
    *plaintext_len = total;
    ret = 0;
end:
    if (ret != 0) free(out);
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

// AES encrypt: 
int aes_encrypt(unsigned char *plaintext, int plaintext_len, unsigned char *key,
                unsigned char **out_iv, unsigned char **ciphertext, int *ciphertext_len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int ret = -1;
    unsigned char *iv = malloc(16);
    if (!iv) goto end;
    if (1 != RAND_bytes(iv, 16)) goto end;
    unsigned char *out = malloc(plaintext_len + 16);
    if (!out) { free(iv); goto end; }
    int len;
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) goto end;
    if (1 != EVP_EncryptUpdate(ctx, out, &len, plaintext, plaintext_len)) goto end;
    int total = len;
    if (1 != EVP_EncryptFinal_ex(ctx, out + len, &len)) goto end;
    total += len;
    *out_iv = iv;
    *ciphertext = out;
    *ciphertext_len = total;
    ret = 0;
end:
    EVP_CIPHER_CTX_free(ctx);
    if (ret != 0) {
        /* free handled above on failure */
    }
    return ret;
}


void broadcast_plaintext(const char *sender, unsigned char *plaintext, int plaintext_len) {
    pthread_mutex_lock(&clients_mutex);
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        client_t *c = clients[i];
        if (c && c->logged_in && strcmp(c->username, sender) != 0) {
            // read recipient's password from account file
            pthread_mutex_lock(&acc_mutex);
            FILE *f = fopen(ACCOUNT_FILE, "r");
            char line[512];
            char uu[256], pp[256];
            char found_pass[256] = {0};
            if (f) {
                while (fgets(line, sizeof(line), f)) {
                    if (sscanf(line, "%255[^:]:%255s", uu, pp) == 2) {
                        if (strcmp(uu, c->username) == 0) {
                            strncpy(found_pass, pp, sizeof(found_pass)-1);
                            break;
                        }
                    }
                }
                fclose(f);
            }
            pthread_mutex_unlock(&acc_mutex);
            if (found_pass[0] == 0) continue;
            unsigned char key[32];
            if (derive_key(found_pass, c->username, key) != 0) continue;
            unsigned char *iv = NULL, *cipher = NULL;
            int cipher_len = 0;
            if (aes_encrypt(plaintext, plaintext_len, key, &iv, &cipher, &cipher_len) == 0) {
                // prepare payload: "MSG|sender|" + iv(16) + cipher
                char header[128];
                int hlen = snprintf(header, sizeof(header), "MSG|%s|", sender);
                uint32_t total_len = hlen + 16 + cipher_len;
                unsigned char *frame = malloc(total_len);
                if (!frame) { free(iv); free(cipher); continue; }
                unsigned char *p = frame;
                memcpy(p, header, hlen); p += hlen;
                memcpy(p, iv, 16); p += 16;
                memcpy(p, cipher, cipher_len);
                send_frame(c->sock, frame, total_len);
                free(frame);
                free(iv);
                free(cipher);
            }
        }
    }
    pthread_mutex_unlock(&clients_mutex);
}


void *handle_client(void *arg) {
    client_t *cli = (client_t*)arg;
    int sock = cli->sock;
    unsigned char *buf = NULL;
    uint32_t buflen;
    char logged_user[64] = {0};
    char user_pass[128] = {0};

    while (1) {
        if (recv_frame(sock, &buf, &buflen) < 0) break;
        if (buflen < 1) { free(buf); continue; }

        // Unencrypted control commands: REGISTER:username:password  or LOGIN:username:password
        if (strncmp((char*)buf, "REGISTER:", 9) == 0) {
            char u[64], p[128];
            if (sscanf((char*)buf + 9, "%63[^:]:%127s", u, p) == 2) {
                pthread_mutex_lock(&acc_mutex);
                FILE *f = fopen(ACCOUNT_FILE, "a+");
                if (!f) {
                    pthread_mutex_unlock(&acc_mutex);
                    const char *resp = "ERR:Unable to open account store";
                    send_frame(sock, (unsigned char*)resp, strlen(resp));
                    free(buf);
                    continue;
                }
                // check exists
                rewind(f);
                char line[256], uu[128], pp[128];
                int exists = 0;
                while (fgets(line, sizeof(line), f)) {
                    if (sscanf(line, "%127[^:]:%127s", uu, pp) == 2) {
                        if (strcmp(uu, u) == 0) { exists = 1; break; }
                    }
                }
                if (exists) {
                    const char *resp = "ERR:User exists";
                    send_frame(sock, (unsigned char*)resp, strlen(resp));
                } else {
                    fprintf(f, "%s:%s\n", u, p);
                    fflush(f);
                    const char *resp = "OK:Registered";
                    send_frame(sock, (unsigned char*)resp, strlen(resp));
                }
                fclose(f);
                pthread_mutex_unlock(&acc_mutex);
            } else {
                const char *resp = "ERR:Bad REGISTER format";
                send_frame(sock, (unsigned char*)resp, strlen(resp));
            }

        } else if (strncmp((char*)buf, "LOGIN:", 6) == 0) {
            char u[64], p[128];
            if (sscanf((char*)buf + 6, "%63[^:]:%127s", u, p) == 2) {
                pthread_mutex_lock(&acc_mutex);
                FILE *f = fopen(ACCOUNT_FILE, "r");
                int ok = 0;
                char line[256], uu[128], pp[128];
                if (f) {
                    while (fgets(line, sizeof(line), f)) {
                        if (sscanf(line, "%127[^:]:%127s", uu, pp) == 2) {
                            if (strcmp(uu, u) == 0 && strcmp(pp, p) == 0) { ok = 1; break; }
                        }
                    }
                    fclose(f);
                }
                pthread_mutex_unlock(&acc_mutex);
                if (ok) {
                    strncpy(cli->username, u, sizeof(cli->username)-1);
                    cli->logged_in = 1;
                    strncpy(logged_user, u, sizeof(logged_user)-1);
                    strncpy(user_pass, p, sizeof(user_pass)-1);
                    const char *resp = "OK:Logged in";
                    send_frame(sock, (unsigned char*)resp, strlen(resp));
                    printf("User logged in: %s\n", u);
                } else {
                    const char *resp = "ERR:Login failed";
                    send_frame(sock, (unsigned char*)resp, strlen(resp));
                }
            } else {
                const char *resp = "ERR:Bad LOGIN format";
                send_frame(sock, (unsigned char*)resp, strlen(resp));
            }

        } else {
            // Other frames: expect encrypted payload from client.
            // Format: "ENCMSG|<username>|" + IV(16) + ciphertext
            if (strncmp((char*)buf, "ENCMSG|", 7) == 0) {
                // find second '|' after ENCMSG|
                char *p = strchr((char*)buf + 7, '|');
                if (!p) { free(buf); continue; }
                int header_len = p - (char*)buf + 1;
                char sendername[64];
                int hn = sscanf((char*)buf + 7, "%63[^|]|", sendername);
                if (hn != 1) { free(buf); continue; }
                unsigned char *enc = buf + header_len;
                int enc_len = buflen - header_len;
                if (enc_len <= 16) { free(buf); continue; }
                unsigned char iv[16];
                memcpy(iv, enc, 16);
                unsigned char *ciphertext = enc + 16;
                int cipher_len = enc_len - 16;
                // lookup sender password
                pthread_mutex_lock(&acc_mutex);
                FILE *f = fopen(ACCOUNT_FILE, "r");
                char line[512], uu[256], pp[256];
                char found_pass[256] = {0};
                if (f) {
                    while (fgets(line, sizeof(line), f)) {
                        if (sscanf(line, "%255[^:]:%255s", uu, pp) == 2) {
                            if (strcmp(uu, sendername) == 0) {
                                strncpy(found_pass, pp, sizeof(found_pass)-1);
                                break;
                            }
                        }
                    }
                    fclose(f);
                }
                pthread_mutex_unlock(&acc_mutex);
                if (found_pass[0] == 0) { free(buf); continue; }
                unsigned char key[32];
                if (derive_key(found_pass, sendername, key) != 0) { free(buf); continue; }
                unsigned char *plaintext = NULL;
                int plaintext_len = 0;
                if (aes_decrypt(ciphertext, cipher_len, key, iv, &plaintext, &plaintext_len) == 0) {

                    // If payload starts with "FILE|filename|", save file into recv_files/
                    if (plaintext_len >= 5 && memcmp(plaintext, "FILE|", 5) == 0) {
                        unsigned char *start = plaintext + 5;
                        size_t remain = plaintext_len - 5;
                        unsigned char *sep = memchr(start, '|', remain);
                        if (sep) {
                            size_t fname_len = sep - start;
                            if (fname_len > 0 && fname_len < 256) {
                                char fname[256];
                                memcpy(fname, start, fname_len);
                                fname[fname_len] = 0;
                                // sanitize
                                for (size_t i = 0; i < strlen(fname); ++i) {
                                    if (fname[i] == '/' || fname[i] == '\\') fname[i] = '_';
                                }
                                unsigned char *file_data = sep + 1;
                                size_t file_len = plaintext_len - (file_data - (unsigned char*)plaintext);

                                time_t t = time(NULL);
                                char outpath[512];
                                snprintf(outpath, sizeof(outpath), "recv_files/recv_%s_%ld_%s", sendername, (long)t, fname);

                                FILE *outf = fopen(outpath, "wb");
                                if (outf) {
                                    size_t w = fwrite(file_data, 1, file_len, outf);
                                    fclose(outf);
                                    if (w == file_len) {
                                        printf("Saved file from %s as %s (%zu bytes)\n", sendername, outpath, file_len);
                                    } else {
                                        printf("Warning: wrote %zu of %zu bytes for %s -> %s\n", w, file_len, sendername, outpath);
                                    }
                                } else {
                                    perror("fopen save file");
                                }
                            }
                        }
                    }

                    // broadcast to other clients (server re-encrypts per recipient)
                    broadcast_plaintext(sendername, plaintext, plaintext_len);
                    free(plaintext);
                }
            }
        }
        free(buf);
    }

    // cleanup on disconnect
    close(sock);
    pthread_mutex_lock(&clients_mutex);
    for (int i=0;i<MAX_CLIENTS;++i) {
        if (clients[i] == cli) {
            clients[i] = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&clients_mutex);
    if (cli) free(cli);
    pthread_exit(NULL);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s PortNumber\n", argv[0]);
        exit(EXIT_FAILURE);
    }
    int port = atoi(argv[1]);
    int listenfd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenfd < 0) { perror("socket"); exit(EXIT_FAILURE); }
    int opt = 1;
    setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in servaddr;
    servaddr.sin_family = AF_INET;
    servaddr.sin_addr.s_addr = INADDR_ANY;
    servaddr.sin_port = htons(port);
    if (bind(listenfd, (struct sockaddr*)&servaddr, sizeof(servaddr)) < 0) { perror("bind"); exit(EXIT_FAILURE); }
    if (listen(listenfd, 10) < 0) { perror("listen"); exit(EXIT_FAILURE); }
    printf("Server listening on port %d\n", port);

    // create dir to store received files
    struct stat st = {0};
    if (stat("recv_files", &st) == -1) {
        mkdir("recv_files", 0755);
    }

    while (1) {
        struct sockaddr_in cliaddr;
        socklen_t clilen = sizeof(cliaddr);
        int connfd = accept(listenfd, (struct sockaddr*)&cliaddr, &clilen);
        if (connfd < 0) { perror("accept"); continue; }
        client_t *cli = calloc(1, sizeof(client_t));
        if (!cli) { close(connfd); continue; }
        cli->sock = connfd;
        cli->logged_in = 0;
        cli->username[0] = 0;

        pthread_mutex_lock(&clients_mutex);
        int placed = 0;
        for (int i = 0; i < MAX_CLIENTS; ++i) {
            if (!clients[i]) {
                clients[i] = cli;
                placed = 1;
                break;
            }
        }
        pthread_mutex_unlock(&clients_mutex);
        if (!placed) {
            const char *msg = "ERR:Server full";
            send_frame(connfd, (unsigned char*)msg, strlen(msg));
            close(connfd);
            free(cli);
            continue;
        }
        if (pthread_create(&cli->thread, NULL, handle_client, (void*)cli) != 0) {
            perror("pthread_create");
            // cleanup
            pthread_mutex_lock(&clients_mutex);
            for (int i = 0; i < MAX_CLIENTS; ++i) {
                if (clients[i] == cli) { clients[i] = NULL; break; }
            }
            pthread_mutex_unlock(&clients_mutex);
            close(connfd);
            free(cli);
            continue;
        }
    }

    close(listenfd);
    return 0;
}
