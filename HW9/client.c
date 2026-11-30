#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sys/stat.h>

#define BUF_SIZE 4096

int sockfd;
char username_global[64];
char password_global[128];

// framed send/recv same as server 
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
    if (len == 0 || len > 10*1024*1024) return -1;
    unsigned char *buf = malloc(len+1);
    if (!buf) return -1;
    r = recv(sock, buf, len, MSG_WAITALL);
    if (r <= 0) { free(buf); return -1; }
    *out = buf;
    *out_len = len;
    return 0;
}

// derive key 
int derive_key(const char *password, const char *salt, unsigned char *key /*32 bytes*/) {
    const EVP_MD *md = EVP_sha256();
    if (!PKCS5_PBKDF2_HMAC(password, strlen(password),
                           (unsigned char*)salt, strlen(salt),
                           10000, md, 32, key)) return -1;
    return 0;
}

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
        // cleanup allocated
    }
    return ret;
}

// decrypt incoming message: expects payload format "MSG|sender|<16-byte iv><ciphertext>" 
void handle_incoming(unsigned char *payload, uint32_t plen) {
    if (plen < 5) return;
    if (strncmp((char*)payload, "MSG|", 4) == 0) {
        char *p = (char*)payload + 4;
        char *sep = strchr(p, '|');
        if (!sep) return;
        char sender[64]; memset(sender,0,sizeof(sender));
        int slen = sep - p;
        if (slen >= (int)sizeof(sender)) slen = sizeof(sender)-1;
        memcpy(sender, p, slen);
        unsigned char *enc = (unsigned char*)sep + 1;
        int enc_len = plen - (enc - payload);
        if (enc_len <= 16) return;
        unsigned char iv[16]; memcpy(iv, enc, 16);
        unsigned char *ciphertext = enc + 16;
        int cipher_len = enc_len - 16;
        // derive key for recipient (this client) using our password and username
        unsigned char key[32];
        derive_key(password_global, username_global, key);
        // decrypt
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        unsigned char *out = malloc(cipher_len + 16);
        int len, total = 0;
        if (1 == EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) {
            if (1 == EVP_DecryptUpdate(ctx, out, &len, ciphertext, cipher_len)) {
                total = len;
                if (1 == EVP_DecryptFinal_ex(ctx, out + len, &len)) {
                    total += len;
                    out[total] = 0;
                    printf("\n[%s]: %s\n> ", sender, (char*)out);
                }
            }
        }
        free(out);
        EVP_CIPHER_CTX_free(ctx);
    } else {
        // server control messages
        payload[plen] = 0;
        printf("\n(SERVER) %s\n> ", payload);
    }
}

// thread to receive frames 
void *recv_thread(void *arg) {
    (void)arg;
    while (1) {
        unsigned char *buf = NULL;
        uint32_t len;
        if (recv_frame(sockfd, &buf, &len) < 0) {
            printf("\nDisconnected from server.\n");
            exit(0);
        }
        handle_incoming(buf, len);
        free(buf);
    }
    return NULL;
}

// send plaintext message: client encrypts plaintext with its password-derived key, sends as frame "ENCMSG|username|<iv><ciphertext>" 
int send_encrypted_message(const unsigned char *plaintext, int plaintext_len) {
    unsigned char key[32];
    derive_key(password_global, username_global, key);
    unsigned char *iv = NULL, *cipher = NULL;
    int cipher_len = 0;
    if (aes_encrypt((unsigned char*)plaintext, plaintext_len, key, &iv, &cipher, &cipher_len) != 0) {
        return -1;
    }
    // build payload
    size_t header_len = strlen("ENCMSG|") + strlen(username_global) + 1;
    uint32_t total = header_len + 16 + cipher_len;
    unsigned char *frame = malloc(total);
    unsigned char *p = frame;
    sprintf((char*)p, "ENCMSG|%s|", username_global);
    p += header_len;
    memcpy(p, iv, 16); p += 16;
    memcpy(p, cipher, cipher_len);
    int r = send_frame(sockfd, frame, total);
    free(frame); free(iv); free(cipher);
    return r;
}

// helper: send file command - read file, send as one big encrypted payload 
int send_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen"); return -1; }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size <= 0) { fclose(f); return -1; }
    unsigned char *buf = malloc(size);
    fread(buf, 1, size, f);
    fclose(f);
    // build inner plaintext: "FILE|filename|<raw bytes>"
    const char *slash = strrchr(path, '/');
    const char *fname = slash ? slash + 1 : path;
    size_t hdr = strlen("FILE|") + strlen(fname) + 1;
    unsigned char *inner = malloc(hdr + size);
    sprintf((char*)inner, "FILE|%s|", fname);
    memcpy(inner + hdr, buf, size);
    int rc = send_encrypted_message(inner, hdr + size);
    free(buf); free(inner);
    return rc;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s IPAddress PortNumber\n", argv[0]);
        exit(EXIT_FAILURE);
    }
    const char *ip = argv[1];
    int port = atoi(argv[2]);

    struct sockaddr_in servaddr;
    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) { perror("socket"); exit(EXIT_FAILURE); }
    servaddr.sin_family = AF_INET;
    servaddr.sin_port = htons(port);
    inet_pton(AF_INET, ip, &servaddr.sin_addr);
    if (connect(sockfd, (struct sockaddr*)&servaddr, sizeof(servaddr)) < 0) { perror("connect"); exit(EXIT_FAILURE); }
    printf("Connected to %s:%d\n", ip, port);

    // Register/Login loop
    while (1) {
        printf("Type R to Register, L to Login: ");
        char c = getchar();
        while (getchar()!='\n');
        if (c == 'R' || c == 'r') {
            char u[64], p[128];
            printf("Choose username: "); fgets(u, sizeof(u), stdin); u[strcspn(u, "\n")] = 0;
            printf("Choose password: "); fgets(p, sizeof(p), stdin); p[strcspn(p, "\n")] = 0;
            char req[256]; snprintf(req, sizeof(req), "REGISTER:%s:%s", u, p);
            send_frame(sockfd, (unsigned char*)req, strlen(req));
            unsigned char *resp = NULL; uint32_t rlen;
            if (recv_frame(sockfd, &resp, &rlen) < 0) { printf("Server error\n"); exit(1); }
            resp[rlen]=0;
            printf("Server: %s\n", resp);
            free(resp);
        } else if (c == 'L' || c == 'l') {
            char u[64], p[128];
            printf("Username: "); fgets(u, sizeof(u), stdin); u[strcspn(u, "\n")] = 0;
            printf("Password: "); fgets(p, sizeof(p), stdin); p[strcspn(p, "\n")] = 0;
            char req[256]; snprintf(req, sizeof(req), "LOGIN:%s:%s", u, p);
            send_frame(sockfd, (unsigned char*)req, strlen(req));
            unsigned char *resp = NULL; uint32_t rlen;
            if (recv_frame(sockfd, &resp, &rlen) < 0) { printf("Server error\n"); exit(1); }
            resp[rlen]=0;
            printf("Server: %s\n", resp);
            if (strncmp((char*)resp, "OK:", 3) == 0) {
                strncpy(username_global, u, sizeof(username_global)-1);
                strncpy(password_global, p, sizeof(password_global)-1);
                free(resp);
                break;
            }
            free(resp);
        }
    }

    // start recv thread
    pthread_t rt;
    pthread_create(&rt, NULL, recv_thread, NULL);

    // input loop
    char line[2048];
    while (1) {
        printf("Type message to chat text (or /sendfile path or /quit to exit): \n> ");
        if (!fgets(line, sizeof(line), stdin)) break;
        line[strcspn(line, "\n")] = 0;
        if (strlen(line) == 0) continue;
        if (strncmp(line, "/sendfile ", 10) == 0) {
            const char *path = line + 10;
            if (access(path, R_OK) != 0) {
                printf("Cannot read file %s\n", path);
                continue;
            }
            if (send_file(path) < 0) {
                printf("Failed to send file\n");
            } else {
                printf("File sent (will be delivered encrypted to others)\n");
            }
        } else if (strcmp(line, "/quit") == 0) {
            close(sockfd);
            exit(0);
        } else {
            // send text
            send_encrypted_message((unsigned char*)line, strlen(line));
        }
    }

    close(sockfd);
    return 0;
}
