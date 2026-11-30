#include "common.h"
#include <sys/wait.h>
#include <sys/select.h>
#include <sys/stat.h>

#define MAX_CLIENTS 10
#define ACCOUNT_FILE "account.txt"

// Cấu trúc để Parent quản lý Child
typedef struct {
    pid_t pid;
    int pipe_c2p[2]; // Child viết, Parent đọc
    int pipe_p2c[2]; // Parent viết, Child đọc
    int active;
} child_proc_t;

child_proc_t children[MAX_CLIENTS];

// Xử lý Zombie process
void sigchld_handler(int s) {
    while(waitpid(-1, NULL, WNOHANG) > 0);
}

// Cấu trúc tin nhắn nội bộ Internal Message qua Pipe
typedef struct {
    char sender[64];
    int len;
    unsigned char *data; // Plaintext (Server decrypted) - dynamically allocated to avoid large stack usage
} internal_msg_t;


void handle_client(int client_sock, int pipe_read, int pipe_write) {
    char my_username[64] = {0};
    char my_password[128] = {0};
    int logged_in = 0;

    while (1) {
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(client_sock, &readfds);
        FD_SET(pipe_read, &readfds);
        int max_fd = (client_sock > pipe_read) ? client_sock : pipe_read;

        if (select(max_fd + 1, &readfds, NULL, NULL, NULL) < 0) break;

        // 1. Nhận từ Client (Socket)
        if (FD_ISSET(client_sock, &readfds)) {
            unsigned char *buf = NULL;
            uint32_t len;
            if (recv_frame(client_sock, &buf, &len) < 0) break; // Disconnect

            // Xử lý LOGIN/REGISTER (Không mã hóa như đề bài cũ nhưng logic fork mới)
            if (strncmp((char*)buf, "REGISTER:", 9) == 0 || strncmp((char*)buf, "LOGIN:", 6) == 0) {
                // Logic xử lý tài khoản đơn giản (đọc file account.txt)
                // Lưu ý: Trong fork, file access an toàn nếu chỉ đọc hoặc append atomic
                // Để ngắn gọn, giả lập logic cũ
                char cmd[10], u[64], p[128];
                sscanf((char*)buf, "%[^:]:%[^:]:%s", cmd, u, p);
                
                FILE *f = fopen(ACCOUNT_FILE, "a+");
                int found = 0;
                char line[256], fu[128], fp[128];
                rewind(f);
                while(fgets(line, sizeof(line), f)) {
                    if (sscanf(line, "%127[^:]:%127s", fu, fp) == 2) {
                        if (strcmp(fu, u) == 0) { found = 1; if(strcmp(cmd,"LOGIN")==0 && strcmp(fp,p)==0) found=2; break; }
                    }
                }
                
                const char *msg = "ERR:Error";
                if (strcmp(cmd, "REGISTER") == 0) {
                    if (found) msg = "ERR:User exists";
                    else { fprintf(f, "%s:%s\n", u, p); msg = "OK:Registered"; }
                } else { // LOGIN
                    if (found == 2) {
                        msg = "OK:Logged in";
                        logged_in = 1;
                        strcpy(my_username, u);
                        strcpy(my_password, p);
                    } else msg = "ERR:Login failed";
                }
                fclose(f);
                send_frame(client_sock, (unsigned char*)msg, strlen(msg));
            } 
            // Xử lý Tin nhắn mã hóa (CHAT/FILE)
            else if (logged_in && strncmp((char*)buf, "ENCMSG|", 7) == 0) {
                // Parse format cũ: ENCMSG|sender|iv|ciphertext
                // Server decrypt -> gửi plaintext struct sang Parent
                char *sep = strchr((char*)buf + 7, '|');
                if (sep) {
                    int hdr_len = sep - (char*)buf + 1;
                    unsigned char iv[16];
                    memcpy(iv, buf + hdr_len, 16);
                    unsigned char *cipher = buf + hdr_len + 16;
                    int cipher_len = len - hdr_len - 16;

                    unsigned char key[32];
                    derive_key(my_password, my_username, key);
                    unsigned char *plain = NULL;
                    int plain_len = 0;

                    // Decrypt, Verify Integrity 
                    int res = aes_decrypt_verify_hash(cipher, cipher_len, key, iv, &plain, &plain_len);
                    if (res == 0) {
                        // Log successful decryption + integrity check
                        printf("[Child %d] Decryption+Integrity OK (%d bytes) for user '%s'\n", getpid(), plain_len, my_username);
                        fflush(stdout);
                        // Gửi sang Parent để broadcast
                        internal_msg_t msg;
                        strcpy(msg.sender, my_username);
                        msg.len = plain_len;
                        msg.data = malloc(msg.len);
                        if (msg.data) {
                            memcpy(msg.data, plain, msg.len);

                            // Write as: sender(64) | len(int) | data(len)
                            write(pipe_write, msg.sender, sizeof(msg.sender));
                            write(pipe_write, &msg.len, sizeof(msg.len));
                            write(pipe_write, msg.data, msg.len);

                            free(msg.data);
                            // If this is a file payload, inform parent will save it
                            if (msg.len >= 5 && strncmp((char*)plain, "FILE|", 5) == 0) {
                                printf("[Child %d] Sent FILE payload to parent for user '%s' (size %d bytes)\n", getpid(), my_username, msg.len);
                                fflush(stdout);
                            }
                        }
                        free(plain);
                    } else {
                        printf("Integrity check failed from %s (err: %d)\n", my_username, res);
                    }
                }
            }
            free(buf);
        }

        // 2. Nhận từ Parent (Pipe), Gửi xuống Client
        if (FD_ISSET(pipe_read, &readfds)) {
            char sender[64];
            int mlen = 0;
            ssize_t n = read(pipe_read, sender, sizeof(sender));
            if (n > 0 && logged_in) {
                if (read(pipe_read, &mlen, sizeof(mlen)) <= 0) { /* incomplete */ continue; }
                unsigned char *mdata = malloc(mlen);
                if (!mdata) continue;
                size_t toread = mlen;
                unsigned char *p = mdata;
                while (toread > 0) {
                    ssize_t rr = read(pipe_read, p, toread);
                    if (rr <= 0) break;
                    p += rr; toread -= rr;
                }
                if (toread == 0) {
                    // Encrypt for this client
                    unsigned char key[32];
                    derive_key(my_password, my_username, key);
                    unsigned char *iv = NULL, *cipher = NULL;
                    int c_len = 0;
                    // Server encrypts data, adds hash for client to verify
                    aes_encrypt_with_hash(mdata, mlen, key, &iv, &cipher, &c_len);

                    // Build Packet: MSG|Sender|IV|Cipher
                    char hdr[128];
                    int hlen = snprintf(hdr, sizeof(hdr), "MSG|%s|", sender);
                    int total = hlen + 16 + c_len;
                    unsigned char *frame = malloc(total);
                    memcpy(frame, hdr, hlen);
                    memcpy(frame + hlen, iv, 16);
                    memcpy(frame + hlen + 16, cipher, c_len);

                    send_frame(client_sock, frame, total);
                    free(frame); free(iv); free(cipher);
                }
                free(mdata);
            }
        }
    }
    close(client_sock);
    exit(0);
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "Usage: %s Port\n", argv[0]); exit(1); }
    int port = atoi(argv[1]);
    
    int listenfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in servaddr = {0};
    servaddr.sin_family = AF_INET;
    servaddr.sin_addr.s_addr = INADDR_ANY;
    servaddr.sin_port = htons(port);
    int opt=1; setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    
    if (bind(listenfd, (struct sockaddr*)&servaddr, sizeof(servaddr)) < 0) { perror("bind"); exit(1); }
    listen(listenfd, 10);
    signal(SIGCHLD, sigchld_handler);

    printf("Server listening on %d (Fork Mode)\n", port);
    mkdir("recv_files", 0755);

    // Init children slots
    for(int i=0; i<MAX_CLIENTS; i++) children[i].active = 0;

    fd_set allset;
    FD_ZERO(&allset);
    FD_SET(listenfd, &allset);
    int maxfd = listenfd;

    while (1) {
        fd_set rset = allset;
        if (select(maxfd + 1, &rset, NULL, NULL, NULL) < 0) {
            if (errno == EINTR) continue;
            perror("select"); break;
        }

        // 1. New Connection
        if (FD_ISSET(listenfd, &rset)) {
            struct sockaddr_in cliaddr;
            socklen_t len = sizeof(cliaddr);
            int connfd = accept(listenfd, (struct sockaddr*)&cliaddr, &len);
            
            // Find slot
            int i;
            for (i = 0; i < MAX_CLIENTS; i++) if (!children[i].active) break;
            
            if (i == MAX_CLIENTS) { close(connfd); continue; } // Full

            // Create pipes
            pipe(children[i].pipe_c2p);
            pipe(children[i].pipe_p2c);

            pid_t pid = fork(); // 
            if (pid == 0) { // Child
                close(listenfd);
                close(children[i].pipe_c2p[0]); // Close Read end of C2P
                close(children[i].pipe_p2c[1]); // Close Write end of P2C
                // Handle client with Pipe Write(C2P) and Pipe Read(P2C)
                handle_client(connfd, children[i].pipe_p2c[0], children[i].pipe_c2p[1]);
            }
            
            // Parent
            close(connfd);
            close(children[i].pipe_c2p[1]);
            close(children[i].pipe_p2c[0]);
            
            children[i].pid = pid;
            children[i].active = 1;
            FD_SET(children[i].pipe_c2p[0], &allset); // Monitor messages from this child
            if (children[i].pipe_c2p[0] > maxfd) maxfd = children[i].pipe_c2p[0];
            printf("New client process PID: %d\n", pid);
        }

        // 2. Check messages from Children (Pipes)
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (children[i].active && FD_ISSET(children[i].pipe_c2p[0], &rset)) {
                char sender[64];
                ssize_t n = read(children[i].pipe_c2p[0], sender, sizeof(sender));
                if (n <= 0) {
                    // Child died or closed pipe
                    close(children[i].pipe_c2p[0]);
                    close(children[i].pipe_p2c[1]);
                    FD_CLR(children[i].pipe_c2p[0], &allset);
                    children[i].active = 0;
                    continue;
                }
                int mlen = 0;
                if (read(children[i].pipe_c2p[0], &mlen, sizeof(mlen)) <= 0) {
                    // incomplete header -> consider child closed
                    close(children[i].pipe_c2p[0]);
                    close(children[i].pipe_p2c[1]);
                    FD_CLR(children[i].pipe_c2p[0], &allset);
                    children[i].active = 0;
                    continue;
                }
                unsigned char *data = malloc(mlen);
                if (!data) continue;
                size_t toread = mlen;
                unsigned char *p = data;
                while (toread > 0) {
                    ssize_t rr = read(children[i].pipe_c2p[0], p, toread);
                    if (rr <= 0) break;
                    p += rr; toread -= rr;
                }
                if (toread > 0) { free(data); continue; }

                // BROADCAST to other children: send sender|len|data
                // Log receipt
                printf("[Parent] Received %d bytes from '%s'\n", mlen, sender);
                fflush(stdout);

                // BROADCAST to other children: send sender|len|data
                for (int j = 0; j < MAX_CLIENTS; j++) {
                    if (children[j].active && children[j].pid != children[i].pid) {
                        write(children[j].pipe_p2c[1], sender, sizeof(sender));
                        write(children[j].pipe_p2c[1], &mlen, sizeof(mlen));
                        write(children[j].pipe_p2c[1], data, mlen);
                    }
                }

                // Save file to recv_files if payload indicates FILE|
                if (mlen >= 5 && strncmp((char*)data, "FILE|", 5) == 0) {
                    char *p = (char*)data + 5;
                    int remaining = mlen - 5;
                    char *sep = memchr(p, '|', remaining);
                    if (sep) {
                        int fname_len = sep - p;
                        char fname[512];
                        if (fname_len >= (int)sizeof(fname)) fname_len = sizeof(fname)-1;
                        memcpy(fname, p, fname_len);
                        fname[fname_len] = '\0';

                        unsigned char *file_content = (unsigned char*)sep + 1;
                        int file_len = mlen - ( (sep - (char*)data) + 1 );

                        char outpath[1024];
                        snprintf(outpath, sizeof(outpath), "recv_files/%s", fname);
                        FILE *of = fopen(outpath, "wb");
                        if (of) {
                            fwrite(file_content, 1, file_len, of);
                            fclose(of);

                            // Compute SHA256 of saved file to show integrity
                            unsigned char hash[SHA256_DIGEST_LENGTH];
                            compute_hash(file_content, file_len, hash);
                            printf("[Parent] Saved file '%s' (%d bytes) -> %s\n", fname, file_len, outpath);
                            printf("[Parent] SHA256: ");
                            for (int hh=0; hh<SHA256_DIGEST_LENGTH; hh++) printf("%02x", hash[hh]);
                            printf("\n");
                            fflush(stdout);
                        } else {
                            printf("[Parent] Failed to open %s for writing\n", outpath); fflush(stdout);
                        }
                    }
                }

                free(data);
            }
        }
    }
    return 0;
}