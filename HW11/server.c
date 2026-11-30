#define _GNU_SOURCE
#include "common.h"
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>

#define MAX_CLIENTS 32
#define ACCOUNT_FILE "account.txt"

typedef struct {
    int sock;
    char username[64];
    char password[128]; 
    int logged_in;
} client_t;

client_t *clients[MAX_CLIENTS];
int listenfd;

// SỬA: Hàm helper hỗ trợ tùy chọn Non-blocking
// nonblock = 1: Dùng cho Listen Socket (để loop accept không bị treo)
// nonblock = 0: Dùng cho Client Socket (để recv_frame đợi đủ dữ liệu)
int set_async_socket(int sock, int nonblock) {
    int flags = fcntl(sock, F_GETFL, 0);
    int new_flags = flags | O_ASYNC; // Luôn bật tín hiệu ASYNC
    
    if (nonblock) 
        new_flags |= O_NONBLOCK;
    else 
        new_flags &= ~O_NONBLOCK; // Tắt Non-blocking cho Client

    if (fcntl(sock, F_SETFL, new_flags) < 0) return -1;
    if (fcntl(sock, F_SETOWN, getpid()) < 0) return -1;
    return 0;
}

void broadcast_msg(char *sender_name, unsigned char *data, int len) {
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i] && clients[i]->logged_in && strcmp(clients[i]->username, sender_name) != 0) {
            unsigned char key[32];
            derive_key(clients[i]->password, clients[i]->username, key);
            
            unsigned char *iv, *cipher;
            int clen;
            aes_encrypt_with_hash(data, len, key, &iv, &cipher, &clen);
            
            char hdr[128];
            int hlen = snprintf(hdr, sizeof(hdr), "MSG|%s|", sender_name);
            int total = hlen + 16 + clen;
            unsigned char *frame = malloc(total);
            memcpy(frame, hdr, hlen);
            memcpy(frame+hlen, iv, 16);
            memcpy(frame+hlen+16, cipher, clen);
            
            // Vì socket client là Blocking, việc gửi sẽ đảm bảo an toàn hơn
            if (send_frame(clients[i]->sock, frame, total) < 0) {
                // Xử lý lỗi nếu client ngắt kết nối đột ngột
                close(clients[i]->sock);
                free(clients[i]);
                clients[i] = NULL;
            }
            free(frame); free(iv); free(cipher);
        }
    }
}

void sigio_handler(int sig) {
    // 1. Kiểm tra kết nối mới (Listenfd là Non-blocking -> dùng loop được)
    struct sockaddr_in cliaddr;
    socklen_t clilen = sizeof(cliaddr);
    int connfd;
    
    while ((connfd = accept(listenfd, (struct sockaddr*)&cliaddr, &clilen)) > 0) {
        int i;
        for (i = 0; i < MAX_CLIENTS; i++) if (!clients[i]) break;
        
        if (i < MAX_CLIENTS) {
            clients[i] = calloc(1, sizeof(client_t));
            clients[i]->sock = connfd;
            // QUAN TRỌNG: Client để mode Blocking (tham số 0) để recv_frame hoạt động đúng
            set_async_socket(connfd, 0); 
            printf("New connection accepted: Socket %d\n", connfd);
        } else {
            close(connfd);
        }
    }

    // 2. Kiểm tra dữ liệu từ Clients
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (!clients[i]) continue;
        
        unsigned char *buf = NULL;
        uint32_t len = 0;
        uint32_t nlen;
        
        // QUAN TRỌNG: Dùng MSG_DONTWAIT để chỉ "ngó" xem có dữ liệu không
        // Nếu không có dữ liệu, nó trả về lỗi EAGAIN ngay lập tức chứ không treo server
        ssize_t r = recv(clients[i]->sock, &nlen, 4, MSG_PEEK | MSG_DONTWAIT);
        
        if (r == 0) { // Client ngắt kết nối (FIN)
            printf("Client %d disconnected\n", clients[i]->sock);
            close(clients[i]->sock); free(clients[i]); clients[i] = NULL;
            continue;
        }
        if (r < 0) {
            // EAGAIN/EWOULDBLOCK nghĩa là chưa có dữ liệu -> bỏ qua client này
            continue; 
        }

        // Nếu r > 0: Có dữ liệu thật!
        // Vì socket là Blocking (do set_async_socket(.., 0)), recv_frame sẽ đợi cho đến khi
        // nhận đủ trọn vẹn gói tin. Điều này sửa lỗi "mất tin" do đọc thiếu.
        if (recv_frame(clients[i]->sock, &buf, &len) == 0) {
            if (strncmp((char*)buf, "REGISTER:", 9) == 0 || strncmp((char*)buf, "LOGIN:", 6) == 0) {
                char cmd[10], u[64], p[128];
                sscanf((char*)buf, "%[^:]:%[^:]:%s", cmd, u, p);
                
                FILE *f = fopen(ACCOUNT_FILE, "a+");
                int found = 0;
                char line[256], fu[128], fp[128];
                rewind(f);
                while(fgets(line, sizeof(line), f)) {
                    if (sscanf(line, "%127[^:]:%127s", fu, fp) == 2) {
                        if (strcmp(fu, u) == 0) { 
                            found = 1; 
                            if(strcmp(cmd,"LOGIN")==0 && strcmp(fp,p)==0) found=2; 
                            break; 
                        }
                    }
                }
                
                const char *msg = "ERR:Error";
                if (strcmp(cmd, "REGISTER") == 0) {
                    if (found) msg = "ERR:User exists";
                    else {
                        fprintf(f, "%s:%s\n", u, p);
                        msg = "OK:Registered";
                        clients[i]->logged_in = 1;
                        strcpy(clients[i]->username, u);
                        strcpy(clients[i]->password, p);
                        printf("User %s registered and auto-logged in.\n", u);
                    }
                } else { // LOGIN
                    if (found == 2) {
                        msg = "OK:Logged in";
                        clients[i]->logged_in = 1;
                        strcpy(clients[i]->username, u);
                        strcpy(clients[i]->password, p);
                        printf("User %s logged in.\n", u);
                    } else msg = "ERR:Login failed";
                }
                fclose(f);
                send_frame(clients[i]->sock, (unsigned char*)msg, strlen(msg));

            } else if (clients[i]->logged_in && strncmp((char*)buf, "ENCMSG|", 7) == 0) {
                char *sep = strchr((char*)buf + 7, '|');
                if (sep) {
                    int hlen = sep - (char*)buf + 1;
                    unsigned char iv[16];
                    memcpy(iv, buf + hlen, 16);
                    unsigned char *cipher = buf + hlen + 16;
                    int clen = len - hlen - 16;
                    
                    unsigned char key[32];
                    derive_key(clients[i]->password, clients[i]->username, key);
                    unsigned char *plain = NULL; int plen = 0;
                    
                    if (aes_decrypt_verify_hash(cipher, clen, key, iv, &plain, &plen) == 0) {
                        broadcast_msg(clients[i]->username, plain, plen);
                        
                        if (strncmp((char*)plain, "FILE|", 5) == 0) {
                            char *fname = (char*)plain + 5;
                            char *fsep = strchr(fname, '|');
                            if(fsep) {
                                *fsep = 0;
                                char path[512];
                                snprintf(path, sizeof(path), "recv_files/%s_%ld_%s", clients[i]->username, time(NULL), fname);
                                FILE *fp = fopen(path, "wb");
                                if(fp) {
                                    fwrite(fsep+1, 1, plen - (fsep+1 - (char*)plain), fp);
                                    fclose(fp);
                                    printf("Saved file: %s\n", path);
                                }
                            }
                        }
                        free(plain);
                    }
                }
            }
            free(buf);
        }
    }
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "Usage: %s Port\n", argv[0]); exit(1); }
    mkdir("recv_files", 0755);

    listenfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in servaddr = {0};
    servaddr.sin_family = AF_INET;
    servaddr.sin_addr.s_addr = INADDR_ANY;
    servaddr.sin_port = htons(atoi(argv[1]));
    int opt=1; setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    
    if (bind(listenfd, (struct sockaddr*)&servaddr, sizeof(servaddr)) < 0) { perror("bind"); exit(1); }
    listen(listenfd, 10);

    struct sigaction sa;
    sa.sa_handler = sigio_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGIO, &sa, NULL);

    // QUAN TRỌNG: Listen Socket phải là Non-blocking (tham số 1)
    if (set_async_socket(listenfd, 1) < 0) { perror("fcntl"); exit(1); }

    printf("Server listening on port %s (Signal-Driven I/O Mode)\n", argv[1]);

    while (1) {
        pause();
    }
    return 0;
}