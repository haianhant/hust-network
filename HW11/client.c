#include "common.h"
#include <pthread.h>

int sockfd;
char username_global[64];
char password_global[128];

// Thread nhận tin: Luôn chạy ngầm để hiển thị tin nhắn đến
void *recv_thread(void *arg) {
    while (1) {
        unsigned char *buf = NULL;
        uint32_t len;
        if (recv_frame(sockfd, &buf, &len) < 0) {
            printf("\n[Disconnected from server]\n");
            exit(0);
        }

        if (strncmp((char*)buf, "MSG|", 4) == 0) {
            char *sep = strchr((char*)buf + 4, '|');
            if (sep) {
                char sender[64];
                int slen = sep - ((char*)buf+4);
                if(slen > 63) slen = 63;
                strncpy(sender, (char*)buf+4, slen); sender[slen] = 0;

                unsigned char *iv = (unsigned char*)sep + 1;
                unsigned char *cipher = iv + 16;
                int clen = len - (cipher - buf);

                unsigned char key[32];
                derive_key(password_global, username_global, key);
                unsigned char *plain = NULL;
                int plain_len = 0;

                int ret = aes_decrypt_verify_hash(cipher, clen, key, iv, &plain, &plain_len);
                if (ret == 0) {
                    if (strncmp((char*)plain, "FILE|", 5) == 0) {
                        char *fsep = strchr((char*)plain + 5, '|');
                        if (fsep) {
                            *fsep = 0; 
                            char *fname = (char*)plain + 5;
                            printf("\n\n>>> [%s] sent an image/file: '%s'\n", sender, fname);
                            
                            // Tự động lưu file về client
                            char outpath[256];
                            snprintf(outpath, sizeof(outpath), "download_%ld_%s", time(NULL), fname);
                            FILE *fp = fopen(outpath, "wb");
                            if(fp) {
                                fwrite(fsep+1, 1, plain_len - (fsep+1 - (char*)plain), fp);
                                fclose(fp);
                                printf("(Saved to %s)\n", outpath);
                            }
                            printf("Bấm Enter để tiếp tục..."); fflush(stdout);
                        }
                    } else {
                        printf("\n\n>>> [%s]: %s\n", sender, (char*)plain);
                        printf("Bấm Enter để tiếp tục..."); fflush(stdout);
                    }
                    free(plain);
                } else {
                     printf("\n\n[CẢNH BÁO] Tin nhắn từ %s bị thay đổi! (Sai mã Hash)\n", sender);
                }
            }
        } else {
            printf("\n(SERVER) %s\n", buf);
        }
        free(buf);
    }
}

// Hàm gửi text
int send_encrypted_text(char *text) {
    unsigned char key[32];
    derive_key(password_global, username_global, key);
    unsigned char *iv, *cipher;
    int clen;
    
    aes_encrypt_with_hash((unsigned char*)text, strlen(text), key, &iv, &cipher, &clen);

    char hdr[128];
    int hlen = snprintf(hdr, sizeof(hdr), "ENCMSG|%s|", username_global);
    int total = hlen + 16 + clen;
    unsigned char *frame = malloc(total);
    memcpy(frame, hdr, hlen);
    memcpy(frame+hlen, iv, 16);
    memcpy(frame+hlen+16, cipher, clen);
    
    send_frame(sockfd, frame, total);
    free(frame); free(iv); free(cipher);
    return 0;
}

// Hàm gửi file (ảnh/video...)
int send_file_process() {
    char path[512];
    printf("Nhập đường dẫn file (VD: image.png): ");
    if (!fgets(path, sizeof(path), stdin)) return 0;
    path[strcspn(path, "\n")] = 0;

    FILE *f = fopen(path, "rb");
    if(!f) { printf("[Lỗi] Không tìm thấy file: %s\n", path); return 0; }

    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    printf("Đang gửi file (%ld bytes)...\n", sz);

    unsigned char *fdata = malloc(sz);
    fread(fdata, 1, sz, f);
    fclose(f);

    const char *fname = strrchr(path, '/'); 
    if(!fname) fname = path; else fname++;
    
    int hlen = snprintf(NULL, 0, "FILE|%s|", fname);
    unsigned char *payload = malloc(hlen + sz + 1);
    sprintf((char*)payload, "FILE|%s|", fname);
    memcpy(payload + hlen, fdata, sz);

    unsigned char key[32];
    derive_key(password_global, username_global, key);
    unsigned char *iv, *cipher;
    int clen;
    aes_encrypt_with_hash(payload, hlen + sz, key, &iv, &cipher, &clen);

    char hdr_sock[128];
    int hlen_sock = snprintf(hdr_sock, sizeof(hdr_sock), "ENCMSG|%s|", username_global);
    int total = hlen_sock + 16 + clen;
    unsigned char *frame = malloc(total);
    memcpy(frame, hdr_sock, hlen_sock);
    memcpy(frame + hlen_sock, iv, 16);
    memcpy(frame + hlen_sock + 16, cipher, clen);
    
    send_frame(sockfd, frame, total);

    free(frame); free(iv); free(cipher); free(payload); free(fdata);
    printf("[Thành công] Đã gửi file.\n");
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 3) { printf("Usage: %s IPAddress PortNumber\n", argv[0]); return 1; }
    
    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in serv;
    serv.sin_family = AF_INET;
    serv.sin_port = htons(atoi(argv[2]));
    inet_pton(AF_INET, argv[1], &serv.sin_addr);
    
    if (connect(sockfd, (struct sockaddr*)&serv, sizeof(serv)) < 0) { perror("connect"); exit(1); }
    printf(">> Đã kết nối tới Server %s:%d\n", argv[1], atoi(argv[2]));

    // --- PHẦN LOGIN ---
    while(1) {
        printf("\n--- CHÀO MỪNG ---\n1. Đăng nhập\n2. Đăng ký\nLựa chọn: ");
        char choice[10]; fgets(choice, sizeof(choice), stdin);

        if (choice[0] == '1' || choice[0] == '2') {
            char u[64], p[128], req[256];
            printf("Username: "); fgets(u, 64, stdin); u[strcspn(u, "\n")] = 0;
            printf("Password: "); fgets(p, 128, stdin); p[strcspn(p, "\n")] = 0;
            
            snprintf(req, sizeof(req), "%s:%s:%s", (choice[0]=='2') ? "REGISTER" : "LOGIN", u, p);
            send_frame(sockfd, (unsigned char*)req, strlen(req));
            
            unsigned char *resp; uint32_t rlen;
            if (recv_frame(sockfd, &resp, &rlen) < 0) exit(1);
            
            printf(">> Server: %s\n", resp);
            /* Treat any OK response (registered or logged in) as success and proceed to menu */
            if (strncmp((char*)resp, "OK:", 3) == 0) {
                strcpy(username_global, u); strcpy(password_global, p);
                free(resp); break;
            }
            free(resp);
        }
    }

    pthread_t t;
    pthread_create(&t, NULL, recv_thread, NULL);

    // --- MENU CHÍNH ---
    char line[2048];
    while(1) {
        printf("\n========== MENU ==========\n1. Chat text\n2. Gửi file (Ảnh/Video)\n3. Thoát\n==========================\nChọn: ");
        if (!fgets(line, sizeof(line), stdin)) break;
        
        if (line[0] == '1') {
            printf("Nhập tin nhắn: ");
            if (fgets(line, sizeof(line), stdin)) {
                line[strcspn(line, "\n")] = 0;
                if (strlen(line) > 0) send_encrypted_text(line);
            }
        } 
        else if (line[0] == '2') send_file_process();
        else if (line[0] == '3') { close(sockfd); exit(0); }
        usleep(100000); 
    }
    close(sockfd);
    return 0;
}