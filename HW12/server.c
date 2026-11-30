/**
 * SERVER.C - Chương trình Chat Server sử dụng TCP/IP
 * 
 * Mô tả tổng quan:
 * - Server hỗ trợ nhiều client kết nối đồng thời (sử dụng select() - I/O multiplexing)
 * - Hỗ trợ đăng ký/đăng nhập tài khoản
 * - Mã hóa tin nhắn/file bằng AES-256-CBC
 * - Dẫn xuất key từ password bằng PBKDF2
 * - Cho phép gửi tin nhắn chat và file giữa các client
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <errno.h>
#include <time.h>

#define BUF_SIZE 4096           // Kích thước buffer mặc định
#define ACCOUNT_FILE "account.txt"  // File lưu tài khoản (username:password)

/**
 * Cấu trúc lưu thông tin của mỗi client đang kết nối
 * - sock: socket descriptor của client
 * - username: tên đăng nhập
 * - logged_in: trạng thái đã đăng nhập hay chưa (1 = đã login)
 */
typedef struct {
    int sock;
    char username[64];
    int logged_in;
} client_t;

// Mảng lưu tất cả client đang kết nối
// Index = file descriptor của socket (để truy cập nhanh O(1))
client_t *clients[FD_SETSIZE]; 

// =====================================================
// PHẦN 1: CÁC HÀM GỬI/NHẬN DỮ LIỆU QUA SOCKET
// =====================================================

/**
 * Gửi toàn bộ buffer qua socket (đảm bảo gửi hết dữ liệu)
 * Vì send() có thể không gửi hết 1 lần nên cần loop
 * @return 0 nếu thành công, -1 nếu lỗi
 */
int send_all(int sock, const void *buf, size_t len) {
    const char *p = buf;
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t n = send(sock, p, remaining, 0);
        if (n <= 0) return -1;  // Lỗi hoặc client đóng kết nối
        p += n;
        remaining -= n;
    }
    return 0;
}

/**
 * Gửi 1 frame dữ liệu (giao thức tự định nghĩa)
 * Format: [4 bytes độ dài][dữ liệu thực tế]
 * Lý do: TCP là stream-based nên cần biết kích thước để đọc đúng
 */
int send_frame(int sock, const unsigned char *data, uint32_t len) {
    uint32_t nlen = htonl(len);  // Chuyển về network byte order (big-endian)
    if (send_all(sock, &nlen, 4) < 0) return -1;  // Gửi độ dài trước
    if (send_all(sock, data, len) < 0) return -1; // Gửi dữ liệu sau
    return 0;
}

/**
 * Nhận 1 frame dữ liệu từ socket
 * Đọc 4 byte độ dài trước, sau đó đọc đúng số byte dữ liệu
 * @return 0 nếu thành công, -1 nếu lỗi/disconnect
 */
int recv_frame(int sock, unsigned char **out, uint32_t *out_len) {
    uint32_t nlen;
    // MSG_WAITALL: đợi cho đến khi nhận đủ số byte yêu cầu
    ssize_t r = recv(sock, &nlen, 4, MSG_WAITALL);
    if (r <= 0) return -1; // Client disconnect
    
    uint32_t len = ntohl(nlen);  // Chuyển từ network order về host order
    if (len == 0 || len > 50*1024*1024) return -1; // Giới hạn 50MB để tránh DoS
    
    unsigned char *buf = malloc(len + 1);
    if (!buf) return -1;
    
    r = recv(sock, buf, len, MSG_WAITALL);
    if (r <= 0) { free(buf); return -1; }
    
    buf[len] = 0;  // Null-terminate để có thể dùng như string
    *out = buf;
    *out_len = len;
    return 0;
}

// =====================================================
// PHẦN 2: CÁC HÀM MÃ HÓA (CRYPTO)
// =====================================================

/**
 * Dẫn xuất key từ password bằng PBKDF2-HMAC-SHA256
 * - Salt = username (để mỗi user có key khác nhau dù cùng password)
 * - 10000 iterations: chống brute-force
 * - Output: key 32 bytes (256-bit) cho AES-256
 */
int derive_key(const char *password, const char *salt, unsigned char *key) {
    const EVP_MD *md = EVP_sha256();
    if (!PKCS5_PBKDF2_HMAC(password, strlen(password),
                           (unsigned char*)salt, strlen(salt),
                           10000, md, 32, key)) return -1;
    return 0;
}

/**
 * Giải mã AES-256-CBC
 * @param ciphertext: dữ liệu đã mã hóa
 * @param key: khóa 32 bytes
 * @param iv: initialization vector 16 bytes
 * @param plaintext: output - dữ liệu sau giải mã
 */
int aes_decrypt(unsigned char *ciphertext, int ciphertext_len, unsigned char *key,
                unsigned char *iv, unsigned char **plaintext, int *plaintext_len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    
    int len, ret = -1;
    unsigned char *out = malloc(ciphertext_len + 16);
    if (!out) { EVP_CIPHER_CTX_free(ctx); return -1; }
    
    // Khởi tạo giải mã với thuật toán AES-256-CBC
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) goto end;
    // Giải mã dữ liệu
    if (1 != EVP_DecryptUpdate(ctx, out, &len, ciphertext, ciphertext_len)) goto end;
    int total = len;
    // Xử lý padding cuối cùng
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

/**
 * Mã hóa AES-256-CBC
 * @param plaintext: dữ liệu cần mã hóa
 * @param key: khóa 32 bytes
 * @param out_iv: output - IV ngẫu nhiên được tạo
 * @param ciphertext: output - dữ liệu sau mã hóa
 */
int aes_encrypt(unsigned char *plaintext, int plaintext_len, unsigned char *key,
                unsigned char **out_iv, unsigned char **ciphertext, int *ciphertext_len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    
    int ret = -1, len;
    
    // Tạo IV ngẫu nhiên (16 bytes) - mỗi lần mã hóa dùng IV khác nhau
    unsigned char *iv = malloc(16);
    if (!iv) { EVP_CIPHER_CTX_free(ctx); return -1; }
    RAND_bytes(iv, 16);  // Sinh số ngẫu nhiên bảo mật
    
    unsigned char *out = malloc(plaintext_len + 16);  // +16 cho padding
    if (!out) { free(iv); EVP_CIPHER_CTX_free(ctx); return -1; }

    // Khởi tạo và thực hiện mã hóa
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
    if (ret != 0) { free(iv); free(out); }
    return ret;
}

// =====================================================
// PHẦN 3: LOGIC XỬ LÝ CHÍNH
// =====================================================

/**
 * Gửi tin nhắn tới 1 user cụ thể (đã mã hóa lại bằng password của user đích)
 * 
 * Flow:
 * 1. Tìm socket của user đích trong danh sách clients[]
 * 2. Đọc password của user đích từ file account.txt
 * 3. Dẫn xuất key từ password đó
 * 4. Mã hóa lại tin nhắn bằng key của user đích
 * 5. Gửi frame tới socket của user đích
 * 
 * @param target_user: username người nhận
 * @param sender_name: username người gửi (để hiển thị)
 * @param data: dữ liệu đã giải mã (plaintext)
 * @param is_ack: 1 nếu là tin xác nhận, 0 nếu là tin thường
 */
void send_to_user(const char *target_user, const char *sender_name, unsigned char *data, int len, int is_ack) {
    // Bước 1: Tìm socket của user đích
    int target_sock = -1;
    for (int i = 0; i < FD_SETSIZE; ++i) {
        if (clients[i] && clients[i]->logged_in && strcmp(clients[i]->username, target_user) == 0) {
            target_sock = clients[i]->sock;
            break;
        }
    }
    if (target_sock == -1) return; // User đang offline

    // Bước 2: Đọc password của user đích từ file
    FILE *f = fopen(ACCOUNT_FILE, "r");
    if (!f) return;
    char line[512], u[256], p[256], target_pass[256] = {0};
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%255[^:]:%255s", u, p) == 2) {
            if (strcmp(u, target_user) == 0) {
                strncpy(target_pass, p, sizeof(target_pass)-1);
                break;
            }
        }
    }
    fclose(f);
    if (target_pass[0] == 0) return;

    // Bước 3: Dẫn xuất key từ password user đích
    unsigned char key[32];
    derive_key(target_pass, target_user, key);

    // Bước 4: Mã hóa dữ liệu với key của user đích
    unsigned char *iv = NULL, *cipher = NULL;
    int cipher_len = 0;
    if (aes_encrypt(data, len, key, &iv, &cipher, &cipher_len) == 0) {
        // Bước 5: Tạo frame và gửi
        // Format: "MSG|sender|" hoặc "ACK|sender|" + IV(16 bytes) + Ciphertext
        char header[128];
        const char *type = is_ack ? "ACK" : "MSG";
        int hlen = snprintf(header, sizeof(header), "%s|%s|", type, sender_name);
        
        uint32_t total = hlen + 16 + cipher_len;
        unsigned char *frame = malloc(total);
        memcpy(frame, header, hlen);           // Header dạng text
        memcpy(frame + hlen, iv, 16);          // IV
        memcpy(frame + hlen + 16, cipher, cipher_len);  // Ciphertext
        
        send_frame(target_sock, frame, total);
        
        free(frame); free(iv); free(cipher);
    }
}

/**
 * Xử lý dữ liệu từ 1 client cụ thể
 * Được gọi khi select() phát hiện có dữ liệu từ socket này
 * 
 * Các loại tin nhắn client có thể gửi:
 * 1. REGISTER:username:password - Đăng ký tài khoản mới
 * 2. LOGIN:username:password - Đăng nhập
 * 3. ENCMSG|username|... - Tin nhắn đã mã hóa (chat/file)
 */
void handle_client_data(int sock) {
    unsigned char *buf = NULL;
    uint32_t buflen;
    
    // Nhận frame từ client
    if (recv_frame(sock, &buf, &buflen) < 0) {
        // Client disconnect
        close(sock);
        if (clients[sock]) {
            printf("❌ Client %s disconnected (fd: %d)\n", clients[sock]->username, sock);
            free(clients[sock]);
            clients[sock] = NULL;
        } else {
            printf("❌ Socket %d disconnected\n", sock);
        }
        return;
    }

    client_t *cli = clients[sock];
    
    // ===== XỬ LÝ ĐĂNG KÝ TÀI KHOẢN =====
    if (strncmp((char*)buf, "REGISTER:", 9) == 0) {
        char u[64], p[128];
        if (sscanf((char*)buf + 9, "%63[^:]:%127s", u, p) == 2) {
            // Thêm tài khoản mới vào file (giản lược check trùng)
            FILE *f = fopen(ACCOUNT_FILE, "a+");
            fprintf(f, "%s:%s\n", u, p);
            fclose(f);
            
            const char *resp = "OK:Registered";
            send_frame(sock, (unsigned char*)resp, strlen(resp));
        }
    } 
    // ===== XỬ LÝ ĐĂNG NHẬP =====
    else if (strncmp((char*)buf, "LOGIN:", 6) == 0) {
        char u[64], p[128];
        if (sscanf((char*)buf + 6, "%63[^:]:%127s", u, p) == 2) {
            // Đọc file account.txt và kiểm tra username:password
            FILE *f = fopen(ACCOUNT_FILE, "r");
            char line[256], fu[128], fp[128];
            int ok = 0;
            if(f) {
                while(fgets(line, sizeof(line), f)) {
                    if(sscanf(line, "%127[^:]:%127s", fu, fp)==2) {
                        if(strcmp(fu, u)==0 && strcmp(fp, p)==0) ok = 1;
                    }
                }
                fclose(f);
            }
            
            if (ok) {
                // Đăng nhập thành công - lưu thông tin vào client struct
                strncpy(cli->username, u, sizeof(cli->username)-1);
                cli->logged_in = 1;
                const char *resp = "OK:Logged in";
                send_frame(sock, (unsigned char*)resp, strlen(resp));
                printf("👤 User '%s' logged in (fd: %d)\n", u, sock);
            } else {
                const char *resp = "ERR:Login failed";
                send_frame(sock, (unsigned char*)resp, strlen(resp));
                printf("❌ Failed login attempt for '%s' (fd: %d)\n", u, sock);
            }
        }
    } 
    // ===== XỬ LÝ TIN NHẮN ĐÃ MÃ HÓA =====
    else if (strncmp((char*)buf, "ENCMSG|", 7) == 0) {
        // Format: "ENCMSG|sendername|" + IV(16 bytes) + Ciphertext
        if (!cli->logged_in) { free(buf); return; }  // Phải đăng nhập trước
        
        // Parse header để lấy vị trí dữ liệu mã hóa
        char *p = strchr((char*)buf + 7, '|');
        if (!p) { free(buf); return; }
        int hdr_len = p - (char*)buf + 1;
        
        // Lấy password của sender để giải mã
        FILE *f = fopen(ACCOUNT_FILE, "r");
        char line[512], fu[128], fp[128], pass[128]={0};
        if(f){
            while(fgets(line,sizeof(line),f)){
                if(sscanf(line,"%127[^:]:%127s",fu,fp)==2){
                    if(strcmp(fu, cli->username)==0) {
                        strcpy(pass, fp); break;
                    }
                }
            }
            fclose(f);
        }
        
        // Dẫn xuất key và giải mã
        unsigned char key[32];
        derive_key(pass, cli->username, key);
        
        unsigned char *enc = buf + hdr_len;
        int enc_len = buflen - hdr_len;
        
        if (enc_len > 16) {
            unsigned char iv[16]; 
            memcpy(iv, enc, 16);  // 16 bytes đầu là IV
            unsigned char *ciphertext = enc + 16;
            unsigned char *plaintext = NULL; 
            int plain_len = 0;
            
            if (aes_decrypt(ciphertext, enc_len - 16, key, iv, &plaintext, &plain_len) == 0) {
                /**
                 * Sau khi giải mã, plaintext có thể là:
                 * - CHAT message thường (text)
                 * - FILE|Filename|<binary data>
                 * - ACK_RECEIVED|OriginalSender (xác nhận đã nhận)
                 */
                
                // ===== XỬ LÝ TIN XÁC NHẬN ĐÃ NHẬN =====
                if (strncmp((char*)plaintext, "ACK_RECEIVED|", 13) == 0) {
                    // Client báo đã nhận tin -> forward ACK về cho sender gốc
                    char orig_sender[64];
                    sscanf((char*)plaintext + 13, "%63s", orig_sender);
                    send_to_user(orig_sender, cli->username, (unsigned char*)"Your message/file was delivered.", 32, 1);

                } else {
                    // ===== XỬ LÝ FILE =====
                    if (plain_len >= 5 && memcmp(plaintext, "FILE|", 5) == 0) {
                         // Parse filename và file data
                         // Format: "FILE|Filename|<binary data>"
                         unsigned char *meta_start = plaintext + 5;
                         int meta_len = plain_len - 5;
                         unsigned char *sep = memchr(meta_start, '|', meta_len);
                         
                         if (sep) {
                             int fname_len = sep - meta_start;
                             if (fname_len > 0 && fname_len < 240) {
                                 char rawname[256] = {0};
                                 memcpy(rawname, meta_start, fname_len);
                                 rawname[fname_len] = '\0';

                                 // Lấy basename (chống path traversal)
                                 char *bn = rawname;
                                 char *last_slash = strrchr(rawname, '/');
                                 char *last_bslash = strrchr(rawname, '\\');
                                 if (last_slash && last_slash > bn) bn = last_slash + 1;
                                 if (last_bslash && last_bslash > bn) bn = last_bslash + 1;

                                 // Chống tấn công directory traversal (..)
                                 if (strstr(bn, "..")) {
                                     printf("Refusing unsafe filename from %s\n", cli->username);
                                 } else {
                                     // Lưu file vào thư mục recv_files/
                                     char outpath[512];
                                     snprintf(outpath, sizeof(outpath), "recv_files/%s", bn);
                                     FILE *out = fopen(outpath, "wb");
                                     
                                     if (out) {
                                         unsigned char *filedata = sep + 1;
                                         size_t filelen = plain_len - (filedata - plaintext);
                                         fwrite(filedata, 1, filelen, out);
                                         fclose(out);
                                         printf("Saved file from %s -> %s (%zu bytes)\n", cli->username, outpath, filelen);

                                         // Gửi ACK về cho sender
                                         char ack_msg[256];
                                         snprintf(ack_msg, sizeof(ack_msg), "Your file '%s' saved on server (%zu bytes)", bn, filelen);
                                         send_to_user(cli->username, "Server", (unsigned char*)ack_msg, strlen(ack_msg), 1);
                                         
                                         // Forward file tới tất cả client khác
                                         for(int i=0; i<FD_SETSIZE; ++i) {
                                             if (clients[i] && clients[i]->logged_in && clients[i]->sock != sock) {
                                                 send_to_user(clients[i]->username, cli->username, plaintext, plain_len, 0);
                                             }
                                         }
                                     } else {
                                         printf("Failed to open %s for writing: %s\n", outpath, strerror(errno));
                                         char err_msg[256];
                                         snprintf(err_msg, sizeof(err_msg), "Failed to save file '%s' on server", bn);
                                         send_to_user(cli->username, "Server", (unsigned char*)err_msg, strlen(err_msg), 1);
                                     }
                                 }
                             }
                         }
                    } 
                    // ===== XỬ LÝ TIN NHẮN CHAT THƯỜNG =====
                    else {
                        // Broadcast tin nhắn tới tất cả user khác đang online
                        for(int i=0; i<FD_SETSIZE; ++i) {
                            if (clients[i] && clients[i]->logged_in && clients[i]->sock != sock) {
                                send_to_user(clients[i]->username, cli->username, plaintext, plain_len, 0);
                            }
                        }
                        
                        // Gửi ACK về cho sender
                        char ack_msg[256];
                        snprintf(ack_msg, sizeof(ack_msg), "Your message was delivered to all users");
                        send_to_user(cli->username, "Server", (unsigned char*)ack_msg, strlen(ack_msg), 1);
                    }
                }
                free(plaintext);
            }
        }
    }
    
    free(buf);
}

// =====================================================
// PHẦN 4: HÀM MAIN - KHỞI TẠO SERVER
// =====================================================

/**
 * Hàm main - Entry point của server
 * 
 * Flow hoạt động:
 * 1. Tạo socket lắng nghe (listening socket)
 * 2. Bind vào port được chỉ định
 * 3. Sử dụng select() để theo dõi nhiều socket cùng lúc
 * 4. Khi có kết nối mới: accept và thêm vào master_set
 * 5. Khi có dữ liệu từ client: gọi handle_client_data()
 */
int main(int argc, char **argv) {
    // Kiểm tra tham số dòng lệnh
    if (argc != 2) { 
        fprintf(stderr, "Usage: %s Port\n", argv[0]); 
        exit(1); 
    }
    int port = atoi(argv[1]);
    
    // Tạo TCP socket
    int listenfd = socket(AF_INET, SOCK_STREAM, 0);
    
    // Cho phép reuse port (tránh lỗi "Address already in use")
    int opt=1; 
    setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    
    // Cấu hình địa chỉ server
    struct sockaddr_in servaddr = {0};
    servaddr.sin_family = AF_INET;
    servaddr.sin_addr.s_addr = INADDR_ANY;  // Lắng nghe trên tất cả interface
    servaddr.sin_port = htons(port);
    
    // Bind socket vào địa chỉ
    bind(listenfd, (struct sockaddr*)&servaddr, sizeof(servaddr));
    
    // Bắt đầu lắng nghe (backlog = 10 kết nối chờ)
    listen(listenfd, 10);
    
    // Khởi tạo fd_set cho select()
    // master_set: lưu tất cả socket đang theo dõi
    // read_set: copy để truyền vào select (select sẽ modify)
    fd_set master_set, read_set;
    FD_ZERO(&master_set);
    FD_SET(listenfd, &master_set);  // Thêm listening socket
    int max_fd = listenfd;
    
    // In thông tin khởi động
    printf("╔════════════════════════════════════════╗\n");
    printf("║    TCP CHAT SERVER (Async I/O)         ║\n");
    printf("╠════════════════════════════════════════╣\n");
    printf("║  Port: %-31d  ║\n", port);
    printf("║  Status: LISTENING                     ║\n");
    printf("╚════════════════════════════════════════╝\n");
    
    // Tạo thư mục lưu file nhận được
    mkdir("recv_files", 0755);

    // ===== VÒNG LẶP CHÍNH =====
    while(1) {
        read_set = master_set;  // Copy vì select() sẽ thay đổi
        
        // select() block cho đến khi có sự kiện trên ít nhất 1 socket
        // Tham số: max_fd+1, read_set, write_set, exception_set, timeout
        if (select(max_fd + 1, &read_set, NULL, NULL, NULL) == -1) {
            perror("select"); 
            break;
        }
        
        // Duyệt qua tất cả file descriptor
        for (int i = 0; i <= max_fd; ++i) {
            // Kiểm tra xem fd này có trong read_set không
            if (FD_ISSET(i, &read_set)) {
                
                if (i == listenfd) {
                    // ===== CÓ KẾT NỐI MỚI =====
                    struct sockaddr_in cliaddr; 
                    socklen_t clilen = sizeof(cliaddr);
                    int newfd = accept(listenfd, (struct sockaddr*)&cliaddr, &clilen);
                    
                    if (newfd != -1) {
                        // Thêm socket mới vào master_set
                        FD_SET(newfd, &master_set);
                        if (newfd > max_fd) max_fd = newfd;
                        
                        // Cấp phát struct client_t cho socket mới
                        if (newfd < FD_SETSIZE) {
                            clients[newfd] = calloc(1, sizeof(client_t));
                            clients[newfd]->sock = newfd;
                        }
                        printf("✅ New connection established (fd: %d)\n", newfd);
                    }
                } else {
                    // ===== CÓ DỮ LIỆU TỪ CLIENT =====
                    handle_client_data(i);
                    
                    // Kiểm tra xem socket còn valid không (đã bị close trong handle)
                    // Nếu không valid thì xóa khỏi master_set
                    struct stat st;
                    if (fstat(i, &st) == -1 && errno == EBADF) {
                        FD_CLR(i, &master_set);
                    }
                }
            }
        }
    }
    return 0;
}