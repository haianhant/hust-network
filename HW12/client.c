/**
 * CLIENT.C - Chương trình Chat Client sử dụng TCP/IP
 * 
 * Mô tả tổng quan:
 * - Kết nối tới server qua TCP
 * - Hỗ trợ đăng ký/đăng nhập tài khoản
 * - Mã hóa tin nhắn/file bằng AES-256-CBC trước khi gửi
 * - Sử dụng select() để xử lý đồng thời input từ keyboard và socket
 * - Giao diện menu đơn giản với các trạng thái
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/select.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define BUF_SIZE 4096  // Kích thước buffer mặc định

// Biến toàn cục lưu thông tin phiên đăng nhập
int sockfd;                    // Socket kết nối tới server
char username_global[64];      // Username đang đăng nhập
char password_global[128];     // Password (dùng để mã hóa/giải mã)

/**
 * Enum định nghĩa các trạng thái giao diện
 * Dùng để xác định context nhập liệu từ user
 */
typedef enum {
    STATE_MENU,      // Đang ở menu chính, chờ chọn 1 hoặc 2
    STATE_CHAT,      // Đang chờ nhập nội dung tin nhắn
    STATE_FILE_PATH  // Đang chờ nhập đường dẫn file
} client_state_t;

client_state_t current_state = STATE_MENU;  // Trạng thái hiện tại

// =====================================================
// PHẦN 1: CÁC HÀM GỬI/NHẬN DỮ LIỆU QUA SOCKET
// =====================================================

/**
 * Gửi toàn bộ buffer qua socket
 * Loop cho đến khi gửi hết vì send() có thể không gửi hết 1 lần
 */
int send_all(int sock, const void *buf, size_t len) {
    const char *p = buf;
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t n = send(sock, p, remaining, 0);
        if (n <= 0) return -1;  // Lỗi hoặc server đóng kết nối
        p += n;
        remaining -= n;
    }
    return 0;
}

/**
 * Gửi 1 frame dữ liệu theo giao thức tự định nghĩa
 * Format: [4 bytes độ dài][dữ liệu thực tế]
 */
int send_frame(int sock, const unsigned char *data, uint32_t len) {
    uint32_t nlen = htonl(len);  // Chuyển sang network byte order
    if (send_all(sock, &nlen, 4) < 0) return -1;
    if (send_all(sock, data, len) < 0) return -1;
    return 0;
}

/**
 * Nhận 1 frame dữ liệu từ socket
 * Đọc 4 byte độ dài trước, sau đó đọc đủ số byte dữ liệu
 */
int recv_frame(int sock, unsigned char **out, uint32_t *out_len) {
    uint32_t nlen;
    ssize_t r = recv(sock, &nlen, 4, MSG_WAITALL);
    if (r <= 0) return -1;  // Server disconnect
    
    uint32_t len = ntohl(nlen);
    if (len == 0 || len > 50*1024*1024) return -1;  // Giới hạn 50MB
    
    unsigned char *buf = malloc(len+1);
    r = recv(sock, buf, len, MSG_WAITALL);
    if (r <= 0) { free(buf); return -1; }
    
    *out = buf; 
    *out_len = len;
    return 0;
}

// =====================================================
// PHẦN 2: CÁC HÀM MÃ HÓA (CRYPTO)
// =====================================================

/**
 * Dẫn xuất key từ password bằng PBKDF2-HMAC-SHA256
 * - Salt = username (mỗi user có key riêng)
 * - 10000 iterations để chống brute-force
 * - Output: key 32 bytes cho AES-256
 */
int derive_key(const char *password, const char *salt, unsigned char *key) {
    const EVP_MD *md = EVP_sha256();
    PKCS5_PBKDF2_HMAC(password, strlen(password), (unsigned char*)salt, strlen(salt), 10000, md, 32, key);
    return 0;
}

/**
 * Mã hóa AES-256-CBC
 * Tự động tạo IV ngẫu nhiên cho mỗi lần mã hóa
 */
int aes_encrypt(unsigned char *plaintext, int plaintext_len, unsigned char *key, unsigned char **out_iv, unsigned char **ciphertext, int *ciphertext_len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    
    // Tạo IV ngẫu nhiên 16 bytes
    unsigned char *iv = malloc(16); 
    RAND_bytes(iv, 16);
    
    unsigned char *out = malloc(plaintext_len + 16);  // +16 cho padding
    int len, total;
    
    // Thực hiện mã hóa
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, &len, plaintext, plaintext_len);
    total = len;
    EVP_EncryptFinal_ex(ctx, out + len, &len);  // Finalize và thêm padding
    total += len;
    
    *out_iv = iv; 
    *ciphertext = out; 
    *ciphertext_len = total;
    
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

/**
 * Giải mã AES-256-CBC
 */
int aes_decrypt(unsigned char *ciphertext, int cipher_len, unsigned char *key, unsigned char *iv, unsigned char **plaintext, int *plaintext_len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *out = malloc(cipher_len + 16);
    int len, total;
    
    // Thực hiện giải mã
    EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
    EVP_DecryptUpdate(ctx, out, &len, ciphertext, cipher_len);
    total = len;
    EVP_DecryptFinal_ex(ctx, out + len, &len);  // Xử lý padding
    total += len;
    
    out[total] = 0;  // Null-terminate để dùng như string
    *plaintext = out; 
    *plaintext_len = total;
    
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

// =====================================================
// PHẦN 3: LOGIC GỬI/NHẬN TIN NHẮN
// =====================================================

/**
 * Gửi dữ liệu đã mã hóa tới server
 * 
 * Flow xử lý:
 * 1. Ghép prefix + data thành plaintext
 * 2. Dẫn xuất key từ password
 * 3. Mã hóa plaintext bằng AES-256-CBC
 * 4. Tạo frame: "ENCMSG|username|" + IV + Ciphertext
 * 5. Gửi frame qua socket
 * 
 * @param prefix: tiền tố cho message (vd: "FILE|filename|" hoặc "")
 * @param data: dữ liệu thực tế (nội dung chat hoặc file binary)
 * @param len: độ dài data
 */
int send_encrypted(const char *prefix, const void *data, int len) {
    // Bước 1: Dẫn xuất key từ password và username
    unsigned char key[32];
    derive_key(password_global, username_global, key);
    
    // Bước 2: Ghép prefix + data thành plaintext
    int total_plain = strlen(prefix) + len;
    unsigned char *plain = malloc(total_plain);
    memcpy(plain, prefix, strlen(prefix));
    memcpy(plain + strlen(prefix), data, len);
    
    // Bước 3: Mã hóa plaintext
    unsigned char *iv, *cipher;
    int clen;
    aes_encrypt(plain, total_plain, key, &iv, &cipher, &clen);
    
    // Bước 4: Tạo frame với header
    char head[128];
    sprintf(head, "ENCMSG|%s|", username_global);  // Header dạng text
    int hlen = strlen(head);
    
    // Frame = Header + IV(16 bytes) + Ciphertext
    unsigned char *frame = malloc(hlen + 16 + clen);
    memcpy(frame, head, hlen);
    memcpy(frame + hlen, iv, 16);
    memcpy(frame + hlen + 16, cipher, clen);
    
    // Bước 5: Gửi frame
    send_frame(sockfd, frame, hlen + 16 + clen);
    
    // Giải phóng bộ nhớ
    free(plain); 
    free(iv); 
    free(cipher); 
    free(frame);
    return 0;
}

/**
 * In prompt tương ứng với trạng thái hiện tại
 * Giúp user biết đang cần nhập gì
 */
void print_prompt() {
    if (current_state == STATE_MENU) {
        printf("\n");
        printf("╔════════════════════════════════════════╗\n");
        printf("║         CHAT APPLICATION MENU          ║\n");
        printf("╠════════════════════════════════════════╣\n");
        printf("║  [1] 📧 Send Message                   ║\n");
        printf("║  [2] 📁 Send File                      ║\n");
        printf("╚════════════════════════════════════════╝\n");
        printf("👉 Your choice (1-2): ");
    } else if (current_state == STATE_CHAT) {
        printf("\n💬 Enter message (or type 'CANCEL' to return): ");
    } else if (current_state == STATE_FILE_PATH) {
        printf("\n📂 Enter file path (or type 'CANCEL' to return): ");
    }
    fflush(stdout);  // Đảm bảo output được hiển thị ngay
}

/**
 * Xử lý tin nhắn đến từ server
 * 
 * Các loại tin nhắn có thể nhận:
 * - MSG|sender|...: Tin nhắn chat/file từ user khác
 * - ACK|sender|...: Xác nhận từ server (tin nhắn đã gửi thành công)
 * - Tin plaintext: Thông báo từ server (OK, ERR, ...)
 * 
 * @param data: dữ liệu nhận được
 * @param len: độ dài dữ liệu
 */
void handle_incoming(unsigned char *data, uint32_t len) {
    // Xóa dòng đang nhập dở (để hiển thị tin nhắn đến)
    printf("\r\x1b[K");  // ANSI escape: về đầu dòng và xóa dòng
    
    // Kiểm tra xem là tin nhắn hay ACK
    if (strncmp((char*)data, "MSG|", 4) == 0 || strncmp((char*)data, "ACK|", 4) == 0) {
        int is_ack = (strncmp((char*)data, "ACK|", 4) == 0);
        
        // Parse header: "MSG|sendername|" hoặc "ACK|sendername|"
        char type[10], sendname[64];
        sscanf((char*)data, "%[^|]|%[^|]|", type, sendname);
        
        // Tính độ dài header
        char header_probe[128]; 
        snprintf(header_probe, 128, "%s|%s|", type, sendname);
        int hlen = strlen(header_probe);
        
        // Kiểm tra độ dài hợp lệ (cần có IV 16 bytes + ciphertext)
        if (len <= hlen + 16) {
            printf("⚠️  [ERROR] Invalid message format\n");
            print_prompt();
            return;
        }
        
        // Tách IV và ciphertext
        unsigned char *enc = data + hlen;
        int enclen = len - hlen;
        unsigned char iv[16]; 
        memcpy(iv, enc, 16);  // 16 bytes đầu là IV
        unsigned char *cipher = enc + 16;
        
        // Dẫn xuất key và giải mã
        unsigned char key[32];
        derive_key(password_global, username_global, key);
        
        unsigned char *plain = NULL; 
        int plainlen = 0;
        
        if (aes_decrypt(cipher, enclen - 16, key, iv, &plain, &plainlen) == 0) {
            plain[plainlen] = 0;  // Null terminate
            
            if (is_ack) {
                // Đây là tin xác nhận từ server
                printf("✅ [SYSTEM]: %s\n", plain);
            } else {
                // Tin nhắn từ user khác
                // Kiểm tra xem là file hay tin nhắn thường
                if (strncmp((char*)plain, "FILE|", 5) == 0) {
                    // Là file - chỉ hiển thị thông báo (không lưu file ở client)
                    char *fname_start = (char*)plain + 5;
                    char *sep = strchr(fname_start, '|');
                    if (sep) {
                        *sep = 0;  // Tạm tách để lấy filename
                        printf("📁 [%s] sent a file: %s\n", sendname, fname_start);
                    } else {
                        printf("📁 [%s] sent a file\n", sendname);
                    }
                } else {
                    // Tin nhắn chat thường
                    printf("💬 [%s]: %s\n", sendname, plain);
                }
                
                // Tự động gửi ACK về server để báo đã nhận
                char ack_payload[128];
                snprintf(ack_payload, sizeof(ack_payload), "ACK_RECEIVED|%s", sendname);
                send_encrypted("", ack_payload, strlen(ack_payload));
            }
            free(plain);
        } else {
            printf("⚠️  [ERROR] Failed to decrypt message from %s\n", sendname);
        }
    } else {
        // Tin plaintext từ server (không mã hóa)
        data[len]=0;
        printf("🔔 [SERVER]: %s\n", data);
    }
    
    // In lại prompt sau khi hiển thị tin nhắn đến
    print_prompt();
}

// =====================================================
// PHẦN 4: HÀM MAIN - ENTRY POINT
// =====================================================

/**
 * Hàm main - Entry point của client
 * 
 * Flow hoạt động:
 * 1. Kết nối tới server qua TCP
 * 2. Hiển thị menu đăng ký/đăng nhập
 * 3. Sau khi login thành công, vào vòng lặp chính:
 *    - Sử dụng select() để theo dõi cả stdin và socket
 *    - Nếu có tin từ server: giải mã và hiển thị
 *    - Nếu có input từ user: xử lý theo trạng thái hiện tại
 */
int main(int argc, char **argv) {
    // Kiểm tra tham số dòng lệnh
    if (argc != 3) { 
        printf("Usage: ./client IP Port\n"); 
        exit(1); 
    }
    
    // Tạo socket và cấu hình địa chỉ server
    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in serv;
    serv.sin_family = AF_INET;
    serv.sin_port = htons(atoi(argv[2]));  // Port từ tham số
    inet_pton(AF_INET, argv[1], &serv.sin_addr);  // IP từ tham số
    
    // Kết nối tới server
    if (connect(sockfd, (struct sockaddr*)&serv, sizeof(serv)) < 0) { 
        perror("connect"); 
        exit(1); 
    }
    
    // ===== GIAI ĐOẠN ĐĂNG KÝ/ĐĂNG NHẬP =====
    printf("\n");
    printf("╔════════════════════════════════════════╗\n");
    printf("║      WELCOME TO CHAT APPLICATION       ║\n");
    printf("╠════════════════════════════════════════╣\n");
    printf("║  [R] Register New Account              ║\n");
    printf("║  [L] Login to Existing Account         ║\n");
    printf("╚════════════════════════════════════════╝\n");
    printf("👉 Your choice (R/L): ");
    
    char choice[10]; 
    fgets(choice, 10, stdin);
    
    // Nhập username và password
    printf("👤 Username: "); 
    char u[64]; 
    fgets(u, 64, stdin); 
    u[strcspn(u, "\n")] = 0;  // Xóa newline
    
    printf("🔒 Password: "); 
    char p[128]; 
    fgets(p, 128, stdin); 
    p[strcspn(p, "\n")] = 0;
    
    // Tạo request đăng ký hoặc đăng nhập
    char req[256];
    if (choice[0] == 'R' || choice[0] == 'r') 
        sprintf(req, "REGISTER:%s:%s", u, p);
    else 
        sprintf(req, "LOGIN:%s:%s", u, p);
    
    // Gửi request và nhận response
    send_frame(sockfd, (unsigned char*)req, strlen(req));
    unsigned char *resp; 
    uint32_t rlen;
    recv_frame(sockfd, &resp, &rlen);
    resp[rlen] = 0;  // Null terminate
    
    // Kiểm tra kết quả
    if (strstr((char*)resp, "OK")) {
        printf("\n✅ %s\n", resp);
    } else {
        printf("\n❌ %s\n", resp);
        free(resp);
        return 0;  // Thoát nếu login thất bại
    }
    
    // Lưu thông tin đăng nhập vào biến toàn cục
    strcpy(username_global, u);
    strcpy(password_global, p);
    free(resp);
    
    printf("\n🎉 Login successful! Welcome, %s!\n", u);
    
    // ===== VÒNG LẶP CHÍNH =====
    current_state = STATE_MENU;
    print_prompt();  // Hiện menu ngay lập tức
    
    fd_set readfds;
    while(1) {
        // Chuẩn bị fd_set cho select()
        FD_ZERO(&readfds);
        FD_SET(STDIN_FILENO, &readfds);  // Theo dõi stdin (keyboard)
        FD_SET(sockfd, &readfds);         // Theo dõi socket (server)
        
        // select() block cho đến khi có sự kiện
        if (select(sockfd + 1, &readfds, NULL, NULL, NULL) < 0) break;
        
        // ===== XỬ LÝ DỮ LIỆU TỪ SERVER =====
        if (FD_ISSET(sockfd, &readfds)) {
            unsigned char *buf; 
            uint32_t len;
            if (recv_frame(sockfd, &buf, &len) < 0) {
                printf("\nDisconnected from server.\n"); 
                break;
            }
            handle_incoming(buf, len);
            free(buf);
            fflush(stdout);
        }
        
        // ===== XỬ LÝ INPUT TỪ BÀN PHÍM =====
        if (FD_ISSET(STDIN_FILENO, &readfds)) {
            char line[2048];
            if (fgets(line, sizeof(line), stdin)) {
                line[strcspn(line, "\n")] = 0;  // Xóa newline
                
                // Xử lý theo trạng thái hiện tại
                if (current_state == STATE_MENU) {
                    // Đang ở menu - chờ chọn 1 hoặc 2
                    if (strcmp(line, "1") == 0) {
                        current_state = STATE_CHAT;
                        print_prompt();
                    } else if (strcmp(line, "2") == 0) {
                        current_state = STATE_FILE_PATH;
                        print_prompt();
                    } else {
                        printf("Invalid choice.\n");
                        print_prompt();
                    }
                } 
                else if (current_state == STATE_CHAT) {
                    // Đang chờ nhập tin nhắn
                    if (strcmp(line, "CANCEL") == 0) {
                        current_state = STATE_MENU;  // Quay về menu
                    } else {
                        // Gửi tin nhắn (prefix rỗng = chat thường)
                        send_encrypted("", line, strlen(line));
                        printf("✅ Message sent successfully!\n");
                        current_state = STATE_MENU;  // Gửi xong quay về menu
                    }
                    print_prompt();
                }
                else if (current_state == STATE_FILE_PATH) {
                    // Đang chờ nhập đường dẫn file
                    if (strcmp(line, "CANCEL") == 0) {
                        current_state = STATE_MENU;
                    } else {
                        // Mở file và đọc nội dung
                        FILE *f = fopen(line, "rb");
                        if (f) {
                            // Lấy kích thước file
                            fseek(f, 0, SEEK_END); 
                            long fsize = ftell(f); 
                            fseek(f, 0, SEEK_SET);
                            
                            // Đọc toàn bộ file vào buffer
                            unsigned char *fbuf = malloc(fsize);
                            fread(fbuf, 1, fsize, f);
                            fclose(f);
                            
                            // Lấy tên file (basename)
                            char *basename = line;
                            char *last_slash = strrchr(line, '/');
                            if (last_slash) basename = last_slash + 1;
                            
                            // Gửi với prefix "FILE|filename|"
                            char prefix[256];
                            snprintf(prefix, sizeof(prefix), "FILE|%s|", basename);
                            send_encrypted(prefix, fbuf, fsize);
                            
                            free(fbuf);
                            printf("✅ File '%s' sent successfully (%ld bytes)!\n", basename, fsize);
                        } else {
                            printf("❌ File not found: %s\n", line);
                        }
                        current_state = STATE_MENU;  // Quay về menu
                    }
                    print_prompt();
                }
            }
        }
    }
    
    close(sockfd);
    return 0;
}