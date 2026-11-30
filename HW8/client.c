// IT4062 - Week 8 - TCP client with select(), login/logout, chat + file transfer (Vernam XOR)
// In ra log [Vernam] + hexdump 16 byte đầu trước/sau XOR để minh chứng mã hóa tại client
// Usage: ./client <ServerIP> <PortNumber>
// Lệnh sau khi login:
//   /chat <message>
//   /sendtxt <path>
//   /sendimg <path>
//   /logout
//   /help

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/select.h>
#include <sys/stat.h>

#define BUF_SIZE 8192
#define VERNAM_KEY "20226010"   // khóa Vernam = MSSV

#define MSG_LOGIN_REQ   1
#define MSG_LOGIN_RESP  2
#define MSG_CHAT        3
#define MSG_FILE_TEXT   4
#define MSG_FILE_IMAGE  5
#define MSG_DATA_ACK    6
#define MSG_LOGOUT      7
#define MSG_LOGOUT_RESP 8

typedef struct {
    uint32_t type;
    uint32_t length;
} msg_hdr;

// ===== Utils =====
static void hexdump_prefix(const unsigned char *buf, size_t n, size_t max){
    size_t m = n < max ? n : max;
    for (size_t i=0;i<m;i++){
        fprintf(stderr, "%02X%s", buf[i], (i+1<m) ? " " : "");
    }
    if (n>max) fprintf(stderr, " ...");
}
static int send_all(int fd, const void *b, size_t n){
    size_t off=0;
    const char *p=(const char*)b;
    while(off<n){
        ssize_t w = send(fd, p+off, n-off, 0);
        if (w<=0) return -1;
        off += (size_t)w;
    }
    return 0;
}
static int recv_all(int fd, void *b, size_t n){
    size_t off=0;
    char *p=(char*)b;
    while(off<n){
        ssize_t r = recv(fd, p+off, n-off, 0);
        if (r<=0) return -1;
        off += (size_t)r;
    }
    return 0;
}
static int send_hdr(int fd, uint32_t type, uint32_t length){
    msg_hdr h;
    h.type = htonl(type);
    h.length = htonl(length);
    return send_all(fd, &h, sizeof(h));
}
static int recv_hdr(int fd, msg_hdr *out){
    msg_hdr h;
    if (recv_all(fd, &h, sizeof(h))<0) return -1;
    out->type = ntohl(h.type);
    out->length = ntohl(h.length);
    return 0;
}
static void vernam_xor(unsigned char *buf, size_t n, const char *key){
    size_t klen = strlen(key);
    if (klen==0) return;
    for (size_t i=0;i<n;i++) buf[i] ^= (unsigned char)key[i % klen];
}
static void print_byte_bits(unsigned char b);
static void print_vernam_debug(const unsigned char *plain, const unsigned char *cipher, size_t len, const char *key);
static uint64_t htonll_u64(uint64_t x){
    uint32_t hi = htonl((uint32_t)(x >> 32));
    uint32_t lo = htonl((uint32_t)(x & 0xFFFFFFFFULL));
    return (((uint64_t)hi) << 32) | lo;
}

// ===== Protocol actions =====
static int send_login(int sock, const char *user, const char *pass){
    // payload: ulen(2) | plen(2) | u | p
    uint16_t ulen = (uint16_t)strlen(user);
    uint16_t plen = (uint16_t)strlen(pass);
    uint16_t ulen_n = htons(ulen), plen_n = htons(plen);
    uint32_t payload_len = 2+2+ulen+plen;
    if (send_hdr(sock, MSG_LOGIN_REQ, payload_len)<0) return -1;
    if (send_all(sock, &ulen_n, 2)<0) return -1;
    if (send_all(sock, &plen_n, 2)<0) return -1;
    if (ulen>0 && send_all(sock, user, ulen)<0) return -1;
    if (plen>0 && send_all(sock, pass, plen)<0) return -1;

    // resp: code(4) | msg_len(2) | msg
    msg_hdr h;
    if (recv_hdr(sock, &h) < 0) return -1;
    if (h.type != MSG_LOGIN_RESP || h.length < 6) return -1;
    uint32_t code_n;
    uint16_t ml_n;
    if (recv_all(sock, &code_n, 4) < 0) return -1;
    if (recv_all(sock, &ml_n, 2) < 0) return -1;
    uint32_t code = ntohl(code_n);
    uint16_t ml = ntohs(ml_n);
    char *msg = (char*)malloc(ml+1);
    if (!msg) return -1;
    if (ml>0 && recv_all(sock, msg, ml) < 0) { free(msg); return -1; }
    msg[ml] = '\0';
    printf("Login resp: code=%u, msg=%s\n", code, msg);
    free(msg);
    return (code==0)?0:1;
}

static int send_chat(int sock, const char *text){
    uint32_t tl = (uint32_t)strlen(text);
    if (send_hdr(sock, MSG_CHAT, 4+tl)<0) return -1;
    uint32_t tl_n=htonl(tl);
    if (send_all(sock,&tl_n,4)<0) return -1;
    if (tl>0 && send_all(sock,text,tl)<0) return -1;
    return 0;
}

static const char* basename_cross(const char *path){
    const char *s1 = strrchr(path, '/');
    const char *s2 = strrchr(path, '\\');
    if (s1 && s2) return (s1 > s2) ? s1+1 : s2+1;
    if (s1) return s1+1;
    if (s2) return s2+1;
    return path;
}

static int send_file(int sock, uint32_t type, const char *path, const char *key){
    struct stat st;
    if (stat(path, &st)!=0){ perror("stat"); return -1; }
    if (!S_ISREG(st.st_mode)){ fprintf(stderr, "Not a regular file: %s\n", path); return -1; }
    FILE *f = fopen(path,"rb"); if(!f){ perror("fopen"); return -1; }

    const char *fname = basename_cross(path);  // chỉ gửi tên file
    uint32_t name_len = (uint32_t)strlen(fname);
    uint64_t size = (uint64_t)st.st_size;
    uint32_t header_len = 4 + name_len + 8;

    fprintf(stderr, "[Vernam] Encrypting %s (%llu bytes) with key=\"%s\" (XOR). Type=%s\n",
            fname, (unsigned long long)size, VERNAM_KEY, (type==MSG_FILE_TEXT?"TEXT":"IMAGE"));

    if (send_hdr(sock, type, header_len + (uint32_t)size)<0){ fclose(f); return -1; }
    uint32_t nl_n = htonl(name_len);
    if (send_all(sock, &nl_n, 4)<0){ fclose(f); return -1; }
    if (name_len>0 && send_all(sock, fname, name_len)<0){ fclose(f); return -1; }
    uint64_t sz_n = htonll_u64(size);
    if (send_all(sock, &sz_n, 8)<0){ fclose(f); return -1; }

    unsigned char buf[BUF_SIZE];
    unsigned char plain_preview[16]; size_t plain_preview_len=0;
    unsigned char cipher_preview[16]; size_t cipher_preview_len=0;
    int preview_done = 0;

    size_t n;
    while((n=fread(buf,1,sizeof(buf),f))>0){
        if (!preview_done){
            plain_preview_len = n < sizeof(plain_preview) ? n : sizeof(plain_preview);
            memcpy(plain_preview, buf, plain_preview_len);
        }
        vernam_xor(buf, n, key); // mã hóa

        if (!preview_done){
            cipher_preview_len = plain_preview_len;
            memcpy(cipher_preview, buf, cipher_preview_len);
            fprintf(stderr, "  Plain(send)   : "); hexdump_prefix(plain_preview,  plain_preview_len, 16); fprintf(stderr, "\n");
            fprintf(stderr, "  Cipher(send)  : "); hexdump_prefix(cipher_preview, cipher_preview_len, 16); fprintf(stderr, "\n");
            /* print detailed vernam debug mapping for the preview bytes */
            print_vernam_debug(plain_preview, cipher_preview, cipher_preview_len, key);
            preview_done = 1;
        }
        if (send_all(sock, buf, n)<0){ fclose(f); return -1; }
    }
    fclose(f);

    // Read ACK
    msg_hdr h;
    if (recv_hdr(sock, &h) < 0) return -1;
    if (h.type != MSG_DATA_ACK) return -1;
    uint32_t code_n;
    uint16_t ml_n;
    if (recv_all(sock, &code_n, 4) < 0) return -1;
    if (recv_all(sock, &ml_n, 2) < 0) return -1;
    uint32_t code = ntohl(code_n);
    uint16_t ml = ntohs(ml_n);
    char *msg = (char*)malloc(ml+1);
    if (!msg) return -1;
    if (ml>0 && recv_all(sock, msg, ml) < 0) { free(msg); return -1; }
    msg[ml] = '\0';
    printf("Server ACK: code=%u, msg=%s\n", code, msg);
    free(msg);
    return (code==0)?0:-1;
}

static int send_logout(int sock){
    if (send_hdr(sock, MSG_LOGOUT, 0) < 0) return -1;
    msg_hdr h;
    if (recv_hdr(sock, &h) < 0) return -1;
    if (h.type != MSG_LOGOUT_RESP) return -1;
    uint32_t code_n;
    uint16_t ml_n;
    if (recv_all(sock, &code_n, 4) < 0) return -1;
    if (recv_all(sock, &ml_n, 2) < 0) return -1;
    uint32_t code = ntohl(code_n);
    uint16_t ml = ntohs(ml_n);
    char *msg = (char*)malloc(ml+1);
    if (!msg) return -1;
    if (ml>0 && recv_all(sock, msg, ml) < 0) { free(msg); return -1; }
    msg[ml] = '\0';
    printf("Logout resp: code=%u, msg=%s\n", code, msg);
    free(msg);
    return (code==0)?0:-1;
}

static void print_menu(void){
    puts("Menu:");
    puts("  1 <path>   - sendtxt (send text file)");
    puts("  2 <path>   - sendimg (send image file)");
    puts("  3 <msg>    - chat (send chat message)");
    puts("  4          - login (perform login again)");
    puts("  5          - logout and exit");
}

static void print_byte_bits(unsigned char b){
    for (int i=7;i>=0;i--) putc(((b>>i)&1)?'1':'0', stderr);
}

static void print_vernam_debug(const unsigned char *plain, const unsigned char *cipher, size_t len, const char *key){
    size_t klen = strlen(key);
    fprintf(stderr, "[Vernam debug] key='%s' klen=%zu\n", key, klen);
    fprintf(stderr, "Key bytes (hex):");
    for (size_t i=0;i<klen;i++) fprintf(stderr, " %02X", (unsigned char)key[i]);
    fprintf(stderr, "\nKey bits (per byte):\n");
    for (size_t i=0;i<klen;i++){
        fprintf(stderr, "  key[%zu]=%02X ", i, (unsigned char)key[i]); print_byte_bits((unsigned char)key[i]); putc('\n', stderr);
    }
    fprintf(stderr, "\n-- Mapping (first %zu bytes) --\n", len);
    for (size_t i=0;i<len;i++){
        unsigned char kb = (unsigned char)key[i % klen];
        fprintf(stderr, "[%02zu] P=%02X ", i, plain[i]); print_byte_bits(plain[i]);
        fprintf(stderr, "  K=%02X ", kb); print_byte_bits(kb);
        fprintf(stderr, "  -> C=%02X ", cipher[i]); print_byte_bits(cipher[i]);
        putc('\n', stderr);
    }
    fprintf(stderr, "-- end vernam debug --\n");
}

// ===== Main =====
int main(int argc, char *argv[]){
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <ServerIP> <PortNumber>\n", argv[0]);
        return 1;
    }
    const char *ip = argv[1];
    int port = atoi(argv[2]);
    if (port<=0 || port>65535) {
        fprintf(stderr, "Invalid port\n");
        return 1;
    }

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
        fprintf(stderr, "Invalid IP\n");
        close(sock);
        return 1;
    }
    if (connect(sock, (struct sockaddr*)&sa, sizeof(sa)) < 0) {
        perror("connect");
        close(sock);
        return 1;
    }

    // Login
    char user[128];
    char pass[128];
    printf("Username: ");
    fflush(stdout);
    if (!fgets(user, sizeof(user), stdin)) {
        close(sock);
        return 1;
    }
    printf("Password: ");
    fflush(stdout);
    if (!fgets(pass, sizeof(pass), stdin)) {
        close(sock);
        return 1;
    }
    size_t ul = strlen(user);
    while (ul>0 && (user[ul-1]=='\n' || user[ul-1]=='\r')) user[--ul] = '\0';
    size_t pl = strlen(pass);
    while (pl>0 && (pass[pl-1]=='\n' || pass[pl-1]=='\r')) pass[--pl] = '\0';
    if (send_login(sock, user, pass)!=0){ fprintf(stderr,"Login failed\n"); close(sock); return 1; }

    print_menu();

    fd_set readfds;
    int fdmax = (sock>STDIN_FILENO ? sock : STDIN_FILENO);
    for(;;){
        FD_ZERO(&readfds);
        FD_SET(STDIN_FILENO, &readfds);
        FD_SET(sock, &readfds);
        if (select(fdmax+1, &readfds, NULL, NULL, NULL) < 0){
            if (errno==EINTR) {
                continue;
            }
            perror("select");
            break;
        }
        if (FD_ISSET(STDIN_FILENO, &readfds)){
            char line[2048];
            if (!fgets(line, sizeof(line), stdin)) break;
            size_t L = strlen(line);
            while (L>0 && (line[L-1]=='\n' || line[L-1]=='\r')) line[--L] = '\0';
            /* New numeric menu commands:
               1 <path> - sendtxt
               2 <path> - sendimg
               3 <message> - chat
               4 - login (re-run login) */
            if (line[0]=='1' && (line[1]==' ' || line[1]=='\t')){
                const char *path = line+2;
                while (*path==' ' || *path=='\t') path++;
                if (send_file(sock, MSG_FILE_TEXT, path, VERNAM_KEY) < 0) fprintf(stderr, "send_file text failed\n");
            } else if (line[0]=='2' && (line[1]==' ' || line[1]=='\t')){
                const char *path = line+2;
                while (*path==' ' || *path=='\t') path++;
                if (send_file(sock, MSG_FILE_IMAGE, path, VERNAM_KEY) < 0) fprintf(stderr, "send_file image failed\n");
            } else if (line[0]=='3' && (line[1]==' ' || line[1]=='\t')){
                const char *msg = line+2;
                while (*msg==' ' || *msg=='\t') msg++;
                if (send_chat(sock, msg) < 0) fprintf(stderr, "send_chat failed\n");
            } else if (strcmp(line,"4")==0){
                /* Re-login: prompt user for credentials and call send_login */
                char user2[128], pass2[128];
                printf("Username: ");
                fflush(stdout);
                if (!fgets(user2, sizeof(user2), stdin)) { break; }
                printf("Password: ");
                fflush(stdout);
                if (!fgets(pass2, sizeof(pass2), stdin)) { break; }
                size_t ul2 = strlen(user2);
                while (ul2>0 && (user2[ul2-1]=='\n' || user2[ul2-1]=='\r')) user2[--ul2] = '\0';
                size_t pl2 = strlen(pass2);
                while (pl2>0 && (pass2[pl2-1]=='\n' || pass2[pl2-1]=='\r')) pass2[--pl2] = '\0';
                if (send_login(sock, user2, pass2) != 0) {
                    fprintf(stderr, "Login failed\n");
                    close(sock);
                    return 1;
                }
                print_menu();
            } else if (line[0]=='\0'){
                /* ignore blank */
            } else if (strcmp(line,"5")==0){
                if (send_logout(sock)==0) { break; }
            } else {
                puts("Unknown command. Type a number (1..5) to choose an action");
            }
        }
        if (FD_ISSET(sock, &readfds)){
            msg_hdr h;
            if (recv_hdr(sock, &h)<0){ puts("Disconnected"); break; }
            if (h.type==MSG_CHAT){
                // payload: sender_len(2) | txt_len(4) | sender | text
                uint16_t sl_n; uint32_t tl_n;
                if (recv_all(sock,&sl_n,2)<0) break;
                if (recv_all(sock,&tl_n,4)<0) break;
                uint16_t sl=ntohs(sl_n); uint32_t tl=ntohl(tl_n);
                char *s = (char*)malloc(sl+1);
                char *t = (char*)malloc(tl+1);
                if (!s || !t) { free(s); free(t); break; }
                if (sl>0 && recv_all(sock, s, sl) < 0) { free(s); free(t); break; }
                if (tl>0 && recv_all(sock, t, tl) < 0) { free(s); free(t); break; }
                s[sl] = '\0';
                t[tl] = '\0';
                printf("[CHAT] %s: %s\n", s, t);
                free(s); free(t);
            } else if (h.type==MSG_DATA_ACK){
                uint32_t code_n; uint16_t ml_n;
                if (recv_all(sock,&code_n,4)<0) break;
                if (recv_all(sock,&ml_n,2)<0) break;
                uint32_t code=ntohl(code_n); uint16_t ml=ntohs(ml_n);
                char *msg = (char*)malloc(ml+1);
                if (!msg) break;
                if (ml>0 && recv_all(sock, msg, ml) < 0) { free(msg); break; }
                msg[ml] = '\0';
                printf("Server ACK: code=%u, msg=%s\n", code, msg);
                free(msg);
            } else if (h.type==MSG_LOGOUT_RESP){
                uint32_t code_n; uint16_t ml_n;
                if (recv_all(sock,&code_n,4)<0) break;
                if (recv_all(sock,&ml_n,2)<0) break;
                uint32_t code=ntohl(code_n); uint16_t ml=ntohs(ml_n);
                char *msg = (char*)malloc(ml+1);
                if (!msg) break;
                if (ml>0 && recv_all(sock, msg, ml) < 0) { free(msg); break; }
                msg[ml] = '\0';
                printf("Logout resp: code=%u, msg=%s\n", code, msg);
                free(msg);
                break;
            } else if (h.length>0){
                char *tmp = (char*)malloc(h.length);
                if (tmp) {
                    recv_all(sock, tmp, h.length);
                    free(tmp);
                }
            }
        }
    }

    close(sock);
    return 0;
}
