#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <sys/utsname.h>
#include <sys/stat.h>

#define BUFF_SIZE 4096
#define TYPE_STRING 1
#define TYPE_FILE_TEXT 2
#define TYPE_FILE_IMAGE 3

static uint64_t htonll(uint64_t x){
    static const int num = 42;
    if (*(const char*)&num == 42) {
        return ((uint64_t)htonl((uint32_t)(x & 0xFFFFFFFFULL)) << 32) | htonl((uint32_t)(x >> 32));
    } else {
        return x;
    }
}

static int send_all(int fd, const void *buf, size_t len){
    size_t sent = 0;
    while (sent < len){
        ssize_t n = send(fd, (const char*)buf + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}
static int recv_text_reply(int fd, char *buf, size_t cap){
    ssize_t n = recv(fd, buf, cap-1, 0);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

static void make_sysinfo_txt(const char *path){
    FILE *f = fopen(path, "w");
    if (!f) return;
    struct utsname u;
    if (uname(&u) == 0){
        fprintf(f, "System: %s\nNode: %s\nRelease: %s\nVersion: %s\nMachine: %s\n",
                u.sysname, u.nodename, u.release, u.version, u.machine);
    }
    FILE *cpu = fopen("/proc/cpuinfo", "r");
    if (cpu){
        char line[1024];
        while (fgets(line, sizeof(line), cpu)){
            if (strncmp(line, "model name", 10) == 0) { fputs(line, f); break; }
        }
        fclose(cpu);
    }
    FILE *mem = fopen("/proc/meminfo", "r");
    if (mem){
        char line[1024];
        while (fgets(line, sizeof(line), mem)){
            if (strncmp(line, "MemTotal", 8) == 0) { fputs(line, f); break; }
        }
        fclose(mem);
    }
    fclose(f);
}

static void make_screenshot_png(const char *path){
    struct stat st;
    if (stat(path, &st) == 0 && st.st_size > 0) {
        return;  // giữ nguyên ảnh nếu đã có (vì em dùng wsl ạ)
    }
    
    // Cần scrot hoặc ImageMagick 'import'. Nếu thiếu cả 2, tạo placeholder.
    int rc = system("scrot -q 75 _tmp_shot.png >/dev/null 2>&1");
    if (rc != 0){
        rc = system("import -window root _tmp_shot.png >/dev/null 2>&1");
    }
    if (rc != 0){
        FILE *f = fopen(path, "wb");
        if (f){ const char* msg = "placeholder_screenshot"; fwrite(msg,1,strlen(msg),f); fclose(f); }
    } else {
        rename("_tmp_shot.png", path);
    }
}

static int send_header_and_optname(int sock, uint32_t type, const char *name, uint64_t data_len){
    uint32_t type_n = htonl(type);
    uint32_t name_len = name ? (uint32_t)strlen(name) : 0;
    uint32_t name_len_n = htonl(name_len);
    uint64_t data_len_n = htonll(data_len);
    if (send_all(sock, &type_n, sizeof(type_n))<0) return -1;
    if (send_all(sock, &name_len_n, sizeof(name_len_n))<0) return -1;
    if (send_all(sock, &data_len_n, sizeof(data_len_n))<0) return -1;
    if (name_len > 0) if (send_all(sock, name, name_len)<0) return -1;
    return 0;
}

static int send_string(int sock, const char *s){
    size_t len = strlen(s);
    if (send_header_and_optname(sock, TYPE_STRING, NULL, (uint64_t)len)<0) return -1;
    if (len > 0 && send_all(sock, s, len)<0) return -1;
    char reply[256];
    int rn = recv_text_reply(sock, reply, sizeof(reply));
    if (rn > 0) printf("Server: %s\n", reply);
    return 0;
}

static int send_file(int sock, uint32_t type, const char *path){
    FILE *f = fopen(path, "rb");
    if (!f){ perror("fopen"); return -1; }
    struct stat st; if (stat(path, &st) != 0){ perror("stat"); fclose(f); return -1; }
    if (send_header_and_optname(sock, type, path, (uint64_t)st.st_size)<0){ fclose(f); return -1; }
    char buf[BUFF_SIZE];
    size_t n;
    while ((n = fread(buf,1,sizeof(buf),f))>0){
        if (send_all(sock, buf, n)<0){ fclose(f); return -1; }
    }
    fclose(f);
    char reply[256];
    int rn = recv_text_reply(sock, reply, sizeof(reply));
    if (rn > 0) printf("Server: %s\n", reply);
    return 0;
}

int main(int argc, char *argv[]){
    if (argc != 3){
        fprintf(stderr, "Usage: %s <ServerIP> <PortNumber>\n", argv[0]);
        return 1;
    }
    const char *ip = argv[1];
    int port = atoi(argv[2]);
    if (port <= 0 || port > 65535){ fprintf(stderr, "Invalid port\n"); return 1; }

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0){ perror("socket"); return 1; }
    struct sockaddr_in serv; memset(&serv,0,sizeof(serv));
    serv.sin_family = AF_INET;
    serv.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &serv.sin_addr) != 1){ fprintf(stderr, "Invalid IP\n"); close(sock); return 1; }
    if (connect(sock, (struct sockaddr*)&serv, sizeof(serv)) < 0){ perror("connect"); close(sock); return 1; }

    for (;;){
        printf("\nMENU\n-----------------------------------\n1. Gửi xâu bất kỳ\n2. Gửi nội dung một file\nChọn: ");
        fflush(stdout);
        char line[32];
        if (!fgets(line, sizeof(line), stdin)) break;
        int choice = atoi(line);

        if (choice == 1){
            for (;;){
                char s[1024];
                printf("Nhập xâu (rỗng để thoát chế độ 1): ");
                fflush(stdout);
                if (!fgets(s, sizeof(s), stdin)) goto end;
                size_t len = strlen(s);
                while (len>0 && (s[len-1]=='\n' || s[len-1]=='\r')) s[--len] = '\0';
                if (len == 0) break;
                if (send_string(sock, s) < 0) goto end;
            }
        } else if (choice == 2) {
            char path[1024];
            printf("Nhập đường dẫn file text muốn gửi (Enter để dùng sysinfo.txt thông tin hệ thống): ");
            fflush(stdout);
            if (!fgets(path, sizeof(path), stdin)) goto end;
            size_t L = strlen(path);
            while (L>0 && (path[L-1]=='\n' || path[L-1]=='\r')) path[--L] = '\0';

            const char *txt;
            if (L == 0) {
                // Dùng sysinfo.txt nhưng CHỈ tạo nếu chưa có sẵn
                txt = "sysinfo.txt";
                struct stat st;
                if (stat(txt, &st) != 0 || st.st_size == 0) {
                    make_sysinfo_txt(txt);
                }
            } else {
                txt = path;
            }
            
            if (send_file(sock, TYPE_FILE_TEXT, txt) < 0) goto end;
            
            char ans[8];
            printf("Gửi kèm ảnh screenshot? (y/N): ");
            fflush(stdout);
            if (fgets(ans, sizeof(ans), stdin)) {
                if (ans[0]=='y' || ans[0]=='Y') {
                    const char *png = "screenshot.png";
                    make_screenshot_png(png);
                    if (send_file(sock, TYPE_FILE_IMAGE, png) < 0) goto end;
                }
            }
            printf("Đã gửi xong.\n");
        } else {
            printf("Lựa chọn không hợp lệ nha trời\n");
        }
    }
end:
    close(sock);
    return 0;
}
