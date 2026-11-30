//Hải Anh 20226010 - IT4062 - Week 6 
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
#include <openssl/md5.h>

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
static uint64_t ntohll(uint64_t x){ return htonll(x); }

static int recv_all(int fd, void *buf, size_t len){
    size_t got = 0;
    while (got < len){
        ssize_t n = recv(fd, (char*)buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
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

static int is_alnum_only(const char *s, size_t n){
    for (size_t i=0;i<n;i++) if(!isalnum((unsigned char)s[i])) return 0;
    return 1;
}
static void md5_hex(const unsigned char *data, size_t n, char out[33]){
    unsigned char digest[MD5_DIGEST_LENGTH];
    MD5(data, n, digest);
    static const char *hex = "0123456789abcdef";
    for (int i=0;i<MD5_DIGEST_LENGTH;i++){
        out[2*i]   = hex[(digest[i]>>4)&0xF];
        out[2*i+1] = hex[digest[i]&0xF];
    }
    out[32] = '\0';
}

int main(int argc, char *argv[]){
    if (argc != 2){
        fprintf(stderr, "Usage: %s <PortNumber>\n", argv[0]);
        return 1;
    }
    int port = atoi(argv[1]);
    if (port <= 0 || port > 65535){ fprintf(stderr, "Invalid port\n"); return 1; }

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0){ perror("socket"); return 1; }

    int opt = 1; setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr; memset(&addr,0,sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);
    if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0){ perror("bind"); return 1; }
    if (listen(listen_fd, 4) < 0){ perror("listen"); return 1; }
    printf("TCP server listening on port %d\n", port);

    for (;;){
        struct sockaddr_in cli; socklen_t clen = sizeof(cli);
        int fd = accept(listen_fd, (struct sockaddr*)&cli, &clen);
        if (fd < 0){ perror("accept"); continue; }
        printf("Connected: %s:%d\n", inet_ntoa(cli.sin_addr), ntohs(cli.sin_port));

        for (;;){
            uint32_t type_n, name_len_n; uint64_t data_len_n;
            if (recv_all(fd, &type_n, sizeof(type_n)) < 0) break;
            if (recv_all(fd, &name_len_n, sizeof(name_len_n)) < 0) break;
            if (recv_all(fd, &data_len_n, sizeof(data_len_n)) < 0) break;
            uint32_t type = ntohl(type_n);
            uint32_t name_len = ntohl(name_len_n);
            uint64_t data_len = ntohll(data_len_n);

            char name[1024] = {0};
            if (name_len > 0){
                if (name_len >= sizeof(name)) name_len = sizeof(name)-1;
                if (recv_all(fd, name, name_len) < 0) break;
                name[name_len] = '\0';
            }

            if (type == TYPE_STRING){
                char *buf = (char*)malloc(data_len+1);
                if (!buf) break;
                if (recv_all(fd, buf, data_len) < 0){ free(buf); break; }
                buf[data_len] = '\0';

                if (!is_alnum_only(buf, data_len)){
                    const char *err = "ERROR: non-alphanumeric";
                    send_all(fd, err, strlen(err));
                } else {
                    char hex[33]; md5_hex((unsigned char*)buf, data_len, hex);
                    char letters[33]={0}, digits[33]={0};
                    int lc=0, dc=0;
                    for (int i=0;i<32;i++){
                        if (isalpha((unsigned char)hex[i])) letters[lc++] = hex[i];
                        else if (isdigit((unsigned char)hex[i])) digits[dc++] = hex[i];
                    }
                    printf("MD5(hex): %s\n", hex);
                    printf("Letters: %s\n", letters);
                    printf("Digits : %s\n", digits);
                    const char *ok = "OK";
                    send_all(fd, ok, strlen(ok));
                }
                free(buf);
            } else if (type == TYPE_FILE_TEXT || type == TYPE_FILE_IMAGE){
                char path[1400];
                snprintf(path, sizeof(path), "recv_%s", (name_len>0?name:"file.bin"));
                FILE *f = fopen(path, "wb");
                if (!f){ perror("fopen"); break; }
                uint64_t remaining = data_len;
                char buf[BUFF_SIZE];
                while (remaining > 0){
                    size_t chunk = (remaining > BUFF_SIZE)? BUFF_SIZE : (size_t)remaining;
                    ssize_t n = recv(fd, buf, chunk, 0);
                    if (n <= 0){ perror("recv file"); fclose(f); goto end_conn; }
                    fwrite(buf, 1, (size_t)n, f);
                    remaining -= (uint64_t)n;
                }
                fclose(f);
                printf("Saved file: %s (%llu bytes)\n", path, (unsigned long long)data_len);
                if (type == TYPE_FILE_TEXT){
                    FILE *rf = fopen(path, "r");
                    if (rf){
                        printf("---- Begin text content ----\n");
                        int c; while ((c=fgetc(rf)) != EOF) putchar(c);
                        printf("\n---- End text content ----\n");
                        fclose(rf);
                    }
                } else {
                    pid_t pid = fork();
                    if (pid == 0){
                        execlp("xdg-open", "xdg-open", path, (char*)NULL);
                        _exit(0);
                    }
                }
                const char *ok = "OK";
                send_all(fd, ok, strlen(ok));
            } else {
                break; 
            }
        }
end_conn:
        close(fd);
        printf("Disconnected\n");
    }

    close(listen_fd);
    return 0;
}
