// IT4062 - Week 7 - TCP Client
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
#include <sys/stat.h>
#include <openssl/sha.h>

#define TYPE_CTRL_LOGIN_REQ   1
#define TYPE_CTRL_LOGIN_RESP  2
#define TYPE_DATA_FILE_TEXT   3
#define TYPE_DATA_FILE_IMAGE  4
#define TYPE_DATA_ACK         5

#define ALGO_NONE  0
#define ALGO_SHA256 1

#define BUF_SIZE 8192

static int send_all(int fd, const void *buf, size_t len){
    size_t sent = 0;
    while (sent < len){
        ssize_t n = send(fd, (const char*)buf + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}
static int recv_all(int fd, void *buf, size_t len){
    size_t got = 0;
    while (got < len){
        ssize_t n = recv(fd, (char*)buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}
static uint64_t htonll(uint64_t x){
    static const int num = 42;
    if (*(const char*)&num == 42) {
        return ((uint64_t)htonl((uint32_t)(x & 0xFFFFFFFFULL)) << 32) | htonl((uint32_t)(x >> 32));
    } else return x;
}
static uint64_t ntohll(uint64_t x){ return htonll(x); }

static int send_login(int sock, const char *user, const char *pass){
    uint32_t type = htonl(TYPE_CTRL_LOGIN_REQ);
    uint32_t name_len = htonl(0);
    uint64_t data_len = htonll(4 + (uint64_t)strlen(user) + (uint64_t)strlen(pass));
    uint32_t algo = htonl(ALGO_NONE);
    uint32_t reserved = 0;
    if (send_all(sock, &type, 4)<0) return -1;
    if (send_all(sock, &name_len, 4)<0) return -1;
    if (send_all(sock, &data_len, 8)<0) return -1;
    if (send_all(sock, &algo, 4)<0) return -1;
    if (send_all(sock, &reserved, 4)<0) return -1;
    uint16_t ulen = (uint16_t)strlen(user), plen = (uint16_t)strlen(pass);
    uint16_t ulen_n = htons(ulen), plen_n = htons(plen);
    if (send_all(sock, &ulen_n, 2)<0) return -1;
    if (send_all(sock, &plen_n, 2)<0) return -1;
    if (ulen>0 && send_all(sock, user, ulen)<0) return -1;
    if (plen>0 && send_all(sock, pass, plen)<0) return -1;

    // read CTRL_LOGIN_RESP
    uint32_t t2_n, nl2_n; uint64_t dl2_n; uint32_t algo2_n, res2_n;
    if (recv_all(sock, &t2_n, 4)<0) return -1;
    if (recv_all(sock, &nl2_n, 4)<0) return -1;
    if (recv_all(sock, &dl2_n, 8)<0) return -1;
    if (recv_all(sock, &algo2_n, 4)<0) return -1;
    if (recv_all(sock, &res2_n, 4)<0) return -1;
    uint32_t t2 = ntohl(t2_n);
    if (t2 != TYPE_CTRL_LOGIN_RESP) return -1;
    uint32_t code_n; uint16_t ml_n;
    if (recv_all(sock, &code_n, 4)<0) return -1;
    if (recv_all(sock, &ml_n, 2)<0) return -1;
    uint32_t code = ntohl(code_n);
    uint16_t ml = ntohs(ml_n);
    char *msg = (char*)malloc(ml+1);
    if (!msg) return -1;
    if (ml>0 && recv_all(sock, msg, ml)<0){ free(msg); return -1; }
    msg[ml] = '\0';
    printf("Login resp: code=%u, msg=%s\n", code, msg);
    free(msg);
    return (code==0)? 0 : 1;
}

static int send_file(int sock, uint32_t type, const char *path){
    struct stat st;
    if (stat(path, &st) != 0){ perror("stat"); return -1; }
    if (!S_ISREG(st.st_mode)){ fprintf(stderr, "Not a regular file: %s\n", path); return -1; }
    FILE *f = fopen(path, "rb"); if (!f){ perror("fopen"); return -1; }

    // Compute SHA-256
    unsigned char digest[SHA256_DIGEST_LENGTH];
    {
        SHA256_CTX ctx; SHA256_Init(&ctx);
        char buf[BUF_SIZE];
        size_t n;
        while ((n = fread(buf,1,sizeof(buf),f))>0) SHA256_Update(&ctx, buf, n);
        SHA256_Final(digest, &ctx);
        fseek(f, 0, SEEK_SET);
    }

    // header
    uint32_t type_n = htonl(type);
    uint32_t name_len_n = htonl((uint32_t)strlen(path));
    uint64_t data_len_n = htonll((uint64_t)st.st_size);
    uint32_t algo_n = htonl(ALGO_SHA256);
    uint32_t reserved_n = 0;
    if (send_all(sock, &type_n, 4)<0){ fclose(f); return -1; }
    if (send_all(sock, &name_len_n, 4)<0){ fclose(f); return -1; }
    if (send_all(sock, &data_len_n, 8)<0){ fclose(f); return -1; }
    if (send_all(sock, &algo_n, 4)<0){ fclose(f); return -1; }
    if (send_all(sock, &reserved_n, 4)<0){ fclose(f); return -1; }

    // filename
    if (strlen(path)>0 && send_all(sock, path, strlen(path))<0){ fclose(f); return -1; }
    // checksum
    uint32_t chlen = htonl(SHA256_DIGEST_LENGTH);
    if (send_all(sock, &chlen, 4)<0){ fclose(f); return -1; }
    if (send_all(sock, digest, SHA256_DIGEST_LENGTH)<0){ fclose(f); return -1; }
    // file content
    char buf[BUF_SIZE];
    size_t n;
    while ((n = fread(buf,1,sizeof(buf),f))>0){
        if (send_all(sock, buf, n) < 0){ fclose(f); return -1; }
    }
    fclose(f);

    // read DATA_ACK
    uint32_t t2_n, nl2_n; uint64_t dl2_n; uint32_t algo2_n, res2_n;
    if (recv_all(sock, &t2_n, 4)<0) return -1;
    if (recv_all(sock, &nl2_n, 4)<0) return -1;
    if (recv_all(sock, &dl2_n, 8)<0) return -1;
    if (recv_all(sock, &algo2_n, 4)<0) return -1;
    if (recv_all(sock, &res2_n, 4)<0) return -1;
    uint32_t t2 = ntohl(t2_n);
    if (t2 != TYPE_DATA_ACK){ fprintf(stderr, "Expected DATA_ACK\n"); return -1; }
    uint32_t code_n; uint16_t ml_n;
    if (recv_all(sock, &code_n, 4)<0) return -1;
    if (recv_all(sock, &ml_n, 2)<0) return -1;
    uint32_t code = ntohl(code_n);
    uint16_t ml = ntohs(ml_n);
    char *msg = (char*)malloc(ml+1);
    if (!msg) return -1;
    if (ml>0 && recv_all(sock, msg, ml)<0){ free(msg); return -1; }
    msg[ml]='\0';
    printf("Server ACK: code=%u, msg=%s\n", code, msg);
    free(msg);
    return (code==0)? 0 : -1;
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
    struct sockaddr_in serv; memset(&serv, 0, sizeof(serv));
    serv.sin_family = AF_INET;
    serv.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &serv.sin_addr) != 1){ fprintf(stderr, "Invalid IP\n"); close(sock); return 1; }
    if (connect(sock, (struct sockaddr*)&serv, sizeof(serv))<0){ perror("connect"); close(sock); return 1; }

    // login
    char user[128], pass[128];
    printf("Username: "); fflush(stdout);
    if (!fgets(user, sizeof(user), stdin)){ close(sock); return 1; }
    printf("Password: "); fflush(stdout);
    if (!fgets(pass, sizeof(pass), stdin)){ close(sock); return 1; }
    size_t ul=strlen(user); while (ul>0 && (user[ul-1]=='\n'||user[ul-1]=='\r')) user[--ul]='\0';
    size_t pl=strlen(pass); while (pl>0 && (pass[pl-1]=='\n'||pass[pl-1]=='\r')) pass[--pl]='\0';
    if (send_login(sock, user, pass) != 0){
        fprintf(stderr, "Login failed.\n");
        close(sock); return 1;
    }

    for (;;){
        printf("\nMENU (after login)\n1. Send IMAGE file (>10MB)\n2. Send TEXT file (>10MB)\n3. Quit\nChoose: ");
        fflush(stdout);
        char line[32];
        if (!fgets(line, sizeof(line), stdin)) break;
        int ch = atoi(line);
        if (ch == 3) break;

        char path[1024];
        printf("Enter file path: "); fflush(stdout);
        if (!fgets(path, sizeof(path), stdin)) break;
        size_t L = strlen(path); while (L>0 && (path[L-1]=='\n'||path[L-1]=='\r')) path[--L]='\0';

        if (ch == 1) {
            if (send_file(sock, TYPE_DATA_FILE_IMAGE, path) < 0) fprintf(stderr, "Send image failed\n");
        } else if (ch == 2) {
            if (send_file(sock, TYPE_DATA_FILE_TEXT, path) < 0) fprintf(stderr, "Send text failed\n");
        } else {
            printf("Invalid choice.\n");
        }
    }

    close(sock);
    return 0;
}
