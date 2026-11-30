// IT4062 - Week 7 - Hai Anh 20226010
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
#include <openssl/sha.h>

#define TYPE_CTRL_LOGIN_REQ   1
#define TYPE_CTRL_LOGIN_RESP  2
#define TYPE_DATA_FILE_TEXT   3
#define TYPE_DATA_FILE_IMAGE  4
#define TYPE_DATA_ACK         5

#define ALGO_NONE  0
#define ALGO_SHA256 1

#define MAX_ACCOUNTS 1024
#define BUF_SIZE 8192

typedef struct {
    char user[64];
    char pass[128]; // plaintext cho Week 7
    int status;     // 1 active, 0 blocked
    int wrong;      // số lần sai trong phiên server hiện tại
} account_t;

static int recv_all(int fd, void *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, (char*)buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}
static int send_all(int fd, const void *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, (const char*)buf + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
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

static int load_accounts(const char *path, account_t *arr, int *n){
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int cnt = 0;
    while (!feof(f) && cnt < MAX_ACCOUNTS) {
        char u[64], p[128]; int st;
        if (fscanf(f, "%63s %127s %d", u, p, &st) == 3) {
            strncpy(arr[cnt].user, u, 63); arr[cnt].user[63] = '\0';
            strncpy(arr[cnt].pass, p, 127); arr[cnt].pass[127] = '\0';
            arr[cnt].status = st;
            arr[cnt].wrong = 0;
            cnt++;
        } else {
            char tmp[512];
            if (!fgets(tmp, sizeof(tmp), f)) break;
        }
    }
    fclose(f);
    *n = cnt;
    return 0;
}
static int save_accounts(const char *path, account_t *arr, int n){
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    for (int i=0;i<n;i++) fprintf(f, "%s %s %d\n", arr[i].user, arr[i].pass, arr[i].status);
    fclose(f);
    return 0;
}
static int find_account(account_t *arr, int n, const char *user){
    for (int i=0;i<n;i++) if (strcmp(arr[i].user, user)==0) return i;
    return -1;
}

static int send_login_resp(int fd, uint32_t code, const char *msg){
    uint32_t type = htonl(TYPE_CTRL_LOGIN_RESP);
    uint32_t name_len = htonl(0);
    uint64_t data_len = htonll(4 + 2 + (uint64_t)strlen(msg));
    uint32_t algo = htonl(ALGO_NONE);
    uint32_t reserved = 0;

    if (send_all(fd, &type, 4)<0) return -1;
    if (send_all(fd, &name_len, 4)<0) return -1;
    if (send_all(fd, &data_len, 8)<0) return -1;
    if (send_all(fd, &algo, 4)<0) return -1;
    if (send_all(fd, &reserved, 4)<0) return -1;

    uint32_t code_n = htonl(code);
    uint16_t ml = (uint16_t)strlen(msg);
    uint16_t ml_n = htons(ml);
    if (send_all(fd, &code_n, 4)<0) return -1;
    if (send_all(fd, &ml_n, 2)<0) return -1;
    if (ml>0 && send_all(fd, msg, ml)<0) return -1;
    return 0;
}
static int send_data_ack(int fd, uint32_t code, const char *msg){
    uint32_t type = htonl(TYPE_DATA_ACK);
    uint32_t name_len = htonl(0);
    uint64_t data_len = htonll(4 + 2 + (uint64_t)strlen(msg));
    uint32_t algo = htonl(ALGO_NONE);
    uint32_t reserved = 0;
    if (send_all(fd, &type, 4)<0) return -1;
    if (send_all(fd, &name_len, 4)<0) return -1;
    if (send_all(fd, &data_len, 8)<0) return -1;
    if (send_all(fd, &algo, 4)<0) return -1;
    if (send_all(fd, &reserved, 4)<0) return -1;
    uint32_t code_n = htonl(code);
    uint16_t ml = (uint16_t)strlen(msg);
    uint16_t ml_n = htons(ml);
    if (send_all(fd, &code_n, 4)<0) return -1;
    if (send_all(fd, &ml_n, 2)<0) return -1;
    if (ml>0 && send_all(fd, msg, ml)<0) return -1;
    return 0;
}

int main(int argc, char *argv[]){
    if (argc != 2){
        fprintf(stderr, "Usage: %s <PortNumber>\n", argv[0]);
        return 1;
    }
    int port = atoi(argv[1]);
    if (port <= 0 || port > 65535){ fprintf(stderr, "Invalid port\n"); return 1; }

    account_t acc[MAX_ACCOUNTS]; int acc_n = 0;
    if (load_accounts("account.txt", acc, &acc_n) != 0){
        fprintf(stderr, "Cannot open account.txt\n");
        return 1;
    }

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0){ perror("socket"); return 1; }
    int opt=1; setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr; memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);
    if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr))<0){ perror("bind"); return 1; }
    if (listen(listen_fd, 8)<0){ perror("listen"); return 1; }
    printf("HW7 TCP server listening on port %d\n", port);

    for(;;){
        struct sockaddr_in cli; socklen_t clen = sizeof(cli);
        int fd = accept(listen_fd, (struct sockaddr*)&cli, &clen);
        if (fd < 0){ perror("accept"); continue; }
        printf("Connected: %s:%d\n", inet_ntoa(cli.sin_addr), ntohs(cli.sin_port));

        int logged_in = 0;
        int acc_idx = -1;

        for(;;){
            uint32_t type_n, name_len_n; uint64_t data_len_n; uint32_t algo_n, reserved_n;
            if (recv_all(fd, &type_n, 4)<0) goto end_conn;
            if (recv_all(fd, &name_len_n, 4)<0) goto end_conn;
            if (recv_all(fd, &data_len_n, 8)<0) goto end_conn;
            if (recv_all(fd, &algo_n, 4)<0) goto end_conn;
            if (recv_all(fd, &reserved_n, 4)<0) goto end_conn;
            uint32_t type = ntohl(type_n);
            uint32_t name_len = ntohl(name_len_n);
            uint64_t data_len = ntohll(data_len_n);
            uint32_t algo = ntohl(algo_n); (void)algo;

            if (!logged_in){
                if (type != TYPE_CTRL_LOGIN_REQ){
                    send_login_resp(fd, 3, "Please login first");
                    continue;
                }
                if (data_len < 4) { send_login_resp(fd, 3, "Bad login payload"); continue; }
                uint16_t ulen_n, plen_n;
                if (recv_all(fd, &ulen_n, 2)<0) goto end_conn;
                if (recv_all(fd, &plen_n, 2)<0) goto end_conn;
                uint16_t ulen = ntohs(ulen_n);
                uint16_t plen = ntohs(plen_n);
                if (data_len != (uint64_t)(4 + ulen + plen)) { send_login_resp(fd, 3, "Bad lengths");
                    // drain phần còn lại (nếu có)
                    size_t drain = (size_t)data_len; char tmp[1024];
                    while (drain>0){ size_t c = drain>sizeof(tmp)?sizeof(tmp):drain; if (recv_all(fd,tmp,c)<0) goto end_conn; drain -= c; }
                    continue;
                }
                char *ubuf = (char*)malloc(ulen+1);
                char *pbuf = (char*)malloc(plen+1);
                if (!ubuf || !pbuf){ free(ubuf); free(pbuf); goto end_conn; }
                if (recv_all(fd, ubuf, ulen)<0){ free(ubuf); free(pbuf); goto end_conn; }
                if (recv_all(fd, pbuf, plen)<0){ free(ubuf); free(pbuf); goto end_conn; }
                ubuf[ulen]='\0'; pbuf[plen]='\0';

                int idx = find_account(acc, acc_n, ubuf);
                if (idx < 0){
                    send_login_resp(fd, 1, "Account not found");
                } else if (acc[idx].status == 0){
                    send_login_resp(fd, 2, "Account not ready");
                } else if (strcmp(acc[idx].pass, pbuf) == 0){
                    logged_in = 1; acc_idx = idx; acc[idx].wrong = 0;
                    send_login_resp(fd, 0, "OK");
                } else {
                    acc[idx].wrong++;
                    if (acc[idx].wrong >= 3){
                        acc[idx].status = 0;
                        save_accounts("account.txt", acc, acc_n);
                        send_login_resp(fd, 4, "Account is blocked");
                    } else {
                        send_login_resp(fd, 3, "Not OK");
                    }
                }
                free(ubuf); free(pbuf);
                continue;
            }

            // Đã login: nhận file text/ảnh
            if (type == TYPE_DATA_FILE_TEXT || type == TYPE_DATA_FILE_IMAGE){
                // filename
                char *fname = NULL;
                if (name_len > 0){
                    fname = (char*)malloc(name_len+1);
                    if (!fname) goto end_conn;
                    if (recv_all(fd, fname, name_len)<0){ free(fname); goto end_conn; }
                    fname[name_len]='\0';
                }
                uint32_t chlen_n; if (recv_all(fd, &chlen_n, 4)<0){ free(fname); goto end_conn; }
                uint32_t chlen = ntohl(chlen_n);
                unsigned char *expect = (unsigned char*)malloc(chlen);
                if (!expect){ free(fname); goto end_conn; }
                if (recv_all(fd, expect, chlen)<0){ free(fname); free(expect); goto end_conn; }

                char outname[1500];
                snprintf(outname, sizeof(outname), "recv_%s", (fname && fname[0])? fname : "file.bin");
                FILE *f = fopen(outname, "wb");
                if (!f){ perror("fopen"); free(fname); free(expect); goto end_conn; }
                SHA256_CTX ctx; SHA256_Init(&ctx);
                uint64_t remain = data_len;
                char buf[BUF_SIZE];
                while (remain > 0){
                    size_t chunk = (remain > BUF_SIZE)? BUF_SIZE : (size_t)remain;
                    ssize_t n = recv(fd, buf, chunk, 0);
                    if (n <= 0){ perror("recv data"); fclose(f); free(fname); free(expect); goto end_conn; }
                    fwrite(buf, 1, (size_t)n, f);
                    SHA256_Update(&ctx, buf, (size_t)n);
                    remain -= (uint64_t)n;
                }
                fclose(f);
                unsigned char got[SHA256_DIGEST_LENGTH];
                SHA256_Final(got, &ctx);

                int ok = (chlen == SHA256_DIGEST_LENGTH) && (memcmp(got, expect, SHA256_DIGEST_LENGTH) == 0);
                free(fname); free(expect);

                if (ok){
                    send_data_ack(fd, 0, "OK");
                } else {
                    send_data_ack(fd, 1, "Checksum mismatch");
                }
            } else if (type == TYPE_CTRL_LOGIN_REQ){
                send_login_resp(fd, 3, "Already logged in");
            } else {
                send_data_ack(fd, 2, "Unknown packet type");
            }
        }

end_conn:
        close(fd);
        printf("Disconnected\n");
    }

    close(listen_fd);
    return 0;
}
