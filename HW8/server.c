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

#define MAX_CLIENTS FD_SETSIZE
#define BUF_SIZE 8192
#define VERNAM_KEY "20226010"   // khóa Vernam = MSSV

// Message types
#define MSG_LOGIN_REQ   1
#define MSG_LOGIN_RESP  2
#define MSG_CHAT        3
#define MSG_FILE_TEXT   4
#define MSG_FILE_IMAGE  5
#define MSG_DATA_ACK    6
#define MSG_LOGOUT      7
#define MSG_LOGOUT_RESP 8

// Login codes
#define CODE_OK         0
#define CODE_NOT_FOUND  1
#define CODE_BLOCKED    2
#define CODE_NOT_OK     3

typedef struct {
    uint32_t type;   // host order
    uint32_t length; // payload length
} msg_hdr;

typedef struct {
    char user[64];
    char pass[128];
    int  status; // 1 active, 0 blocked
    int  wrong;  // wrong attempts (in memory)
} account_t;

typedef struct {
    int  fd;
    int  logged_in;
    char user[64];
} client_t;

static void hexdump_prefix(const unsigned char *buf, size_t n, size_t max){
    size_t m = n < max ? n : max;
    for (size_t i=0;i<m;i++){
        fprintf(stderr, "%02X%s", buf[i], (i+1<m) ? " " : "");
    }
    if (n>max) fprintf(stderr, " ...");
}
static void vernam_xor(unsigned char *buf, size_t n, const char *key){
    size_t klen = strlen(key);
    if (klen==0) return;
    for (size_t i=0;i<n;i++) buf[i] ^= (unsigned char)key[i % klen];
}
static int send_all(int fd, const void *b, size_t n){
    size_t off=0; const char *p=(const char*)b;
    while(off<n){
        ssize_t w = send(fd, p+off, n-off, 0);
        if (w<=0) return -1;
        off += (size_t)w;
    }
    return 0;
}
static int recv_all(int fd, void *b, size_t n){
    size_t off=0; char *p=(char*)b;
    while(off<n){
        ssize_t r = recv(fd, p+off, n-off, 0);
        if (r<=0) return -1;
        off += (size_t)r;
    }
    return 0;
}
static int recv_string(int fd, char **out, uint32_t len);
static int send_hdr(int fd, uint32_t type, uint32_t length){
    msg_hdr h; h.type=htonl(type); h.length=htonl(length);
    return send_all(fd, &h, sizeof(h));
}
static int recv_hdr(int fd, msg_hdr *out){
    msg_hdr h;
    if (recv_all(fd, &h, sizeof(h))<0) return -1;
    out->type = ntohl(h.type);
    out->length = ntohl(h.length);
    return 0;
}
static uint64_t ntohll_u64(uint64_t x){
    uint32_t hi = ntohl((uint32_t)(x >> 32));
    uint32_t lo = ntohl((uint32_t)(x & 0xFFFFFFFFULL));
    return (((uint64_t)hi) << 32) | lo;
}

// Account management
#define MAX_ACC 1024
static account_t accs[MAX_ACC];
static int acc_n=0;

static int load_accounts(const char *path){
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int c=0;
    while(!feof(f) && c<MAX_ACC){
        char u[64], p[128]; int st;
        if (fscanf(f, "%63s %127s %d", u, p, &st)==3){
            strncpy(accs[c].user,u,63); accs[c].user[63]='\0';
            strncpy(accs[c].pass,p,127); accs[c].pass[127]='\0';
            accs[c].status=st; accs[c].wrong=0; c++;
        } else {
            char tmp[512]; if (!fgets(tmp,sizeof(tmp),f)) break;
        }
    }
    fclose(f); acc_n=c; return 0;
}
static int save_accounts(const char *path){
    FILE *f=fopen(path,"w"); if(!f) return -1;
    for(int i=0;i<acc_n;i++) fprintf(f,"%s %s %d\n", accs[i].user, accs[i].pass, accs[i].status);
    fclose(f); return 0;
}
static int find_acc(const char *u){
    for(int i=0;i<acc_n;i++) if(strcmp(accs[i].user,u)==0) return i;
    return -1;
}

// Chat broadcast 
static void broadcast_chat(client_t *clients, int max_i, int from_fd, const char *sender, const char *text){
    
    uint16_t sl = (uint16_t)strlen(sender);
    uint32_t tl = (uint32_t)strlen(text);
    uint32_t payload_len = 2 + 4 + sl + tl;
    unsigned char *buf = (unsigned char*)malloc(payload_len);
    if(!buf) return;
    uint16_t sl_n = htons(sl);
    uint32_t tl_n = htonl(tl);
    memcpy(buf, &sl_n, 2);
    memcpy(buf+2, &tl_n, 4);
    memcpy(buf+6, sender, sl);
    memcpy(buf+6+sl, text, tl);
    for(int i=0;i<=max_i;i++){
        if (clients[i].fd>=0 && clients[i].logged_in && clients[i].fd!=from_fd){
            if (send_hdr(clients[i].fd, MSG_CHAT, payload_len)==0){
                send_all(clients[i].fd, buf, payload_len);
            }
        }
    }
    free(buf);
}

// Handlers 
static void handle_login(int cfd, client_t *clients, int max_i, client_t *cli){

    uint16_t ulen_n, plen_n;
    if (recv_all(cfd, &ulen_n, 2)<0) goto bad;
    if (recv_all(cfd, &plen_n, 2)<0) goto bad;
    uint16_t ulen = ntohs(ulen_n), plen = ntohs(plen_n);
    char *u=NULL, *p=NULL;
    if (recv_string(cfd, &u, ulen)<0) goto bad;
    if (recv_string(cfd, &p, plen)<0){ free(u); goto bad; }

    int idx = find_acc(u);
    uint32_t code=CODE_OK; const char *msg="OK";
    if (idx<0){
        code=CODE_NOT_FOUND; msg="Account not found";
    } else if (accs[idx].status==0){
        code=CODE_BLOCKED; msg="Account is blocked";
    } else if (strcmp(accs[idx].pass,p)!=0){
        accs[idx].wrong++;
        if (accs[idx].wrong>=3){ accs[idx].status=0; save_accounts("account.txt"); code=CODE_BLOCKED; msg="Account is blocked"; }
        else { code=CODE_NOT_OK; msg="Not OK"; }
    } else {
        for (int j=0;j<=max_i;j++){
            if (&clients[j] != cli && clients[j].fd>=0 && clients[j].logged_in && strcmp(clients[j].user, u)==0){
                code = CODE_NOT_OK; msg = "Already logged in";
                break;
            }
        }
        if (code==CODE_OK){
            cli->logged_in = 1;
            strncpy(cli->user, u, 63); cli->user[63]='\0';
            accs[idx].wrong=0;
        }
    }

    uint16_t ml = (uint16_t)strlen(msg); uint16_t ml_n = htons(ml);
    uint32_t code_n = htonl(code);
    uint32_t plen_len = 4 + 2 + ml;
    send_hdr(cfd, MSG_LOGIN_RESP, plen_len);
    send_all(cfd, &code_n, 4);
    send_all(cfd, &ml_n, 2);
    if (ml>0) send_all(cfd, msg, ml);

    free(u); free(p);
    return;
bad:{
    uint32_t code_n = htonl(CODE_NOT_OK);
    uint16_t ml_n = htons(11);
    send_hdr(cfd, MSG_LOGIN_RESP, 4+2+11);
    send_all(cfd, &code_n, 4);
    send_all(cfd, &ml_n, 2);
    send_all(cfd, "Bad payload", 11);
}}

static void handle_chat(int cfd, client_t *clients, int max_i, client_t *cli){

    uint32_t tl_n; if (recv_all(cfd, &tl_n, 4)<0) return;
    uint32_t tl = ntohl(tl_n);
    char *txt=NULL; if (recv_string(cfd, &txt, tl)<0) return;
    printf("[CHAT] %s: %s\n", cli->logged_in?cli->user:"<unknown>", txt);
    broadcast_chat(clients, max_i, cfd, cli->logged_in?cli->user:"unknown", txt);
    free(txt);
}

static int recv_string(int fd, char **out, uint32_t len){
    *out = (char*)malloc(len+1);
    if(!*out) return -1;
    if (recv_all(fd, *out, len)<0){ free(*out); *out=NULL; return -1; }
    (*out)[len]='\0';
    return 0;
}

static const char* basename_cross(const char *name){
    const char *s1 = strrchr(name, '/');
    const char *s2 = strrchr(name, '\\');
    const char *s = s1;
    if (s2 && (!s || s2 > s)) s = s2;
    return s ? s+1 : name;
}

static void handle_file_common(int cfd, int is_text){
    
    uint32_t nl_n; if (recv_all(cfd, &nl_n, 4)<0) return; uint32_t nl = ntohl(nl_n);
    char *name=NULL; if (recv_string(cfd, &name, nl)<0) return;
    uint64_t sz_n; if (recv_all(cfd, &sz_n, 8)<0){ free(name); return; }
    uint64_t sz = ntohll_u64(sz_n);

    const char *bn = basename_cross(name);
    char out[1024]; snprintf(out, sizeof(out), "recv_%s", bn);
    FILE *f = fopen(out, "wb"); if(!f){ perror("fopen"); free(name); return; }

    fprintf(stderr, "[Vernam] Receiving encrypted %s '%s' size=%llu bytes. Decrypting with key=\"%s\" -> %s\n",
            is_text? "TEXT":"IMAGE", bn, (unsigned long long)sz, VERNAM_KEY, out);

    unsigned char buf[BUF_SIZE];
    unsigned char cipher_preview[16]; size_t cipher_preview_len = 0;
    unsigned char plain_preview[16];  size_t plain_preview_len  = 0;
    int preview_done = 0;

    uint64_t remain = sz;
    while (remain>0){
        size_t chunk = (remain>BUF_SIZE)? BUF_SIZE : (size_t)remain;
        ssize_t r = recv(cfd, buf, chunk, 0);
        if (r<=0){ fclose(f); free(name); return; }

        if (!preview_done){
            cipher_preview_len = (size_t)r < sizeof(cipher_preview) ? (size_t)r : sizeof(cipher_preview);
            memcpy(cipher_preview, buf, cipher_preview_len);
        }

        vernam_xor(buf, (size_t)r, VERNAM_KEY);  // giải mã
        fwrite(buf, 1, (size_t)r, f);

        if (!preview_done){
            plain_preview_len = cipher_preview_len;
            memcpy(plain_preview, buf, plain_preview_len);
            fprintf(stderr, "  Cipher(recv)  : "); hexdump_prefix(cipher_preview, cipher_preview_len, 16); fprintf(stderr, "\n");
            fprintf(stderr, "  Plain(dec)    : "); hexdump_prefix(plain_preview,  plain_preview_len,  16); fprintf(stderr, "\n");
            preview_done = 1;
        }

        remain -= (uint64_t)r;
    }
    fclose(f);

    if (is_text){
        FILE *rf = fopen(out, "rb");
        if (rf){
            unsigned char pbuf[BUF_SIZE];
            printf("---- Begin recv TEXT %s ----\n", out);
            size_t n; while((n=fread(pbuf,1,sizeof(pbuf),rf))>0) fwrite(pbuf,1,n,stdout);
            printf("\n---- End recv TEXT %s ----\n", out);
            fclose(rf);
        }
    } else {
        // thử mở ảnh (nếu có môi trường GUI)
        if (fork()==0){ execlp("xdg-open","xdg-open", out, (char*)NULL); _exit(0); }
    }

    const char *msg="OK";
    uint32_t code_n = htonl(0); uint16_t ml_n = htons((uint16_t)strlen(msg));
    send_hdr(cfd, MSG_DATA_ACK, 4+2+strlen(msg));
    send_all(cfd, &code_n, 4); send_all(cfd, &ml_n, 2); send_all(cfd, msg, strlen(msg));

    free(name);
}

static void handle_logout(int cfd, client_t *cli){
    cli->logged_in=0; cli->user[0]='\0';
    const char *msg="Logged out";
    uint32_t code_n = htonl(0); uint16_t ml_n = htons((uint16_t)strlen(msg));
    send_hdr(cfd, MSG_LOGOUT_RESP, 4+2+strlen(msg));
    send_all(cfd, &code_n, 4); send_all(cfd, &ml_n, 2); send_all(cfd, msg, strlen(msg));
}

// ===== Main =====
int main(int argc, char *argv[]){
    if (argc!=2){ fprintf(stderr,"Usage: %s <PortNumber>\n", argv[0]); return 1; }
    int port = atoi(argv[1]); if (port<=0 || port>65535){ fprintf(stderr,"Invalid port\n"); return 1; }
    if (load_accounts("account.txt")!=0){ fprintf(stderr,"Cannot open account.txt\n"); return 1; }

    int lfd = socket(AF_INET, SOCK_STREAM, 0); if (lfd<0){ perror("socket"); return 1; }
    int opt=1; setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sa; memset(&sa,0,sizeof(sa));
    sa.sin_family=AF_INET; sa.sin_addr.s_addr=htonl(INADDR_ANY); sa.sin_port=htons((uint16_t)port);
    if (bind(lfd,(struct sockaddr*)&sa,sizeof(sa))<0){ perror("bind"); return 1; }
    if (listen(lfd, 16)<0){ perror("listen"); return 1; }
    printf("HW8 server listening on %d (Vernam key=\"%s\")\n", port, VERNAM_KEY);

    client_t clients[MAX_CLIENTS];
    for (int i=0;i<MAX_CLIENTS;i++){ clients[i].fd=-1; clients[i].logged_in=0; clients[i].user[0]='\0'; }

    fd_set master, readfds;
    FD_ZERO(&master); FD_SET(lfd, &master);
    int fdmax = lfd;

    for(;;){
        readfds = master;
        if (select(fdmax+1, &readfds, NULL, NULL, NULL) < 0){
            if (errno==EINTR) {
                continue;
            }
            perror("select");
            break;
        }
        if (FD_ISSET(lfd, &readfds)){
            struct sockaddr_in ca; socklen_t clen=sizeof(ca);
            int cfd = accept(lfd, (struct sockaddr*)&ca, &clen);
            if (cfd>=0){
                int added = 0;
                for (int i=0;i<MAX_CLIENTS;i++){
                    if (clients[i].fd<0){ clients[i].fd=cfd; clients[i].logged_in=0; clients[i].user[0]='\0'; added=1; break; }
                }
                if (!added){ close(cfd); }
                else {
                    FD_SET(cfd, &master); if (cfd>fdmax) fdmax=cfd;
                    printf("New client %s:%d (fd=%d)\n", inet_ntoa(ca.sin_addr), ntohs(ca.sin_port), cfd);
                }
            }
        }
        for (int i=0;i<MAX_CLIENTS;i++){
            int cfd = clients[i].fd;
            if (cfd<0) continue;
            if (FD_ISSET(cfd, &readfds)){
                msg_hdr hdr;
                if (recv_hdr(cfd, &hdr) < 0){
                    close(cfd); FD_CLR(cfd, &master); clients[i].fd=-1; clients[i].logged_in=0; clients[i].user[0]='\0';
                    continue;
                }
                switch(hdr.type){
                    case MSG_LOGIN_REQ:   handle_login(cfd, clients, MAX_CLIENTS-1, &clients[i]); break;
                    case MSG_CHAT:        handle_chat(cfd, clients, MAX_CLIENTS-1, &clients[i]); break;
                    case MSG_FILE_TEXT:   handle_file_common(cfd, 1); break;
                    case MSG_FILE_IMAGE:  handle_file_common(cfd, 0); break;
                    case MSG_LOGOUT:      handle_logout(cfd, &clients[i]); break;
                    default:
                        if (hdr.length>0){
                            char *tmp=(char*)malloc(hdr.length);
                            if (tmp){ recv_all(cfd, tmp, hdr.length); free(tmp); }
                        }
                        break;
                }
            }
        }
    }
    close(lfd);
    return 0;
}
