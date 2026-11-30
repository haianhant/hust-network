/* IT4062 - Week 5 - Hai Anh 20226010 */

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

#define BUFF_SIZE 2048
#define MAX_ACCOUNTS 1024

typedef struct {
  char user[64];
  char pass[128];
  int status;
} account_t;

typedef struct {
  struct sockaddr_in addr;
  int active;
  char user[64];
  int wrong;
  int logged_in;
} session_t;

static int same_peer(const struct sockaddr_in *a, const struct sockaddr_in *b) {
  return a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port;
}

static int is_alnum_only(const char *s) {
  for (const unsigned char *p = (const unsigned char *)s; *p; ++p)
    if (!isalnum(*p))
      return 0;
  return 1;
}

static int is_hex64(const char *s) {
  if (!s)
    return 0;
  size_t n = strlen(s);
  if (n != 64)
    return 0;
  for (size_t i = 0; i < n; ++i) {
    char c = s[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
      return 0;
  }
  return 1;
}

static void sha256_hex(const char *in, char *out) {
  unsigned char d[SHA256_DIGEST_LENGTH];
  SHA256((const unsigned char *)in, strlen(in), d);
  static const char *hex = "0123456789abcdef";
  for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
    out[2 * i] = hex[(d[i] >> 4) & 0xF];
    out[2 * i + 1] = hex[d[i] & 0xF];
  }
  out[64] = '\0';
}

static int load_accounts(const char *path, account_t *arr, int *n) {
  FILE *f = fopen(path, "r");
  if (!f)
    return -1;

  int cnt = 0;
  while (!feof(f) && cnt < MAX_ACCOUNTS) {
    char u[64], p[128];
    int st;
    if (fscanf(f, "%63s %127s %d", u, p, &st) == 3) {
      strncpy(arr[cnt].user, u, 63);
      arr[cnt].user[63] = '\0';
      strncpy(arr[cnt].pass, p, 127);
      arr[cnt].pass[127] = '\0';
      arr[cnt].status = st;
      cnt++;
    } else {
      char tmp[512];
      if (!fgets(tmp, sizeof(tmp), f))
        break;
    }
  }

  fclose(f);
  *n = cnt;
  return 0;
}

static int save_accounts(const char *path, account_t *arr, int n) {
  FILE *f = fopen(path, "w");
  if (!f)
    return -1;

  for (int i = 0; i < n; ++i)
    fprintf(f, "%s %s %d\n", arr[i].user, arr[i].pass, arr[i].status);

  fclose(f);
  return 0;
}

static int find_account(account_t *arr, int n, const char *user) {
  for (int i = 0; i < n; ++i)
    if (strcmp(arr[i].user, user) == 0)
      return i;
  return -1;
}

static void trim_crlf(char *s) {
  size_t n = strlen(s);
  while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r'))
    s[--n] = '\0';
}

int main(int argc, char *argv[]) {
  if (argc != 2) {
    fprintf(stderr, "Usage: %s <PortNumber>\n", argv[0]);
    return 1;
  }

  int port = atoi(argv[1]);
  if (port <= 0 || port > 65535) {
    fprintf(stderr, "Invalid port\n");
    return 1;
  }

  account_t acc[MAX_ACCOUNTS];
  int acc_n = 0;
  if (load_accounts("account.txt", acc, &acc_n) != 0) {
    fprintf(stderr, "Cannot open account.txt\n");
    return 1;
  }

  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (sock < 0) {
    perror("socket");
    return 1;
  }

  struct sockaddr_in serv;
  memset(&serv, 0, sizeof(serv));
  serv.sin_family = AF_INET;
  serv.sin_addr.s_addr = htonl(INADDR_ANY);
  serv.sin_port = htons((uint16_t)port);

  if (bind(sock, (struct sockaddr *)&serv, sizeof(serv)) < 0) {
    perror("bind");
    close(sock);
    return 1;
  }

  session_t sess;
  memset(&sess, 0, sizeof(sess));
  printf("UDP server on port %d. Accounts loaded: %d\n", port, acc_n);

  char buff[BUFF_SIZE];

  for (;;) {
    struct sockaddr_in cli;
    socklen_t clen = sizeof(cli);

    ssize_t n = recvfrom(sock, buff, BUFF_SIZE - 1, 0, (struct sockaddr *)&cli, &clen);
    if (n < 0) {
      perror("recvfrom");
      continue;
    }

    buff[n] = '\0';
    trim_crlf(buff);

    if (!sess.active || !same_peer(&sess.addr, &cli)) {
      sess.addr = cli;
      sess.active = 1;
      sess.user[0] = '\0';
      sess.wrong = 0;
      sess.logged_in = 0;
    }

    if (!sess.logged_in) {
      if (sess.user[0] == '\0') {
        // 1) username
        int idx = find_account(acc, acc_n, buff);
        if (idx < 0) {
          const char *msg = "Account not found";
          sendto(sock, msg, strlen(msg), 0, (struct sockaddr *)&cli, clen);
          continue;
        }

        if (acc[idx].status == 0) {
          const char *msg = "Account not ready";
          sendto(sock, msg, strlen(msg), 0, (struct sockaddr *)&cli, clen);
          continue;
        }

        strncpy(sess.user, buff, 63);
        sess.user[63] = '\0';

        const char *ask = "Insert password";
        sendto(sock, ask, strlen(ask), 0, (struct sockaddr *)&cli, clen);
      } else {
        // 2) password
        int idx = find_account(acc, acc_n, sess.user);
        if (idx < 0) {
          const char *msg = "Account not found";
          sendto(sock, msg, strlen(msg), 0, (struct sockaddr *)&cli, clen);
          sess.user[0] = '\0';
          continue;
        }

        int ok = 0;
        if (is_hex64(acc[idx].pass)) {
          char cand[65];
          sha256_hex(buff, cand);
          ok = (strcmp(acc[idx].pass, cand) == 0);
        } else {
          ok = (strcmp(acc[idx].pass, buff) == 0);
        }

        if (ok && acc[idx].status == 1) {
          const char *okmsg = "OK";
          sendto(sock, okmsg, strlen(okmsg), 0, (struct sockaddr *)&cli, clen);
          sess.logged_in = 1;
          sess.wrong = 0;
        } else {
          sess.wrong++;
          if (sess.wrong >= 3) {
            acc[idx].status = 0;
            save_accounts("account.txt", acc, acc_n);
            const char *blocked = "Account is blocked";
            sendto(sock, blocked, strlen(blocked), 0, (struct sockaddr *)&cli, clen);
            sess.user[0] = '\0';
            sess.wrong = 0;
            sess.logged_in = 0;
          } else {
            const char *nok = "Not OK";
            sendto(sock, nok, strlen(nok), 0, (struct sockaddr *)&cli, clen);
          }
        }
      }
    } else {
      // 3) after login
      if (strcmp(buff, "bye") == 0) {
        char bye[128];
        snprintf(bye, sizeof(bye), "Goodbye %s", sess.user);
        sendto(sock, bye, strlen(bye), 0, (struct sockaddr *)&cli, clen);
        sess.user[0] = '\0';
        sess.wrong = 0;
        sess.logged_in = 0;
      } else if (!is_alnum_only(buff) || buff[0] == '\0') {
        const char *err = "Error";
        sendto(sock, err, strlen(err), 0, (struct sockaddr *)&cli, clen);
      } else {
        //save and return hash
        int idx = find_account(acc, acc_n, sess.user);
        if (idx >= 0) {
          char hex[65];
          sha256_hex(buff, hex);
          strncpy(acc[idx].pass, hex, 127);
          acc[idx].pass[127] = '\0';
          save_accounts("account.txt", acc, acc_n);
          sendto(sock, hex, strlen(hex), 0, (struct sockaddr *)&cli, clen);
        } else {
          const char *err = "Account not found";
          sendto(sock, err, strlen(err), 0, (struct sockaddr *)&cli, clen);
        }
      }
    }
  }

  close(sock);
  return 0;
}
