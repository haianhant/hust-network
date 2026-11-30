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
#include <sys/time.h>

#define BUFF_SIZE 2048

static void trim_crlf(char *s) {
  size_t n = strlen(s);
  while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r'))
    s[--n] = '\0';
}

int main(int argc, char *argv[]) {
  if (argc != 3) {
    fprintf(stderr, "Usage: %s <ServerIP> <PortNumber>\n", argv[0]);
    return 1;
  }

  const char *server_ip = argv[1];
  int port = atoi(argv[2]);
  if (port <= 0 || port > 65535) {
    fprintf(stderr, "Invalid port\n");
    return 1;
  }

  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (sock < 0) {
    perror("socket");
    return 1;
  }

  struct timeval tv;
  tv.tv_sec = 10;
  tv.tv_usec = 0;
  setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  struct sockaddr_in serv;
  memset(&serv, 0, sizeof(serv));
  serv.sin_family = AF_INET;
  serv.sin_port = htons((uint16_t)port);

  if (inet_pton(AF_INET, server_ip, &serv.sin_addr) != 1) {
    fprintf(stderr, "Invalid IP\n");
    close(sock);
    return 1;
  }

  char sendbuf[BUFF_SIZE];
  char recvbuf[BUFF_SIZE];

  for (;;) {
    printf("Username (empty to quit): ");
    fflush(stdout);

    if (!fgets(sendbuf, sizeof(sendbuf), stdin))
      break;
    trim_crlf(sendbuf);
    if (sendbuf[0] == '\0')
      break;

    sendto(sock, sendbuf, strlen(sendbuf), 0, (struct sockaddr *)&serv, sizeof(serv));

    ssize_t n = recvfrom(sock, recvbuf, sizeof(recvbuf) - 1, 0, NULL, NULL);
    if (n < 0) {
      perror("recvfrom");
      continue;
    }

    recvbuf[n] = '\0';
    printf("%s\n", recvbuf);

    if (strcmp(recvbuf, "Insert password") != 0)
      continue;

    for (;;) {
      printf("Password: ");
      fflush(stdout);

      if (!fgets(sendbuf, sizeof(sendbuf), stdin))
        goto done;
      trim_crlf(sendbuf);

      sendto(sock, sendbuf, strlen(sendbuf), 0, (struct sockaddr *)&serv, sizeof(serv));

      n = recvfrom(sock, recvbuf, sizeof(recvbuf) - 1, 0, NULL, NULL);
      if (n < 0) {
        perror("recvfrom");
        continue;
      }

      recvbuf[n] = '\0';
      printf("%s\n", recvbuf);

      if (strcmp(recvbuf, "OK") == 0)
        break;

      if (strcmp(recvbuf, "Account is blocked") == 0 ||
        strcmp(recvbuf, "Account not ready") == 0 ||
        strcmp(recvbuf, "Account not found") == 0)
        goto next_user;
    }

    for (;;) {
      printf("new password (or 'bye' to logout): ");
      fflush(stdout);

      if (!fgets(sendbuf, sizeof(sendbuf), stdin))
        goto done;
      trim_crlf(sendbuf);

      sendto(sock, sendbuf, strlen(sendbuf), 0, (struct sockaddr *)&serv, sizeof(serv));

      n = recvfrom(sock, recvbuf, sizeof(recvbuf) - 1, 0, NULL, NULL);
      if (n < 0) {
        perror("recvfrom");
        continue;
      }

      recvbuf[n] = '\0';
      printf("%s\n", recvbuf);

      if (strncmp(recvbuf, "Goodbye ", 8) == 0)
        break;
    }

  next_user:
    continue;
  }

done:
  close(sock);
  return 0;
}
