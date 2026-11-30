CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -std=c11
LDLIBS ?= -lcrypto

all: server client

server: server.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

client: client.c
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f server client *.o recv_* sysinfo.txt screenshot.png
