CC=gcc
CFLAGS=-Wall -O2
LIBS=-lcrypto -lpthread

all: server client

server: server.c common.h
	$(CC) $(CFLAGS) -o server server.c $(LIBS)

client: client.c common.h
	$(CC) $(CFLAGS) -o client client.c $(LIBS)

clean:
	rm -f server client recv_files/*