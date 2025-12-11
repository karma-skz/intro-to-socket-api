
CC=gcc
CFLAGS=-O2 -Wall -Wextra
LDFLAGS=-lcrypto

all: client server

client: client.c sham.h
	$(CC) $(CFLAGS) client.c -o client $(LDFLAGS)

server: server.c sham.h
	$(CC) $(CFLAGS) server.c -o server $(LDFLAGS)

clean:
	rm -f client server *.o client_log.txt server_log.txt received.bin
