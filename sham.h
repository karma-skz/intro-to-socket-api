
#ifndef SHAM_H
#define SHAM_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/time.h>
#include <fcntl.h>
#include <time.h>
#include <stdarg.h>

// ---- Protocol constants ----
#define SHAM_DATA_MAX 1024
#define SHAM_FLAG_SYN 0x1
#define SHAM_FLAG_ACK 0x2
#define SHAM_FLAG_FIN 0x4

// Fixed sender window (packets)
#define SHAM_SENDER_WIN_PKTS 10
// Retransmission timeout in microseconds
#define SHAM_RTO_US 500000

// Logging
static inline int sham_logging_enabled() {
    const char *v = getenv("RUDP_LOG");
    return (v && strcmp(v,"0")!=0) ? 1 : 0;
}

static inline FILE* sham_open_logfile(const char* role) {
    if (!sham_logging_enabled()) return NULL;
    const char* name = strcmp(role,"server")==0 ? "server_log.txt" : "client_log.txt";
    FILE* f = fopen(name, "w");
    return f;
}

static inline void sham_logf(FILE* f, const char* fmt, ...) {
    if (!f) return;
    char time_buffer[64];
    struct timeval tv;
    gettimeofday(&tv, NULL);
    time_t curtime = tv.tv_sec;
    strftime(time_buffer, sizeof(time_buffer), "%Y-%m-%d %H:%M:%S", localtime(&curtime));
    fprintf(f, "[%s.%06ld] [LOG] ", time_buffer, (long)tv.tv_usec);
    va_list ap; va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fprintf(f, "\n");
    fflush(f);
}

// ---- Packet ----
#pragma pack(push,1)
struct sham_header {
    uint32_t seq_num;     // first byte seq in data
    uint32_t ack_num;     // next expected by sender of ACK (cumulative)
    uint16_t flags;       // SYN/ACK/FIN
    uint16_t window_size; // receiver available bytes
    uint16_t len;         // data length (0..1024)
};
#pragma pack(pop)

typedef struct {
    struct sham_header h;
    unsigned char data[SHAM_DATA_MAX];
} sham_packet;

// Helper for ISN
static inline uint32_t sham_isn() {
    struct timeval tv; gettimeofday(&tv, NULL);
    return (uint32_t)((tv.tv_sec ^ tv.tv_usec) & 0x7fffffff);
}

// Random float [0,1)
static inline double sham_frand() {
    return (double)rand() / (double)RAND_MAX;
}

// Set socket nonblocking
static inline int sham_set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

// Time diff in microseconds
static inline long tvdiff_us(struct timeval a, struct timeval b) {
    return (a.tv_sec - b.tv_sec)*1000000L + (a.tv_usec - b.tv_usec);
}

#endif // SHAM_H
