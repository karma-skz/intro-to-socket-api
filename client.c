
#include "sham.h"
#include <openssl/evp.h> // only for symmetry; MD5 used on server

// ---------------- Client ----------------

typedef struct {
    uint32_t base_seq;         // first unacked byte (send base)
    uint32_t next_seq;         // next byte seq to send
    uint32_t peer_next_expect; // last acked (peer cumulative)
    size_t   file_size;
    size_t   bytes_sent_data;  // data bytes sent
    size_t   bytes_acked;
    size_t   flight_bytes;
    uint16_t recv_window_advertised; // last seen
} send_state;

typedef struct {
    uint32_t recv_next;       // next expected byte from peer
    uint32_t recv_window;     // bytes we can accept
} recv_state;

typedef struct {
    uint32_t seq;
    uint16_t len;
    struct timeval last_tx;
    int in_use;
    unsigned char data[SHAM_DATA_MAX];
} send_buf_entry;

static FILE* logfptr = NULL;
static double g_loss_rate = 0.0;

static void usage() {
    fprintf(stderr, "Usage:\n");
    fprintf(stderr, "  File mode: ./client <server_ip> <server_port> <input_file> <output_file_name> [loss_rate]\n");
    fprintf(stderr, "  Chat mode: ./client <server_ip> <server_port> --chat [loss_rate]\n");
}

static int send_packet(int sock, const struct sockaddr_in* saddr, sham_packet* p) {
    ssize_t n = sendto(sock, p, sizeof(struct sham_header) + p->h.len, 0,
                       (const struct sockaddr*)saddr, sizeof(*saddr));
    return (n >= 0) ? 0 : -1;
}

static int recv_packet(int sock, sham_packet* p, struct sockaddr_in* from) {
    socklen_t sl = sizeof(*from);
    ssize_t n = recvfrom(sock, p, sizeof(*p), 0, (struct sockaddr*)from, &sl);
    if (n < 0) return -1;
    return 0;
}

static void fill_hdr(sham_packet* p, uint32_t seq, uint32_t ack, uint16_t flags, uint16_t win, uint16_t len) {
    p->h.seq_num = htonl(seq);
    p->h.ack_num = htonl(ack);
    p->h.flags = htons(flags);
    p->h.window_size = htons(win);
    p->h.len = htons(len);
}

static inline uint32_t N32(uint32_t x){return ntohl(x);}
static inline uint16_t N16(uint16_t x){return ntohs(x);}

// ---------------- Handshake (client) ----------------
static int client_handshake(int sock, struct sockaddr_in* saddr,
                            send_state* ss, recv_state* rs) {
    // Send SYN
    uint32_t isn = sham_isn();
    ss->base_seq = isn;
    ss->next_seq = isn + 1; // SYN consumes one seq
    ss->peer_next_expect = 0;
    rs->recv_next = 0;
    rs->recv_window = 8192;

    sham_packet p; memset(&p,0,sizeof(p));
    fill_hdr(&p, ss->base_seq, 0, SHAM_FLAG_SYN, (uint16_t)rs->recv_window, 0);
    sham_logf(logfptr, "SND SYN SEQ=%u", ss->base_seq);
    if (send_packet(sock, saddr, &p)<0) return -1;

    // Wait for SYN-ACK
    struct timeval start; gettimeofday(&start,NULL);
    while (1) {
        struct timeval now; gettimeofday(&now,NULL);
        if (tvdiff_us(now,start) > 2000000) { // 2s
            sham_logf(logfptr, "TIMEOUT SEQ=%u", ss->base_seq);
            sham_logf(logfptr, "RETX DATA SEQ=%u LEN=0", ss->base_seq);
            if (send_packet(sock, saddr, &p)<0) return -1;
            gettimeofday(&start,NULL);
        }
        sham_packet r;
        struct sockaddr_in from;
        if (recv_packet(sock, &r, &from)==0) {
            uint16_t flags = N16(r.h.flags);
            if ((flags & SHAM_FLAG_SYN) && (flags & SHAM_FLAG_ACK)) {
                uint32_t their_isn = N32(r.h.seq_num);
                uint32_t ack = N32(r.h.ack_num);
                sham_logf(logfptr, "RCV SYN-ACK SEQ=%u ACK=%u", their_isn, ack);
                if (ack == ss->base_seq + 1) {
                    // We now expect their first data at their_isn+1
                    ss->peer_next_expect = their_isn + 1;
                    rs->recv_next = their_isn + 1;

                    // send final ACK
                    sham_packet a; memset(&a,0,sizeof(a));
                    fill_hdr(&a, ss->next_seq, ss->peer_next_expect, SHAM_FLAG_ACK, (uint16_t)rs->recv_window, 0);
                    if (send_packet(sock, saddr, &a)<0) return -1;
                    sham_logf(logfptr, "SND SYN-ACK");
                    return 0;
                }
            }
        } else {
            usleep(1000);
        }
    }
    return -1;
}

// ---------------- Close (client) ----------------
static int client_close_conn(int sock, struct sockaddr_in* saddr, send_state* ss, recv_state* rs) {
    // 4-way close: send FIN, wait ACK, wait FIN, send ACK
    sham_packet p; memset(&p,0,sizeof(p));
    fill_hdr(&p, ss->next_seq, ss->peer_next_expect, SHAM_FLAG_FIN, (uint16_t)rs->recv_window, 0);
    sham_logf(logfptr, "SND FIN SEQ=%u", ss->next_seq);
    if (send_packet(sock, saddr, &p)<0) return -1;
    uint32_t fin_seq = ss->next_seq;
    ss->next_seq += 1; // FIN consumes one

    int got_ack_for_fin = 0;
    int got_peer_fin = 0;

    struct timeval last_tx; gettimeofday(&last_tx,NULL);
    struct timeval close_start; gettimeofday(&close_start,NULL);

    while (!(got_ack_for_fin && got_peer_fin)) {
        struct timeval now; gettimeofday(&now,NULL);
        // Add timeout for close to prevent hanging
        if (tvdiff_us(now, close_start) > 5000000) { // 5 second timeout
            sham_logf(logfptr, "CLOSE TIMEOUT - forcing exit");
            return 0;
        }
        if (!got_ack_for_fin && tvdiff_us(now,last_tx) > 500000) {
            sham_logf(logfptr, "TIMEOUT SEQ=%u", fin_seq);
            sham_logf(logfptr, "RETX DATA SEQ=%u LEN=0", fin_seq);
            if (send_packet(sock, saddr, &p)<0) return -1;
            gettimeofday(&last_tx,NULL);
        }

        sham_packet r; struct sockaddr_in from;
        if (recv_packet(sock, &r, &from)==0) {
            uint16_t flags = N16(r.h.flags);
            if (flags & SHAM_FLAG_ACK) {
                uint32_t ack = N32(r.h.ack_num);
                sham_logf(logfptr, "RCV ACK=%u", ack);
                if (ack == fin_seq + 1) got_ack_for_fin = 1;
            }
            if (flags & SHAM_FLAG_FIN) {
                uint32_t s = N32(r.h.seq_num);
                sham_logf(logfptr, "RCV FIN SEQ=%u", s);
                // send ACK for their FIN
                sham_packet a; memset(&a,0,sizeof(a));
                ss->peer_next_expect = s + 1;
                fill_hdr(&a, ss->next_seq, ss->peer_next_expect, SHAM_FLAG_ACK, (uint16_t)rs->recv_window, 0);
                if (send_packet(sock, saddr, &a)<0) return -1;
                sham_logf(logfptr, "SND FIN-ACK");
                got_peer_fin = 1;
            }
        } else {
            usleep(1000);
        }
    }
    return 0;
}

// ---------------- Chat mode helpers ----------------
static int chat_loop_client(int sock, struct sockaddr_in* saddr) {
    send_state ss = {0}; recv_state rs = {0};
    logfptr = sham_open_logfile("client");
    srand((unsigned)time(NULL));
    if (client_handshake(sock, saddr, &ss, &rs) < 0) {
        fprintf(stderr, "Handshake failed\n"); return -1;
    }

    sham_set_nonblock(sock);
    sham_set_nonblock(STDIN_FILENO);

    uint16_t rcv_buf_avail = 8192;
    rs.recv_window = rcv_buf_avail;
    ss.recv_window_advertised = 0;
    
    // After handshake, we know what to expect from the server
    // rs.recv_next is already set correctly in the handshake

    // sending buffer
    send_buf_entry buf[SHAM_SENDER_WIN_PKTS]; memset(buf,0,sizeof(buf));

    int running = 1;
    while (running) {
        // prepare select timeout
        struct timeval now; gettimeofday(&now,NULL);
        long min_wait = SHAM_RTO_US;
        for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) if (buf[i].in_use) {
            long left = SHAM_RTO_US - tvdiff_us(now, buf[i].last_tx);
            if (left < min_wait) min_wait = left;
        }
        if (min_wait < 0) min_wait = 0;
        struct timeval tv; tv.tv_sec = min_wait/1000000; tv.tv_usec = min_wait%1000000;

        fd_set rfds; FD_ZERO(&rfds);
        FD_SET(STDIN_FILENO, &rfds);
        FD_SET(sock, &rfds);
        int nf = (sock>STDIN_FILENO? sock:STDIN_FILENO)+1;
        int sel = select(nf, &rfds, NULL, NULL, &tv);
        if (sel < 0 && errno!=EINTR) { perror("select"); break; }

        // retransmit if needed
        gettimeofday(&now,NULL);
        for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) if (buf[i].in_use) {
            if (tvdiff_us(now, buf[i].last_tx) >= SHAM_RTO_US) {
                sham_packet p; memset(&p,0,sizeof(p));
                uint32_t seq = buf[i].seq;
                fill_hdr(&p, seq, ss.peer_next_expect, SHAM_FLAG_ACK, rcv_buf_avail, buf[i].len);
                memcpy(p.data, buf[i].data, buf[i].len);
                sham_logf(logfptr, "TIMEOUT SEQ=%u", seq);
                sham_logf(logfptr, "RETX DATA SEQ=%u LEN=%u", seq, buf[i].len);
                send_packet(sock, saddr, &p);
                gettimeofday(&buf[i].last_tx,NULL);
            }
        }

        // incoming network
        if (sel>0 && FD_ISSET(sock, &rfds)) {
            sham_packet r; struct sockaddr_in from;
            while (recv_packet(sock, &r, &from)==0) {
                uint16_t flags = N16(r.h.flags);
                uint16_t len = N16(r.h.len);
                if (flags & SHAM_FLAG_ACK) {
                    uint32_t ack = N32(r.h.ack_num);
                    uint16_t win = N16(r.h.window_size);
                    sham_logf(logfptr, "RCV ACK=%u", ack);
                    if (win != ss.recv_window_advertised) {
                        ss.recv_window_advertised = win;
                        sham_logf(logfptr, "FLOW WIN UPDATE=%u", win);
                    }
                    // free any send buffers fully acked
                    for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) if (buf[i].in_use) {
                        if (buf[i].seq + buf[i].len <= ack) buf[i].in_use = 0;
                    }
                }
                if (flags & SHAM_FLAG_FIN) {
                    uint32_t s = N32(r.h.seq_num);
                    sham_logf(logfptr, "RCV FIN SEQ=%u", s);
                    // ACK their FIN
                    sham_packet a; memset(&a,0,sizeof(a));
                    ss.peer_next_expect = s + 1;
                    fill_hdr(&a, ss.next_seq, ss.peer_next_expect, SHAM_FLAG_ACK, rcv_buf_avail, 0);
                    send_packet(sock, saddr, &a);
                    sham_logf(logfptr, "SND FIN-ACK");
                    
                    // Now send our own FIN to complete 4-way close
                    sham_packet f; memset(&f,0,sizeof(f));
                    uint32_t our_fin_seq = ss.next_seq;
                    fill_hdr(&f, our_fin_seq, ss.peer_next_expect, SHAM_FLAG_FIN, rcv_buf_avail, 0);
                    send_packet(sock, saddr, &f);
                    sham_logf(logfptr, "SND FIN SEQ=%u", our_fin_seq);
                    ss.next_seq += 1;
                    
                    // Wait for ACK of our FIN
                    struct timeval close_start; gettimeofday(&close_start,NULL);
                    while (1) {
                        struct timeval now; gettimeofday(&now,NULL);
                        if (tvdiff_us(now, close_start) > 2000000) { // 2s timeout
                            sham_logf(logfptr, "CLOSE TIMEOUT - forcing exit");
                            break;
                        }
                        
                        sham_packet r2; struct sockaddr_in from2;
                        if (recv_packet(sock, &r2, &from2)==0) {
                            uint16_t fl2 = N16(r2.h.flags);
                            if (fl2 & SHAM_FLAG_ACK) {
                                uint32_t ack2 = N32(r2.h.ack_num);
                                sham_logf(logfptr, "RCV ACK=%u", ack2);
                                if (ack2 == our_fin_seq + 1) {
                                    break; // Got ACK for our FIN
                                }
                            }
                        } else {
                            usleep(1000);
                        }
                    }
                    
                    running = 0;
                    break;
                }
                if (len>0) {
                    // Simulate loss for DATA only
                    if (g_loss_rate>0.0 && (sham_frand() < g_loss_rate)) {
                        sham_logf(logfptr, "DROP DATA SEQ=%u", N32(r.h.seq_num));
                        continue;
                    }
                    sham_logf(logfptr, "RCV DATA SEQ=%u LEN=%u", N32(r.h.seq_num), len);
                    uint32_t recv_seq = N32(r.h.seq_num);
                    if (recv_seq == rs.recv_next) {
                        // Add "Server: " prefix to received messages
                        write(STDOUT_FILENO, "Server: ", 8);
                        write(STDOUT_FILENO, r.data, len);
                        fflush(stdout); // Ensure immediate output
                        rs.recv_next += len;
                        ss.peer_next_expect = rs.recv_next;
                    } else {
                        sham_logf(logfptr, "OUT-OF-ORDER: got SEQ=%u, expected=%u", recv_seq, rs.recv_next);
                    }
                    // Send cumulative ACK
                    sham_packet a; memset(&a,0,sizeof(a));
                    fill_hdr(&a, ss.next_seq, rs.recv_next, SHAM_FLAG_ACK, rcv_buf_avail, 0);
                    send_packet(sock, saddr, &a);
                    sham_logf(logfptr, "SND ACK=%u WIN=%u", rs.recv_next, rcv_buf_avail);
                }
            }
        }

        // stdin to send
        if (sel>0 && FD_ISSET(STDIN_FILENO, &rfds)) {
            unsigned char bufline[SHAM_DATA_MAX];
            ssize_t r = read(STDIN_FILENO, bufline, sizeof(bufline));
            if (r > 0) {
                // Check for /quit command (handle both "/quit" and "/quit\n")
                if (r >= 5) {
                    char check_buf[SHAM_DATA_MAX + 1];
                    memcpy(check_buf, bufline, r);
                    check_buf[r] = '\0';
                    if (strstr(check_buf, "/quit") != NULL) {
                        client_close_conn(sock, saddr, &ss, &rs);
                        running = 0; break;
                    }
                }
                // respect advertised window (bytes in flight ≤ win)
                size_t in_flight = 0;
                for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) if (buf[i].in_use) in_flight += buf[i].len;
                if (ss.recv_window_advertised && in_flight + (size_t)r > ss.recv_window_advertised) continue;
                int idx = -1;
                for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) if (!buf[i].in_use){idx=i;break;}
                if (idx<0) continue;
                buf[idx].in_use = 1;
                buf[idx].seq = ss.next_seq;
                buf[idx].len = (uint16_t)r;
                memcpy(buf[idx].data, bufline, r);
                gettimeofday(&buf[idx].last_tx,NULL);

                sham_packet p; memset(&p,0,sizeof(p));
                fill_hdr(&p, buf[idx].seq, rs.recv_next, SHAM_FLAG_ACK, rcv_buf_avail, buf[idx].len);
                memcpy(p.data, buf[idx].data, buf[idx].len);
                sham_logf(logfptr, "SND DATA SEQ=%u LEN=%u", buf[idx].seq, buf[idx].len);
                send_packet(sock, saddr, &p);
                ss.next_seq += buf[idx].len;
            }
        }
    }

    if (logfptr) fclose(logfptr);
    return 0;
}

// ---------------- File transfer mode ----------------

static int read_file_all(const char* path, unsigned char** out, size_t* outlen) {
    FILE* f = fopen(path, "rb"); if (!f) return -1;
    fseek(f,0,SEEK_END); long L = ftell(f); if (L<0) { fclose(f); return -1; }
    fseek(f,0,SEEK_SET);
    unsigned char* p = (unsigned char*)malloc(L? (size_t)L:1);
    if (!p){fclose(f);return -1;}
    size_t r = fread(p,1,L,f); fclose(f);
    *out = p; *outlen = r;
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 4) { usage(); return 1; }
    int chat_mode = 0;
    const char* server_ip = argv[1];
    int server_port = atoi(argv[2]);
    const char* input_file = NULL;
    const char* output_name = NULL;
    double loss_rate = 0.0;

    if (strcmp(argv[3],"--chat")==0) {
        chat_mode = 1;
        if (argc >= 5) loss_rate = atof(argv[4]);
    } else {
        if (argc < 5) { usage(); return 1; }
        input_file = argv[3];
        output_name = argv[4];
        if (argc >= 6) loss_rate = atof(argv[5]);
    }
    
    g_loss_rate = loss_rate; // Set global loss rate

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock<0){perror("socket"); return 1;}
    struct sockaddr_in saddr; memset(&saddr,0,sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(server_port);
    if (inet_pton(AF_INET, server_ip, &saddr.sin_addr) != 1) {
        fprintf(stderr, "Invalid server_ip\n"); return 1;
    }

    logfptr = sham_open_logfile("client");
    srand((unsigned)time(NULL));

    if (chat_mode) {
        return chat_loop_client(sock, &saddr);
    }

    // ----- file transfer mode -----
    // Handshake
    send_state ss={0}; recv_state rs={0};
    if (client_handshake(sock, &saddr, &ss, &rs) < 0) {
        fprintf(stderr, "Handshake failed\n"); return 1;
    }

    // Prepare data
    unsigned char* filedata=NULL; size_t flen=0;
    if (read_file_all(input_file, &filedata, &flen)<0) {
        fprintf(stderr, "Failed to read input file\n"); return 1;
    }

    // sender sliding window (packets)
    send_buf_entry buf[SHAM_SENDER_WIN_PKTS]; memset(buf,0,sizeof(buf));
    size_t offset=0;

    uint16_t rcv_buf_avail = 8192;
    rs.recv_window = rcv_buf_avail;
    ss.recv_window_advertised = 0;

    sham_set_nonblock(sock);

    // Send the output filename first
    if (output_name && output_name[0] != '\0') {
        size_t fname_len = strlen(output_name);
        if (fname_len > SHAM_DATA_MAX) fname_len = SHAM_DATA_MAX;
        int idx = 0;
        buf[idx].in_use = 1;
        buf[idx].seq = ss.next_seq;
        buf[idx].len = (uint16_t)fname_len;
        memcpy(buf[idx].data, output_name, fname_len);
        gettimeofday(&buf[idx].last_tx,NULL);

        sham_packet pfn; memset(&pfn,0,sizeof(pfn));
        fill_hdr(&pfn, buf[idx].seq, rs.recv_next, SHAM_FLAG_ACK, rcv_buf_avail, buf[idx].len);
        memcpy(pfn.data, buf[idx].data, buf[idx].len);
        sham_logf(logfptr, "SND DATA SEQ=%u LEN=%u", buf[idx].seq, buf[idx].len);
        send_packet(sock, &saddr, &pfn);
        ss.next_seq += buf[idx].len;
    }

    int done_sending = 0;
    while (1) {
        // fill window
        for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) {
            if (!buf[i].in_use && !done_sending) {
                if (offset >= flen) { done_sending = 1; break; }
                size_t chunk = flen - offset;
                if (chunk > SHAM_DATA_MAX) chunk = SHAM_DATA_MAX;

                size_t inflight=0; for (int k=0;k<SHAM_SENDER_WIN_PKTS;k++) if (buf[k].in_use) inflight+=buf[k].len;
                if (ss.recv_window_advertised && inflight + chunk > ss.recv_window_advertised) break;

                buf[i].in_use = 1;
                buf[i].seq = ss.next_seq;
                buf[i].len = (uint16_t)chunk;
                memcpy(buf[i].data, filedata+offset, chunk);
                gettimeofday(&buf[i].last_tx,NULL);

                sham_packet p; memset(&p,0,sizeof(p));
                fill_hdr(&p, buf[i].seq, rs.recv_next, SHAM_FLAG_ACK, rcv_buf_avail, buf[i].len);
                memcpy(p.data, buf[i].data, buf[i].len);
                sham_logf(logfptr, "SND DATA SEQ=%u LEN=%u", buf[i].seq, buf[i].len);
                send_packet(sock, &saddr, &p);
                ss.next_seq += buf[i].len;
                offset += chunk;
            }
        }

        // compute earliest timeout
        struct timeval now; gettimeofday(&now,NULL);
        long min_wait = SHAM_RTO_US;
        for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) if (buf[i].in_use) {
            long left = SHAM_RTO_US - tvdiff_us(now, buf[i].last_tx);
            if (left < min_wait) min_wait = left;
        }
        if (min_wait < 0) min_wait = 0;
        struct timeval tv; tv.tv_sec = min_wait/1000000; tv.tv_usec = min_wait%1000000;

        fd_set rfds; FD_ZERO(&rfds); FD_SET(sock,&rfds);
        int sel = select(sock+1, &rfds, NULL, NULL, &tv);
        if (sel < 0 && errno!=EINTR) { perror("select"); break; }

        // retransmit timers
        gettimeofday(&now,NULL);
        for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) if (buf[i].in_use) {
            if (tvdiff_us(now, buf[i].last_tx) >= SHAM_RTO_US) {
                sham_packet p; memset(&p,0,sizeof(p));
                fill_hdr(&p, buf[i].seq, rs.recv_next, SHAM_FLAG_ACK, rcv_buf_avail, buf[i].len);
                memcpy(p.data, buf[i].data, buf[i].len);
                sham_logf(logfptr, "TIMEOUT SEQ=%u", buf[i].seq);
                sham_logf(logfptr, "RETX DATA SEQ=%u LEN=%u", buf[i].seq, buf[i].len);
                send_packet(sock, &saddr, &p);
                gettimeofday(&buf[i].last_tx,NULL);
            }
        }

        // read ACKs
        if (sel>0 && FD_ISSET(sock,&rfds)) {
            sham_packet r; struct sockaddr_in from;
            while (recv_packet(sock, &r, &from)==0) {
                uint16_t flags = N16(r.h.flags);
                if (flags & SHAM_FLAG_ACK) {
                    uint32_t ack = N32(r.h.ack_num);
                    uint16_t win = N16(r.h.window_size);
                    sham_logf(logfptr, "RCV ACK=%u", ack);
                    if (win != ss.recv_window_advertised) {
                        ss.recv_window_advertised = win;
                        sham_logf(logfptr, "FLOW WIN UPDATE=%u", win);
                    }
                    for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) if (buf[i].in_use) {
                        if (buf[i].seq + buf[i].len <= ack) buf[i].in_use = 0;
                    }
                }
                if (flags & SHAM_FLAG_FIN) {
                    uint32_t s = N32(r.h.seq_num);
                    sham_logf(logfptr, "RCV FIN SEQ=%u", s);
                    sham_packet a; memset(&a,0,sizeof(a));
                    fill_hdr(&a, ss.next_seq, s+1, SHAM_FLAG_ACK, rcv_buf_avail, 0);
                    send_packet(sock, &saddr, &a);
                    sham_logf(logfptr, "SND FIN-ACK");
                    goto done_send;
                }
            }
        }

        int any_inflight = 0;
        for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) if (buf[i].in_use){ any_inflight=1; break; }
        if (done_sending && !any_inflight) break;
    }

done_send:
    // graceful close
    client_close_conn(sock, &saddr, &ss, &rs);
    if (logfptr) fclose(logfptr);
    free(filedata);
    return 0;
}
