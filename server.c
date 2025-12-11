
#include "sham.h"
#include <openssl/evp.h>
#include <openssl/md5.h>

// ---------------- Server ----------------

static FILE* logfptr = NULL;
static double g_loss_rate = 0.0;
static int g_chat_mode = 0;

// Simple receive buffer for out-of-order
typedef struct segnode {
    uint32_t seq;
    uint16_t len;
    unsigned char data[SHAM_DATA_MAX];
    struct segnode* next;
} segnode;

// Simple send buffer entry for retransmissions (chat mode)
typedef struct {
    uint32_t seq;
    uint16_t len;
    struct timeval last_tx;
    int in_use;
    unsigned char data[SHAM_DATA_MAX];
} send_buf_entry;

static void stash_insert(segnode** head, uint32_t seq, const unsigned char* data, uint16_t len) {
    segnode* n = (segnode*)malloc(sizeof(segnode));
    n->seq = seq; n->len = len; memcpy(n->data, data, len); n->next = NULL;
    if (!*head) { *head = n; return; }
    if (seq < (*head)->seq) { n->next = *head; *head = n; return; }
    segnode* cur = *head;
    while (cur->next && cur->next->seq < seq) cur = cur->next;
    n->next = cur->next; cur->next = n;
}

static uint16_t compute_window_remaining(size_t bufcap, size_t used) {
    size_t avail = (used >= bufcap)? 0 : (bufcap - used);
    if (avail > 0xffff) avail = 0xffff;
    return (uint16_t)avail;
}

static int send_packet(int sock, const struct sockaddr_in* caddr, sham_packet* p) {
    ssize_t n = sendto(sock, p, sizeof(struct sham_header)+p->h.len, 0,
                       (const struct sockaddr*)caddr, sizeof(*caddr));
    return (n>=0)?0:-1;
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

// -------------- Handshake (server) --------------
static int server_handshake(int sock, struct sockaddr_in* client_addr, uint32_t* out_my_isn, uint32_t* out_peer_next) {
    // wait for SYN
    while (1) {
        sham_packet r; struct sockaddr_in from;
        if (recv_packet(sock, &r, &from)==0) {
            uint16_t flags = N16(r.h.flags);
            if (flags & SHAM_FLAG_SYN) {
                uint32_t cseq = N32(r.h.seq_num);
                sham_logf(logfptr, "RCV SYN SEQ=%u", cseq);
                // reply SYN-ACK
                uint32_t myisn = sham_isn();
                *out_my_isn = myisn;
                *out_peer_next = cseq + 1;
                sham_packet p; memset(&p,0,sizeof(p));
                fill_hdr(&p, myisn, cseq+1, SHAM_FLAG_SYN|SHAM_FLAG_ACK, 8192, 0);
                if (send_packet(sock, &from, &p)<0) return -1;
                sham_logf(logfptr, "SND SYN-ACK SEQ=%u ACK=%u", myisn, cseq+1);
                // wait for final ACK
                struct timeval start; gettimeofday(&start,NULL);
                while (1) {
                    sham_packet fin; struct sockaddr_in fr2;
                    if (recv_packet(sock, &fin, &fr2)==0) {
                        uint16_t fl = N16(fin.h.flags);
                        if ((fl & SHAM_FLAG_ACK) && !(fl & SHAM_FLAG_SYN)) {
                            sham_logf(logfptr, "RCV SYN-ACK");
                            memcpy(client_addr, &fr2, sizeof(*client_addr));
                            return 0;
                        }
                    } else {
                        struct timeval now; gettimeofday(&now,NULL);
                        if (tvdiff_us(now,start) > 2000000) {
                            sham_logf(logfptr, "TIMEOUT SEQ=%u", myisn);
                            sham_logf(logfptr, "RETX DATA SEQ=%u LEN=0", myisn);
                            if (send_packet(sock, &from, &p)<0) return -1;
                            gettimeofday(&start,NULL);
                        }
                        usleep(1000);
                    }
                }
            }
        } else {
            usleep(1000);
        }
    }
    return -1;
}

// -------------- Close (server) --------------
static int server_close_conn(int sock, struct sockaddr_in* caddr, uint32_t* my_seq, uint32_t* peer_next) {
    // Wait for FIN, ACK it, then send FIN, wait for ACK
    int got_peer_fin = 0; int acked_our_fin = 0;
    uint32_t myfinseq = 0;
    struct timeval close_start; gettimeofday(&close_start,NULL);
    
    while (!(got_peer_fin && acked_our_fin)) {
        struct timeval now; gettimeofday(&now,NULL);
        // Add timeout for close to prevent hanging
        if (tvdiff_us(now, close_start) > 5000000) { // 5 second timeout
            sham_logf(logfptr, "CLOSE TIMEOUT - forcing exit");
            return 0;
        }
        
        sham_packet r; struct sockaddr_in from;
        if (recv_packet(sock, &r, &from)==0) {
            uint16_t fl = N16(r.h.flags);
            if (fl & SHAM_FLAG_FIN) {
                uint32_t s = N32(r.h.seq_num);
                sham_logf(logfptr, "RCV FIN SEQ=%u", s);
                // ACK it
                sham_packet a; memset(&a,0,sizeof(a));
                *peer_next = s+1;
                fill_hdr(&a, *my_seq, *peer_next, SHAM_FLAG_ACK, 8192, 0);
                send_packet(sock, caddr, &a);
                sham_logf(logfptr, "SND FIN-ACK");
                got_peer_fin = 1;
                // then send our FIN
                sham_packet f; memset(&f,0,sizeof(f));
                myfinseq = *my_seq;
                fill_hdr(&f, myfinseq, *peer_next, SHAM_FLAG_FIN, 8192, 0);
                send_packet(sock, caddr, &f);
                sham_logf(logfptr, "SND FIN SEQ=%u", myfinseq);
                *my_seq += 1;
            } else if (fl & SHAM_FLAG_ACK) {
                uint32_t ack = N32(r.h.ack_num);
                sham_logf(logfptr, "RCV ACK=%u", ack);
                if (myfinseq && ack == myfinseq+1) {
                    acked_our_fin = 1;
                }
            }
        } else {
            usleep(1000);
        }
    }
    return 0;
}

// -------------- MD5 of file --------------
static int print_md5_file(const char* path) {
    FILE* f = fopen(path, "rb"); if (!f) return -1;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const EVP_MD* md = EVP_md5();
    EVP_DigestInit_ex(ctx, md, NULL);
    unsigned char buf[4096];
    size_t r;
    while ((r = fread(buf,1,sizeof(buf),f)) > 0) {
        EVP_DigestUpdate(ctx, buf, r);
    }
    unsigned char out[EVP_MAX_MD_SIZE]; unsigned int outlen=0;
    EVP_DigestFinal_ex(ctx, out, &outlen);
    EVP_MD_CTX_free(ctx);
    fclose(f);
    printf("MD5: ");
    for (unsigned int i=0;i<outlen;i++) printf("%02x", out[i]);
    printf("\n");
    fflush(stdout);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: ./server <port> [--chat] [loss_rate]\n");
        return 1;
    }
    int port = atoi(argv[1]);
    if (argc >= 3 && strcmp(argv[2],"--chat")==0) {
        g_chat_mode = 1;
        if (argc >= 4) g_loss_rate = atof(argv[3]);
    } else {
        if (argc >= 3) g_loss_rate = atof(argv[2]);
    }

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock<0){perror("socket"); return 1;}
    struct sockaddr_in saddr; memset(&saddr,0,sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(port);
    saddr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(sock, (struct sockaddr*)&saddr, sizeof(saddr))<0) { perror("bind"); return 1; }

    logfptr = sham_open_logfile("server");
    srand((unsigned)time(NULL));

    struct sockaddr_in client_addr; memset(&client_addr,0,sizeof(client_addr));
    uint32_t my_seq=0, peer_next=0;
    if (server_handshake(sock, &client_addr, &my_seq, &peer_next)<0) {
        fprintf(stderr, "Handshake failed\n"); return 1;
    }

    // Consume one sequence number for our SYN
    my_seq += 1;

    sham_set_nonblock(sock);

    if (g_chat_mode) {
        // Chat loop
        sham_set_nonblock(STDIN_FILENO);
        uint32_t ack_next = peer_next; // next expected from client after SYN (what we expect to receive)
        uint16_t my_window_cap = 8192;
        size_t used_buf = 0; // not tracking a real recv buffer; advertise full cap
        uint32_t my_next_seq = my_seq; // track our sending sequence

        // Track peer's advertised receive window for our sends
        uint16_t peer_advertised_win = 0; // 0 means unknown/unlimited (we'll still bound by our packet size)

        // Send buffer for retransmissions
        send_buf_entry sbuf[SHAM_SENDER_WIN_PKTS];
        memset(sbuf, 0, sizeof(sbuf));

        while (1) {
            // Compute earliest timeout among in-flight packets to drive select() timeout
            struct timeval now; gettimeofday(&now,NULL);
            long min_wait = SHAM_RTO_US;
            for (int i=0; i<SHAM_SENDER_WIN_PKTS; i++) if (sbuf[i].in_use) {
                long left = SHAM_RTO_US - tvdiff_us(now, sbuf[i].last_tx);
                if (left < min_wait) min_wait = left;
            }
            if (min_wait < 0) min_wait = 0;

            fd_set rfds; FD_ZERO(&rfds);
            FD_SET(sock, &rfds); FD_SET(STDIN_FILENO, &rfds);
            struct timeval tv; tv.tv_sec = min_wait/1000000; tv.tv_usec = min_wait%1000000;
            int nf = (sock>STDIN_FILENO? sock:STDIN_FILENO)+1;
            int sel = select(nf, &rfds, NULL, NULL, &tv);
            if (sel<0 && errno!=EINTR) { perror("select"); break; }

            // Retransmissions on timeout
            gettimeofday(&now,NULL);
            for (int i=0; i<SHAM_SENDER_WIN_PKTS; i++) if (sbuf[i].in_use) {
                if (tvdiff_us(now, sbuf[i].last_tx) >= SHAM_RTO_US) {
                    sham_packet p; memset(&p,0,sizeof(p));
                    uint32_t seq = sbuf[i].seq;
                    // Advertise our receive window; ack what we've cumulatively received
                    uint16_t win = compute_window_remaining(my_window_cap, used_buf);
                    fill_hdr(&p, seq, ack_next, SHAM_FLAG_ACK, win, sbuf[i].len);
                    memcpy(p.data, sbuf[i].data, sbuf[i].len);
                    sham_logf(logfptr, "TIMEOUT SEQ=%u", seq);
                    sham_logf(logfptr, "RETX DATA SEQ=%u LEN=%u", seq, sbuf[i].len);
                    send_packet(sock, &client_addr, &p);
                    gettimeofday(&sbuf[i].last_tx,NULL);
                }
            }

            if (sel>0 && FD_ISSET(sock,&rfds)) {
                sham_packet r; struct sockaddr_in from;
                while (recv_packet(sock, &r, &from)==0) {
                    uint16_t flags = N16(r.h.flags);
                    uint16_t len = N16(r.h.len);
                    uint16_t win = N16(r.h.window_size);
                    if (flags & SHAM_FLAG_FIN) {
                        uint32_t s = N32(r.h.seq_num);
                        sham_logf(logfptr, "RCV FIN SEQ=%u", s);
                        // ACK it
                        sham_packet a; memset(&a,0,sizeof(a));
                        peer_next = s+1;
                        fill_hdr(&a, my_next_seq, peer_next, SHAM_FLAG_ACK, compute_window_remaining(my_window_cap, used_buf), 0);
                        send_packet(sock, &client_addr, &a);
                        sham_logf(logfptr, "SND FIN-ACK");
                        // Then send our FIN and wait for ACK
                        sham_packet f; memset(&f,0,sizeof(f));
                        fill_hdr(&f, my_next_seq, peer_next, SHAM_FLAG_FIN, compute_window_remaining(my_window_cap, used_buf), 0);
                        send_packet(sock, &client_addr, &f);
                        sham_logf(logfptr, "SND FIN SEQ=%u", my_next_seq);
                        my_next_seq += 1;
                        
                        // Wait for ACK of our FIN - simplified close
                        struct timeval close_start; gettimeofday(&close_start,NULL);
                        while (1) {
                            struct timeval now; gettimeofday(&now,NULL);
                            if (tvdiff_us(now, close_start) > 2000000) break; // 2s timeout
                            
                            sham_packet r2; struct sockaddr_in from2;
                            if (recv_packet(sock, &r2, &from2)==0) {
                                uint16_t fl2 = N16(r2.h.flags);
                                if (fl2 & SHAM_FLAG_ACK) {
                                    uint32_t ack = N32(r2.h.ack_num);
                                    sham_logf(logfptr, "RCV ACK=%u", ack);
                                    if (ack == my_next_seq) break; // Got ACK for our FIN
                                }
                            } else {
                                usleep(1000);
                            }
                        }
                        goto end_chat;
                    }
                    if (len>0) {
                        // Simulate loss for DATA only
                        if (g_loss_rate>0.0 && (sham_frand() < g_loss_rate)) {
                            sham_logf(logfptr, "DROP DATA SEQ=%u", N32(r.h.seq_num));
                            continue;
                        }
                        sham_logf(logfptr, "RCV DATA SEQ=%u LEN=%u", N32(r.h.seq_num), len);
                        // In-order accept
                        uint32_t recv_seq = N32(r.h.seq_num);
                        if (recv_seq == ack_next) {
                            // Add "Client: " prefix to received messages
                            write(STDOUT_FILENO, "Client: ", 8);
                            write(STDOUT_FILENO, r.data, len);
                            fflush(stdout); // Ensure immediate output
                            ack_next += len;
                        } else {
                            sham_logf(logfptr, "OUT-OF-ORDER: got SEQ=%u, expected=%u", recv_seq, ack_next);
                        }
                        // send cumulative ACK
                        sham_packet a; memset(&a,0,sizeof(a));
                        uint16_t win = compute_window_remaining(my_window_cap, used_buf);
                        fill_hdr(&a, my_next_seq, ack_next, SHAM_FLAG_ACK, win, 0);
                        send_packet(sock, &client_addr, &a);
                        sham_logf(logfptr, "SND ACK=%u WIN=%u", ack_next, win);
                    }
                    if (flags & SHAM_FLAG_ACK) {
                        uint32_t ack = N32(r.h.ack_num);
                        sham_logf(logfptr, "RCV ACK=%u", ack);
                        // Track peer window advertisement changes
                        if (win != peer_advertised_win) {
                            peer_advertised_win = win;
                            sham_logf(logfptr, "FLOW WIN UPDATE=%u", win);
                        }
                        // Free any send buffers fully acknowledged
                        for (int i=0; i<SHAM_SENDER_WIN_PKTS; i++) if (sbuf[i].in_use) {
                            if (sbuf[i].seq + sbuf[i].len <= ack) sbuf[i].in_use = 0;
                        }
                    }
                }
            }
            if (sel>0 && FD_ISSET(STDIN_FILENO,&rfds)) {
                unsigned char line[SHAM_DATA_MAX];
                ssize_t r = read(STDIN_FILENO, line, sizeof(line));
                if (r>0) {
                    // Check for /quit command (handle both "/quit" and "/quit\n")
                    if (r >= 5) {
                        char check_buf[SHAM_DATA_MAX + 1];
                        memcpy(check_buf, line, r);
                        check_buf[r] = '\0';
                        if (strstr(check_buf, "/quit") != NULL) {
                            // initiate close - send FIN first
                            sham_packet f; memset(&f,0,sizeof(f));
                            uint32_t our_fin_seq = my_next_seq;
                            fill_hdr(&f, our_fin_seq, ack_next, SHAM_FLAG_FIN, compute_window_remaining(8192,0), 0);
                            send_packet(sock, &client_addr, &f);
                            sham_logf(logfptr, "SND FIN SEQ=%u", our_fin_seq);
                            my_next_seq += 1;
                            
                            // 4-way close: wait for ACK of our FIN, then peer FIN, then send ACK
                            int got_ack_for_our_fin = 0;
                            int got_peer_fin = 0;
                            struct timeval close_start; gettimeofday(&close_start,NULL);
                            
                            while (!(got_ack_for_our_fin && got_peer_fin)) {
                                struct timeval now; gettimeofday(&now,NULL);
                                if (tvdiff_us(now, close_start) > 3000000) { // 3s timeout
                                    sham_logf(logfptr, "CLOSE TIMEOUT - forcing exit");
                                    break;
                                }
                                
                                sham_packet r2; struct sockaddr_in from2;
                                if (recv_packet(sock, &r2, &from2)==0) {
                                    uint16_t fl2 = N16(r2.h.flags);
                                    uint32_t seq2 = N32(r2.h.seq_num);
                                    uint32_t ack2 = N32(r2.h.ack_num);
                                    
                                    if (fl2 & SHAM_FLAG_ACK) {
                                        sham_logf(logfptr, "RCV ACK=%u", ack2);
                                        if (ack2 == our_fin_seq + 1) {
                                            got_ack_for_our_fin = 1;
                                        }
                                    }
                                    if (fl2 & SHAM_FLAG_FIN) {
                                        sham_logf(logfptr, "RCV FIN SEQ=%u", seq2);
                                        // ACK their FIN
                                        sham_packet a; memset(&a,0,sizeof(a));
                                        fill_hdr(&a, my_next_seq, seq2 + 1, SHAM_FLAG_ACK, compute_window_remaining(8192,0), 0);
                                        send_packet(sock, &client_addr, &a);
                                        sham_logf(logfptr, "SND FIN-ACK");
                                        got_peer_fin = 1;
                                    }
                                } else {
                                    usleep(1000);
                                }
                            }
                            break;
                        }
                    }
                    // Respect peer's advertised window: ensure we don't exceed it with bytes in flight
                    size_t inflight = 0;
                    for (int i=0; i<SHAM_SENDER_WIN_PKTS; i++) if (sbuf[i].in_use) inflight += sbuf[i].len;
                    if (peer_advertised_win && inflight + (size_t)r > peer_advertised_win) {
                        // Defer send this cycle; drop input if buffer full (simple shell)
                        continue;
                    }
                    int idx = -1; for (int i=0;i<SHAM_SENDER_WIN_PKTS;i++) if (!sbuf[i].in_use){idx=i;break;}
                    if (idx < 0) {
                        // No space in send buffer; skip this input chunk (or could retry next loop)
                        continue;
                    }
                    sbuf[idx].in_use = 1;
                    sbuf[idx].seq = my_next_seq;
                    sbuf[idx].len = (uint16_t)r;
                    memcpy(sbuf[idx].data, line, r);
                    gettimeofday(&sbuf[idx].last_tx,NULL);

                    sham_packet p; memset(&p,0,sizeof(p));
                    uint16_t win_send = compute_window_remaining(my_window_cap, used_buf);
                    fill_hdr(&p, sbuf[idx].seq, ack_next, SHAM_FLAG_ACK, win_send, sbuf[idx].len);
                    memcpy(p.data, sbuf[idx].data, sbuf[idx].len);
                    sham_logf(logfptr, "SND DATA SEQ=%u LEN=%u", sbuf[idx].seq, sbuf[idx].len);
                    send_packet(sock, &client_addr, &p);
                    my_next_seq += sbuf[idx].len;
                }
            }
        }
end_chat:
        if (logfptr) fclose(logfptr);
        return 0;
    }

    // -------- File mode --------
    char outname[256]="received.bin";
    int outname_set = 0;
    FILE* out = NULL;

    uint32_t ack_next = peer_next;
    uint16_t my_window_cap = 65535;
    size_t used_buf = 0;
    segnode* stash = NULL;

    while (1) {
        sham_packet r; struct sockaddr_in from;
        if (recv_packet(sock, &r, &from)==0) {
            uint16_t flags = N16(r.h.flags);
            uint16_t len = N16(r.h.len);
            uint32_t seq = N32(r.h.seq_num);

            if (flags & SHAM_FLAG_FIN) {
                sham_logf(logfptr, "RCV FIN SEQ=%u", seq);
                // ACK it
                sham_packet a; memset(&a,0,sizeof(a));
                peer_next = seq + 1;
                fill_hdr(&a, my_seq, peer_next, SHAM_FLAG_ACK, compute_window_remaining(my_window_cap, used_buf), 0);
                send_packet(sock, &from, &a);
                sham_logf(logfptr, "SND FIN-ACK");
                // then send own FIN
                sham_packet f; memset(&f,0,sizeof(f));
                fill_hdr(&f, my_seq, peer_next, SHAM_FLAG_FIN, compute_window_remaining(my_window_cap, used_buf), 0);
                send_packet(sock, &from, &f);
                sham_logf(logfptr, "SND FIN SEQ=%u", my_seq);
                my_seq += 1;
                break;
            }

            if (flags & SHAM_FLAG_ACK) {
                sham_logf(logfptr, "RCV ACK=%u", N32(r.h.ack_num));
            }

            if (len>0) {
                // Simulate drop on DATA only
                if (g_loss_rate>0.0 && sham_frand() < g_loss_rate) {
                    sham_logf(logfptr, "DROP DATA SEQ=%u", seq);
                    continue;
                }

                sham_logf(logfptr, "RCV DATA SEQ=%u LEN=%u", seq, len);
                // First logical packet must be the filename, at seq == ack_next
                if (!outname_set) {
                    if (seq == ack_next) {
                        size_t n = (len<sizeof(outname)-1)?len:(sizeof(outname)-1);
                        memcpy(outname, r.data, n);
                        outname[n] = 0;
                        outname_set = 1;
                        out = fopen(outname, "wb");
                        if (!out) out = fopen("received.bin","wb"), strncpy(outname,"received.bin",sizeof(outname));
                        ack_next += len;

                        // After establishing filename, flush any stashed contiguous data
                        segnode* cur = stash;
                        segnode* prev = NULL;
                        while (cur) {
                            if (cur->seq == ack_next) {
                                fwrite(cur->data,1,cur->len,out);
                                ack_next += cur->len;
                                if (prev) prev->next = cur->next; else stash = cur->next;
                                segnode* tmp = cur; cur = cur->next; free(tmp);
                                continue;
                            }
                            prev = cur; cur = cur->next;
                        }
                    } else if (seq > ack_next) {
                        // Wait for the true first packet (filename) and stash later ones
                        sham_logf(logfptr, "OUT-OF-ORDER (awaiting filename): got SEQ=%u, expected=%u", seq, ack_next);
                        stash_insert(&stash, seq, r.data, len);
                    } else {
                        // Duplicate/old before start; ignore
                    }
                } else {
                    if (seq == ack_next) {
                        fwrite(r.data,1,len,out);
                        ack_next += len;
                        // flush stash
                        segnode* cur = stash;
                        segnode* prev = NULL;
                        while (cur) {
                            if (cur->seq == ack_next) {
                                fwrite(cur->data,1,cur->len,out);
                                ack_next += cur->len;
                                if (prev) prev->next = cur->next; else stash = cur->next;
                                segnode* tmp = cur; cur = cur->next; free(tmp);
                                continue;
                            }
                            prev = cur; cur = cur->next;
                        }
                    } else if (seq > ack_next) {
                        stash_insert(&stash, seq, r.data, len);
                    } else {
                        // duplicate, ignore
                    }
                }
                uint16_t win = compute_window_remaining(my_window_cap, used_buf);
                sham_packet a; memset(&a,0,sizeof(a));
                fill_hdr(&a, my_seq, ack_next, SHAM_FLAG_ACK, win, 0);
                send_packet(sock, &from, &a);
                sham_logf(logfptr, "SND ACK=%u WIN=%u", ack_next, win);
            }
        } else {
            usleep(1000);
        }
    }

    if (out) fclose(out);
    print_md5_file(outname);
    if (logfptr) fclose(logfptr);
    return 0;
}
