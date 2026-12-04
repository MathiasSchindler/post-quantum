#ifndef PQ_QUIC_RECOVERY_H
#define PQ_QUIC_RECOVERY_H

#include "quic_wire.h"

enum { QUIC_TX_SLOTS = 35, QUIC_SENT_SLOTS = 96, QUIC_FRAMES = 1050 };
typedef struct {
    uint64_t largest, received, tx_next, largest_acked;
    bool ack_pending, has_ack;
} QuicSpace;

typedef enum { Q_FREE, Q_PENDING, Q_SENT } QuicTxState;
typedef struct {
    uint16_t len;
    QuicTxState state;
    QuicLevel level;
    uint8_t frames[QUIC_FRAMES];
} QuicTx;

typedef struct {
    uint64_t number, sent;
    size_t wire_bytes;
    QuicTx *item;  /* NULL for a probe or when the retransmitted payload was already acknowledged. */
    QuicLevel level;
    bool active;
} QuicSent;

typedef struct {
    QuicSpace space[3];
    QuicTx tx[QUIC_TX_SLOTS];
    QuicSent sent[QUIC_SENT_SLOTS];
    uint64_t latest_rtt, smoothed_rtt, min_rtt, rtt_var, recovery_start, max_ack_delay;
    size_t cwnd, threshold, in_flight;
    unsigned pto_count, ack_delay_exponent;
    QuicLevel probe_level;
    bool probe;
} QuicRecovery;

void quic_recovery_init(QuicRecovery *r);
bool quic_seen(QuicRecovery *r, QuicLevel level, uint64_t pn);
bool quic_emit_ack(QuicWriter *out, const QuicSpace *space);
bool quic_read_ack(QuicRecovery *r, QuicLevel level, uint64_t now, TlsSpan *data, bool ecn);
bool quic_queue(QuicRecovery *r, QuicLevel level, const uint8_t *frames, size_t n);
bool quic_note_sent(QuicRecovery *r, QuicLevel level, uint64_t pn, uint64_t now, size_t size, QuicTx *item);
uint64_t quic_recovery_pto(const QuicRecovery *r, QuicLevel level);
uint64_t quic_recovery_deadline(const QuicRecovery *r);
void quic_recovery_tick(QuicRecovery *r, uint64_t now);
void quic_discard(QuicRecovery *r, QuicLevel level);

#endif
