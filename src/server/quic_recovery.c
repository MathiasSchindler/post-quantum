#include "quic_recovery.h"
#include "crypto/internal.h"

enum { NS_MS = 1000000, INITIAL_RTT = 333 * NS_MS };

void quic_recovery_init(QuicRecovery *r)
{
    crypto_wipe(r, sizeof *r);
    r->cwnd = 10 * QUIC_MTU;
    r->threshold = SIZE_MAX;
    r->max_ack_delay = 25 * NS_MS;
    r->ack_delay_exponent = 3;
}

bool quic_seen(QuicRecovery *r, QuicLevel level, uint64_t pn)
{
    QuicSpace *s = &r->space[level];
    if (!s->received || pn > s->largest) {
        uint64_t distance = pn - s->largest;
        s->received = 1 | (distance < 64 ? s->received << distance : 0);
        s->largest = pn;
        return false;
    }
    uint64_t age = s->largest - pn;
    if (age >= 64) return true;
    uint64_t bit = UINT64_C(1) << age;
    if (s->received & bit) return true;
    s->received |= bit;
    return false;
}

bool quic_emit_ack(QuicWriter *out, const QuicSpace *s)
{
    unsigned i = 0, pairs = 0;
    uint8_t ranges[128];
    QuicWriter r = {ranges, 0, sizeof ranges};
    while (i < 64 && (s->received >> i & 1)) ++i;
    unsigned first = i - 1;
    while (i < 64) {
        unsigned gap = 0, count = 0;
        while (i < 64 && !(s->received >> i & 1)) { ++gap; ++i; }
        while (i < 64 && (s->received >> i & 1)) { ++count; ++i; }
        if (count) {
            if (!quic_put(&r, gap - 1) || !quic_put(&r, count - 1)) return false;
            ++pairs;
        }
    }
    return quic_put(out, 2) && quic_put(out, s->largest) && quic_put(out, 0) &&
           quic_put(out, pairs) && quic_put(out, first) && quic_bytes(out, ranges, r.len);
}

static void lost(QuicRecovery *r, QuicSent *packet, uint64_t now)
{
    packet->active = false;
    r->in_flight -= packet->wire_bytes;
    QuicTx *item = packet->item;
    if (item && item->state == Q_SENT) {
        bool pending_copy = false;
        for (size_t i = 0; i < QUIC_SENT_SLOTS; ++i)
            if (r->sent[i].active && r->sent[i].item == item) pending_copy = true;
        if (!pending_copy) item->state = Q_PENDING;
    }
    if (packet->sent > r->recovery_start) {
        r->recovery_start = now;
        r->cwnd /= 2;
        if (r->cwnd < 2 * QUIC_MTU) r->cwnd = 2 * QUIC_MTU;
        r->threshold = r->cwnd;
    }
}

static uint64_t loss_delay(const QuicRecovery *r)
{
    uint64_t rtt = r->latest_rtt > r->smoothed_rtt ? r->latest_rtt : r->smoothed_rtt;
    uint64_t delay = rtt + rtt / 8;
    return delay < NS_MS ? NS_MS : delay;
}

static void acknowledge(QuicRecovery *r, QuicLevel level, uint64_t low, uint64_t high,
                        uint64_t *latest, uint64_t *sent, bool *any)
{
    for (size_t i = 0; i < QUIC_SENT_SLOTS; ++i) {
        QuicSent *p = &r->sent[i];
        if (!p->active || p->level != level || p->number < low || p->number > high) continue;
        if (!*any || p->number > *latest) { *latest = p->number; *sent = p->sent; }
        *any = true;
        r->in_flight -= p->wire_bytes;
        if (p->sent > r->recovery_start)
            r->cwnd += r->cwnd < r->threshold ? p->wire_bytes : QUIC_MTU * p->wire_bytes / r->cwnd;
        p->active = false;
        if (p->item) {
            QuicTx *item = p->item;
            item->state = Q_FREE;
            for (size_t j = 0; j < QUIC_SENT_SLOTS; ++j)
                if (r->sent[j].active && r->sent[j].item == item) r->sent[j].item = NULL;
        }
    }
}

bool quic_read_ack(QuicRecovery *r, QuicLevel level, uint64_t now, TlsSpan *data, bool ecn)
{
    QuicSpace *s = &r->space[level];
    uint64_t high, delay, pairs, first;
    if (!quic_varint(data, &high) || high >= s->tx_next || !quic_varint(data, &delay) ||
        !quic_varint(data, &pairs) || pairs > 128 || !quic_varint(data, &first) || first > high) return false;
    uint64_t largest = high, low = high - first, newest = 0, sent = 0;
    bool acknowledged = false;
    acknowledge(r, level, low, high, &newest, &sent, &acknowledged);
    while (pairs--) {
        uint64_t gap, range;
        if (!quic_varint(data, &gap) || low < 2 || gap > low - 2 ||
            !quic_varint(data, &range)) return false;
        high = low - 2 - gap;
        if (range > high) return false;
        low = high - range;
        acknowledge(r, level, low, high, &newest, &sent, &acknowledged);
    }
    if (ecn) for (size_t i = 0; i < 3; ++i) if (!quic_varint(data, &first)) return false;
    if (!s->has_ack || largest > s->largest_acked) s->largest_acked = largest;
    s->has_ack = true;
    if (acknowledged) {
        r->pto_count = 0;
        if (newest == largest) {
            uint64_t sample = now - sent;
            if (!sample) sample = 1;
            r->latest_rtt = sample;
            if (!r->min_rtt || sample < r->min_rtt) r->min_rtt = sample;
            if (!r->smoothed_rtt) { r->smoothed_rtt = sample; r->rtt_var = sample / 2; }
            else {
                if (level == QUIC_APP) {
                    uint64_t unit = UINT64_C(1000) << r->ack_delay_exponent;
                    uint64_t decoded = delay <= r->max_ack_delay / unit ? delay * unit : r->max_ack_delay;
                    if (sample - r->min_rtt >= decoded) sample -= decoded;
                }
                uint64_t average = r->smoothed_rtt;
                uint64_t diff = sample > average ? sample - average : average - sample;
                r->rtt_var = (3*r->rtt_var + diff) / 4;
                r->smoothed_rtt = (7*average + sample) / 8;
            }
        }
    }
    for (size_t i = 0; i < QUIC_SENT_SLOTS; ++i) {
        QuicSent *p = &r->sent[i];
        if (p->active && p->level == level && p->number < s->largest_acked &&
            (s->largest_acked - p->number >= 3 || now - p->sent >= loss_delay(r)))
            lost(r, p, now);
    }
    return true;
}

bool quic_queue(QuicRecovery *r, QuicLevel level, const uint8_t *frames, size_t n)
{
    if (n > QUIC_FRAMES) return false;
    for (size_t i = 0; i < QUIC_TX_SLOTS; ++i) {
        QuicTx *tx = &r->tx[i];
        if (tx->state != Q_FREE) continue;
        tx->state = Q_PENDING;
        tx->level = level;
        tx->len = (uint16_t)n;
        crypto_copy(tx->frames, frames, n);
        return true;
    }
    return false;
}

bool quic_note_sent(QuicRecovery *r, QuicLevel level, uint64_t pn, uint64_t now, size_t size, QuicTx *item)
{
    for (size_t i = 0; i < QUIC_SENT_SLOTS; ++i) {
        if (r->sent[i].active) continue;
        r->sent[i] = (QuicSent){pn, now, size, item, level, true};
        if (item) item->state = Q_SENT;
        r->in_flight += size;
        if (r->probe && r->probe_level == level) r->probe = false;
        return true;
    }
    return false;
}

uint64_t quic_recovery_pto(const QuicRecovery *r, QuicLevel level)
{
    uint64_t rtt = r->smoothed_rtt ? r->smoothed_rtt : INITIAL_RTT;
    uint64_t var = r->smoothed_rtt ? r->rtt_var * 4 : 2 * rtt;
    if (var < NS_MS) var = NS_MS;
    return rtt + var + (level == QUIC_APP ? r->max_ack_delay : 0);
}

static uint64_t expiry(const QuicRecovery *r, const QuicSent *p, uint64_t last)
{
    const QuicSpace *s = &r->space[p->level];
    if (s->has_ack && p->number < s->largest_acked) return p->sent + loss_delay(r);
    return last + (quic_recovery_pto(r, p->level) << r->pto_count);
}

static uint64_t last_sent(const QuicRecovery *r, QuicLevel level)
{
    uint64_t latest = 0;
    for (size_t i = 0; i < QUIC_SENT_SLOTS; ++i)
        if (r->sent[i].active && r->sent[i].level == level && r->sent[i].sent > latest)
            latest = r->sent[i].sent;
    return latest;
}

uint64_t quic_recovery_deadline(const QuicRecovery *r)
{
    uint64_t deadline = 0;
    uint64_t last[3] = {last_sent(r, QUIC_INITIAL), last_sent(r, QUIC_HANDSHAKE), last_sent(r, QUIC_APP)};
    for (size_t i = 0; i < QUIC_SENT_SLOTS; ++i) {
        if (!r->sent[i].active) continue;
        uint64_t next = expiry(r, &r->sent[i], last[r->sent[i].level]);
        if (!deadline || next < deadline) deadline = next;
    }
    return deadline;
}

void quic_recovery_tick(QuicRecovery *r, uint64_t now)
{
    QuicSent *probe = NULL;
    uint64_t last[3] = {last_sent(r, QUIC_INITIAL), last_sent(r, QUIC_HANDSHAKE), last_sent(r, QUIC_APP)};
    for (size_t i = 0; i < QUIC_SENT_SLOTS; ++i) {
        QuicSent *p = &r->sent[i];
        if (!p->active || expiry(r, p, last[p->level]) > now) continue;
        const QuicSpace *s = &r->space[p->level];
        if (s->has_ack && p->number < s->largest_acked) lost(r, p, now);
        else if (!probe || p->sent < probe->sent) probe = p;
    }
    if (probe && !r->probe) {
        if (probe->item) probe->item->state = Q_PENDING;
        r->probe = true;
        r->probe_level = probe->level;
        if (r->pto_count < 8) ++r->pto_count;
    }
}

void quic_discard(QuicRecovery *r, QuicLevel level)
{
    r->space[level].ack_pending = false;
    if (r->probe && r->probe_level == level) r->probe = false;
    for (size_t i = 0; i < QUIC_TX_SLOTS; ++i) {
        QuicTx *tx = &r->tx[i];
        if (tx->level != level) continue;
        tx->state = Q_FREE;
    }
    for (size_t i = 0; i < QUIC_SENT_SLOTS; ++i) {
        QuicSent *p = &r->sent[i];
        if (!p->active || p->level != level) continue;
        r->in_flight -= p->wire_bytes;
        p->active = false;
    }
}
