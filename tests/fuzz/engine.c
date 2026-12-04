#include "fuzz.h"
#include "tls_wire.h"
#include "crypto/internal.h"
#ifdef PQ_ASAN
#include "../../src/sanitizer/asan.h"
#endif

/* ---------- Raw Darwin calls not exposed by the platform layer ---------- */

enum {
    SYS_OPEN = 5, SYS_SETITIMER = 83, SYS_FTRUNCATE = 201,
    O_WRONLY = 1, O_RDWR = 2, O_CREAT = 0x200, O_TRUNC = 0x400, O_EXCL = 0x800,
    MAP_SHARED = 1, EEXIST = 17
};

/* ---------- Coverage feedback (SanitizerCoverage trace-pc / trace-cmp callbacks) ---------- */

enum { MAP_SIZE = 1 << 16, DICT_MAX = 1024, DICT_HASH = 4096, TORC = 512, TARGETS_MAX = 32, POOL_MAX = 4096 };

static uint8_t coverage[MAP_SIZE];
static uint32_t previous;

static inline uint32_t mix(uint64_t x)
{
    x ^= x >> 33;
    x *= UINT64_C(0xff51afd7ed558ccd);
    x ^= x >> 33;
    return (uint32_t)x;
}

void __sanitizer_cov_trace_pc(void);
void __sanitizer_cov_trace_pc(void)
{
    uint32_t here = mix((uintptr_t)__builtin_return_address(0)) & (MAP_SIZE - 1);
    uint8_t *cell = &coverage[here ^ previous];
    if (*cell != 255) ++*cell;
    previous = here >> 1;
}

typedef struct { uint8_t bytes[8], len; } Token;
static Token dict[DICT_MAX];
static size_t dict_count;
static uint64_t dict_seen[DICT_HASH];

static void dict_add(uint64_t value, unsigned width)
{
    uint64_t ones = width == 8 ? UINT64_MAX : (UINT64_C(1) << (8 * width)) - 1;
    if (value < 2 || value == ones || (width > 1 && value < 256 && dict_count > DICT_MAX / 2)) return;
    uint64_t key = value * 8 + width;
    uint64_t *slot = &dict_seen[mix(key) & (DICT_HASH - 1)];
    if (*slot == key || dict_count == DICT_MAX) return;
    *slot = key;
    /* Trim leading zero bytes so a 64-bit compare against 0x1302 yields a 2-byte token. */
    unsigned len = width;
    while (len > 1 && !(value >> (8 * (len - 1)))) --len;
    Token *t = &dict[dict_count++];
    t->len = (uint8_t)len;
    for (unsigned i = 0; i < len; ++i) t->bytes[i] = (uint8_t)(value >> (8 * (len - 1 - i)));
}

typedef struct { uint64_t a, b; uint8_t width; } Pair;
static Pair torc[TORC];
static size_t torc_at;

static inline void torc_add(uint64_t a, uint64_t b, uint8_t width)
{
    if (a == b) return;
    Pair *p = &torc[torc_at++ & (TORC - 1)];
    p->a = a; p->b = b; p->width = width;
}

void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b);
void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b);
void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b);
void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b);
void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b);
void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b);
void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b);
void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b);
void __sanitizer_cov_trace_switch(uint64_t value, uint64_t *cases);

void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) { (void)a; (void)b; }
void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) { torc_add(a, b, 2); }
void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) { torc_add(a, b, 4); }
void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) { torc_add(a, b, 8); }
void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b) { (void)b; dict_add(a, 1); }
void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b) { (void)b; dict_add(a, 2); }
void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b) { (void)b; dict_add(a, 4); }
void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b) { (void)b; dict_add(a, 8); }
void __sanitizer_cov_trace_switch(uint64_t value, uint64_t *cases)
{
    (void)value;
    unsigned width = (unsigned)(cases[1] / 8);
    for (uint64_t i = 0; i < cases[0]; ++i) dict_add(cases[2 + i], width ? width : 1);
}

/* ---------- Small helpers ---------- */

static void number(uint64_t n)
{
    char text[21];
    size_t at = sizeof text - 1;
    text[at] = 0;
    do { text[--at] = (char)('0' + n % 10); n /= 10; } while (n);
    report(1, text + at);
}

static void move(uint8_t *dst, const uint8_t *src, size_t n)
{
    if (dst < src) for (size_t i = 0; i < n; ++i) dst[i] = src[i];
    else for (size_t i = n; i; --i) dst[i - 1] = src[i - 1];
}

static size_t text_len(const char *s) { size_t n = 0; while (s[n]) ++n; return n; }

static bool text_eq(const uint8_t *a, size_t n, const char *b)
{
    return n == text_len(b) && crypto_equal_mask(a, (const uint8_t *)b, n) == 255;
}

static uint64_t fnv(const uint8_t *p, size_t n)
{
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * UINT64_C(0x100000001b3);
    return h;
}

static uint64_t mutation_state;
static uint64_t rnd64(void)
{
    uint64_t z = (mutation_state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}
static size_t rnd(size_t limit) { return limit ? (size_t)(rnd64() % limit) : 0; }

static uint8_t *map_anonymous(size_t size)
{
    PlatformResult r = platform_map(size);
    require(r.value >= 0, "map fuzz memory");
    return (uint8_t *)(uintptr_t)r.value;
}

/* ---------- Guard regions ---------- */

static uint64_t placement;

Guard guard_create(size_t size)
{
    size_t page = platform_page_size(), capacity = (size + page - 1) / page * page;
    uint8_t *map = map_anonymous(capacity + 2 * page);
    require(darwin_call(D_MPROTECT, (uintptr_t)map, page, 0, 0, 0, 0) == 0 &&
            darwin_call(D_MPROTECT, (uintptr_t)(map + page + capacity), page, 0, 0, 0, 0) == 0,
            "protect fuzz guard pages");
#ifdef PQ_ASAN
    asan_buffer(map, page, 0, 0);
    asan_buffer(map + page + capacity, page, 0, 0);
#endif
    return (Guard){map, map + page, NULL, capacity + 2 * page, capacity, 0};
}

/* Data sits flush against the leading or trailing guard page, alternating per call, so
 * an overread past either end faults and overwrites inside the page trip the canary. */
uint8_t *guard_prepare(Guard *g, size_t size)
{
    require(size <= g->capacity, "harness guard capacity");
#ifdef PQ_ASAN
    asan_buffer(g->base, g->capacity, 0, g->capacity);
#endif
    for (size_t i = 0; i < g->capacity; ++i) g->base[i] = 0xa5;
    g->size = size;
    size_t offset = ((placement++) ^ fuzz_parity) & 1 ? 0 : g->capacity - size;
#ifdef PQ_ASAN
    offset -= offset % ASAN_GRANULE;
    asan_buffer(g->base, g->capacity, offset, size);
#endif
    g->data = g->base + offset;
    return g->data;
}

void guard_check(const Guard *g)
{
    size_t start = (size_t)(g->data - g->base), end = start + g->size;
#ifdef PQ_ASAN
    asan_buffer(g->base, g->capacity, 0, g->capacity);
#endif
    for (size_t i = 0; i < start; ++i) require(g->base[i] == 0xa5, "buffer underwrite");
    for (size_t i = end; i < g->capacity; ++i) require(g->base[i] == 0xa5, "buffer overwrite");
#ifdef PQ_ASAN
    asan_buffer(g->base, g->capacity, start, g->size);
#endif
}

/* ---------- Files ---------- */

static int64_t open_file(const char *path, uint64_t flags)
{
    int64_t fd;
    do fd = darwin_call(SYS_OPEN, (uintptr_t)path, flags, 0644, 0, 0, 0);
    while (fd == -D_EINTR);
    return fd;
}

static bool write_all(int64_t fd, const void *data, size_t n)
{
    const uint8_t *p = data;
    while (n) {
        int64_t w = darwin_call(D_WRITE, (uint64_t)fd, (uintptr_t)p, n, 0, 0, 0);
        if (w == -D_EINTR) continue;
        if (w <= 0) return false;
        p += w;
        n -= (size_t)w;
    }
    return true;
}

static size_t frame_header(char out[64], const char *name, size_t n)
{
    size_t at = 0, len = text_len(name);
    crypto_copy((uint8_t *)out, (const uint8_t *)name, len);
    at = len;
    out[at++] = ' ';
    for (size_t d = 0, div = 1000000000; d < 10; ++d, div /= 10) out[at++] = (char)('0' + n / div % 10);
    out[at++] = '\n';
    return at;
}

/* The current input is mirrored into a shared file mapping before every execution, so a
 * trap, fault, failed property, or SIGALRM timeout leaves an exact reproducer behind. */
static uint8_t *crash_map;
static size_t crash_size;

static void crash_open(const char *path)
{
    crash_size = 5 * 16384;
    require(64 + FUZZ_INPUT_MAX + 1 <= crash_size, "crash record size");
    int64_t fd = open_file(path, O_RDWR | O_CREAT | O_TRUNC);
    require(fd >= 0, "open crash record file");
    require(darwin_call(SYS_FTRUNCATE, (uint64_t)fd, crash_size, 0, 0, 0, 0) == 0, "size crash record file");
    int64_t at = darwin_call(D_MMAP, 0, crash_size, D_PROT_READ | D_PROT_WRITE, MAP_SHARED, (uint64_t)fd, 0);
    require(at >= 0, "map crash record file");
    crash_map = (uint8_t *)(uintptr_t)at;
    darwin_call(D_CLOSE, (uint64_t)fd, 0, 0, 0, 0, 0);
}

static void crash_record(const char *name, const uint8_t *data, size_t n)
{
    if (!crash_map) return;
    char head[64];
    size_t h = frame_header(head, name, n);
    crypto_copy(crash_map, (const uint8_t *)head, h);
    crypto_copy(crash_map + h, data, n);
    crash_map[h + n] = 0;
}

static const char *out_dir;
static bool write_warned;

static void corpus_write(const char *name, const uint8_t *data, size_t n, uint64_t hash)
{
    if (!out_dir) return;
    char path[512];
    size_t at = 0, d = text_len(out_dir), t = text_len(name);
    require(d + t + 20 < sizeof path, "corpus path length");
    crypto_copy((uint8_t *)path, (const uint8_t *)out_dir, d); at = d;
    path[at++] = '/';
    crypto_copy((uint8_t *)path + at, (const uint8_t *)name, t); at += t;
    path[at++] = '/';
    for (int s = 60; s >= 0; s -= 4) path[at++] = "0123456789abcdef"[(hash >> s) & 15];
    path[at] = 0;
    int64_t fd = open_file(path, O_WRONLY | O_CREAT | O_EXCL);
    if (fd == -EEXIST) return;
    char head[64];
    size_t h = frame_header(head, name, n);
    bool ok = fd >= 0 && write_all(fd, head, h) && write_all(fd, data, n);
    if (fd >= 0) darwin_call(D_CLOSE, (uint64_t)fd, 0, 0, 0, 0, 0);
    if (!ok && !write_warned) {
        write_warned = true;
        report(2, "WARN: cannot write corpus file "); report(2, path); report(2, "\n");
    }
}

/* ---------- Corpus and execution ---------- */

typedef struct { uint32_t offset, size; } Entry;
typedef struct {
    Entry entries[POOL_MAX];
    size_t count;
    uint64_t execs, accepted, added;
    uint8_t virgin[MAP_SIZE];
} Pool;

static Pool pools[TARGETS_MAX];
static uint8_t *arena, *input_buffer;
static size_t arena_used, arena_cap = (size_t)1 << 30;
static Guard input_guard;
static uint8_t bucket[256];
static bool have_coverage;
static uint64_t exec_timeout = 10;

static void pool_add(size_t t, const uint8_t *data, size_t n)
{
    Pool *p = &pools[t];
    if (p->count == POOL_MAX || n > arena_cap - arena_used) return;
    crypto_copy(arena + arena_used, data, n);
    p->entries[p->count++] = (Entry){(uint32_t)arena_used, (uint32_t)n};
    arena_used += (n + 7) & ~(size_t)7;
}

/* Returns 2 for a new edge, 1 for a new hit-count bucket, 0 otherwise; clears the map. */
static unsigned novelty(uint8_t *virgin)
{
    unsigned result = 0;
    uint64_t *words = (uint64_t *)(void *)coverage;
    for (size_t w = 0; w < MAP_SIZE / 8; ++w) {
        if (!words[w]) continue;
        for (size_t i = w * 8; i < w * 8 + 8; ++i) {
            uint8_t b = bucket[coverage[i]];
            if (b & virgin[i]) {
                if (virgin[i] == 0xff) result = 2;
                else if (!result) result = 1;
                virgin[i] &= (uint8_t)~b;
            }
        }
        words[w] = 0;
    }
    previous = 0;
    return result;
}

static size_t edges(const uint8_t *virgin)
{
    size_t n = 0;
    for (size_t i = 0; i < MAP_SIZE; ++i) n += virgin[i] != 0xff;
    return n;
}

struct DarwinTimeval { int64_t sec; int32_t usec, pad; };
struct DarwinItimer { struct DarwinTimeval interval, value; };

static bool execute(size_t t, const uint8_t *data, size_t n)
{
    const FuzzTarget *target = &fuzz_targets[t];
    require(n <= target->max && n <= FUZZ_INPUT_MAX, "input within target limit");
    crash_record(target->name, data, n);
    fuzz_begin(fnv(data, n) ^ (t * UINT64_C(0x9e3779b97f4a7c15)));
    placement = 0;
    uint8_t *p = guard_prepare(&input_guard, n);
    crypto_copy(p, data, n);
    struct DarwinItimer timer = {{0, 0, 0}, {(int64_t)exec_timeout, 0, 0}};
    darwin_call(SYS_SETITIMER, 0, (uintptr_t)&timer, 0, 0, 0, 0);
    previous = 0;
    bool accepted = target->run(p, n);
    guard_check(&input_guard);
    require(crypto_equal_mask(p, data, n) == 255, "target does not modify its input");
    ++pools[t].execs;
    pools[t].accepted += accepted;
    return accepted;
}

/* ---------- Mutator ---------- */

static size_t block(size_t limit)
{
    if (!limit) return 0;
    static const size_t caps[] = {8, 32, 128};
    size_t r = rnd(4), cap = r < 3 ? caps[r] : limit;
    return 1 + rnd(cap < limit ? cap : limit);
}

static void store(uint8_t *p, uint64_t v, unsigned width, bool big)
{
    for (unsigned i = 0; i < width; ++i)
        p[big ? width - 1 - i : i] = (uint8_t)(v >> (8 * i));
}

static uint64_t load(const uint8_t *p, unsigned width, bool big)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < width; ++i) v |= (uint64_t)p[big ? width - 1 - i : i] << (8 * i);
    return v;
}

static size_t insert(uint8_t *buf, size_t n, size_t max, size_t at, const uint8_t *src, size_t len)
{
    if (len > max - n) len = max - n;
    if (!len) return n;
    move(buf + at + len, buf + at, n - at);
    move(buf + at, src, len);
    return n + len;
}

static size_t mutate(size_t t, uint8_t *buf, size_t n, size_t max)
{
    static const int64_t interesting[] = {-128, -1, 0, 1, 16, 32, 64, 100, 127, 128, 255, 256, 512, 1000,
                                         1024, 4096, 16383, 16384, 32767, 32768, 65535, 65536, 0x7fffffff,
                                         (int64_t)0x80000000u, (int64_t)0xffffffffu, (int64_t)1 << 62};
    static uint8_t scratch[256];
    unsigned stack = 1u << (1 + rnd(4));
    const Pool *pool = &pools[t];
    for (unsigned s = 0; s < stack; ++s) {
        switch (rnd(17)) {
        case 0: if (n) buf[rnd(n)] ^= (uint8_t)(1u << rnd(8)); break;
        case 1: if (n) buf[rnd(n)] = (uint8_t)rnd64(); break;
        case 2: case 3: case 4: {
            unsigned width = 1u << rnd(4);
            if (n < width) break;
            store(buf + rnd(n - width + 1), (uint64_t)interesting[rnd(sizeof interesting / sizeof interesting[0])],
                  width, rnd64() & 1);
            break;
        }
        case 5: case 6: {
            unsigned width = 1u << rnd(3);
            if (n < width) break;
            size_t at = rnd(n - width + 1);
            bool big = rnd64() & 1;
            uint64_t delta = 1 + rnd(35);
            uint64_t v = load(buf + at, width, big);
            store(buf + at, rnd64() & 1 ? v + delta : v - delta, width, big);
            break;
        }
        case 7: {
            if (n < 2) break;
            size_t len = block(n - 1), at = rnd(n - len + 1);
            move(buf + at, buf + at + len, n - at - len);
            n -= len;
            break;
        }
        case 8: {
            if (!n) break;
            size_t len = block(n), from = rnd(n - len + 1);
            if (len > sizeof scratch) len = sizeof scratch;
            crypto_copy(scratch, buf + from, len);
            if (rnd64() & 1) for (size_t i = 0; i < len; ++i) scratch[i] = scratch[0];
            n = insert(buf, n, max, rnd(n + 1), scratch, len);
            break;
        }
        case 9: {
            if (n < 2) break;
            size_t len = block(n / 2 ? n / 2 : 1), from = rnd(n - len + 1), to = rnd(n - len + 1);
            move(buf + to, buf + from, len);
            break;
        }
        case 10: case 11: {
            if (!dict_count) break;
            const Token *tok = &dict[rnd(dict_count)];
            uint8_t bytes[8];
            bool reverse = rnd64() & 1;
            for (size_t i = 0; i < tok->len; ++i) bytes[i] = tok->bytes[reverse ? tok->len - 1 - i : i];
            if (rnd64() & 1) n = insert(buf, n, max, rnd(n + 1), bytes, tok->len);
            else if (n >= tok->len) crypto_copy(buf + rnd(n - tok->len + 1), bytes, tok->len);
            break;
        }
        case 12: {
            const Pair *p = &torc[rnd(torc_at < TORC ? (torc_at ? torc_at : 1) : TORC)];
            if (!p->width || n < p->width) break;
            bool big = rnd64() & 1;
            size_t start = rnd(n - p->width + 1);
            for (size_t k = 0; k + p->width <= n; ++k) {
                size_t at = (start + k) % (n - p->width + 1);
                uint64_t v = load(buf + at, p->width, big);
                if (v == p->a) { store(buf + at, p->b, p->width, big); break; }
                if (v == p->b) { store(buf + at, p->a, p->width, big); break; }
            }
            break;
        }
        case 13: {
            if (pool->count < 2) break;
            const Entry *e = &pool->entries[rnd(pool->count)];
            const uint8_t *other = arena + e->offset;
            if (e->size < 2 || n < 2) break;
            size_t cut = 1 + rnd(n - 1), from = rnd(e->size), len = e->size - from;
            if (len > max - cut) len = max - cut;
            crypto_copy(buf + cut, other + from, len);
            n = cut + len;
            break;
        }
        case 14: {
            size_t len = 1 + rnd(32);
            for (size_t i = 0; i < len; ++i) scratch[i] = (uint8_t)rnd64();
            n = insert(buf, n, max, rnd(n + 1), scratch, len);
            break;
        }
        case 15: {
            /* Length boundaries: off-by-one bugs sit at the limits, which byte-sized inserts
             * reach only after thousands of lucky steps. Grow by repeating the input's own
             * content (or one byte) up to near the target maximum, or truncate. */
            size_t r = rnd(4), want = r == 0 ? max : r == 1 ? max - rnd(max < 16 ? max + 1 : 16) : rnd(max + 1);
            if (want <= n) { n = want; break; }
            uint8_t fill = n ? buf[rnd(n)] : (uint8_t)rnd64();
            bool cycle = n && (rnd64() & 1);
            for (size_t i = n; i < want; ++i) buf[i] = cycle ? buf[i - n] : fill;
            n = want;
            break;
        }
        default: {
            if (pool->count < 2 || !n) break;
            const Entry *e = &pool->entries[rnd(pool->count)];
            size_t at = rnd(n), len = block(n - at);
            if (at + len > e->size) break;
            crypto_copy(buf + at, arena + e->offset + at, len);
            break;
        }
        }
    }
    return n;
}

/* ---------- Control input ---------- */

typedef enum { MODE_RUN, MODE_REPLAY, MODE_MERGE, MODE_LIST } Mode;

typedef struct {
    Mode mode;
    bool selected[TARGETS_MAX];
    uint64_t seed, seconds, execs;
    const char *out, *crash;
    TlsSpan records;
} Control;

static TlsSpan read_stdin(void)
{
    size_t cap = (size_t)1 << 29, used = 0;
    uint8_t *buffer = map_anonymous(cap);
    for (;;) {
        require(used < cap, "control input too large");
        PlatformResult r = platform_read_input(buffer + used, cap - used);
        require(r.value >= 0, "read control input");
        if (!r.value) break;
        used += (size_t)r.value;
    }
    return (TlsSpan){buffer, used};
}

static bool line(TlsSpan *in, TlsSpan *key, TlsSpan *value)
{
    size_t end = 0;
    while (end < in->n && in->p[end] != '\n') ++end;
    if (end == in->n) return false;
    size_t space = 0;
    while (space < end && in->p[space] != ' ') ++space;
    *key = (TlsSpan){in->p, space};
    *value = space < end ? (TlsSpan){in->p + space + 1, end - space - 1} : (TlsSpan){in->p + end, 0};
    tls_take(in, end + 1, NULL);
    return true;
}

static uint64_t decimal(TlsSpan v, const char *what)
{
    uint64_t x = 0;
    require(v.n > 0 && v.n <= 19, what);
    for (size_t i = 0; i < v.n; ++i) {
        require(v.p[i] >= '0' && v.p[i] <= '9', what);
        x = x * 10 + (uint64_t)(v.p[i] - '0');
    }
    return x;
}

static const char *path(TlsSpan v)
{
    require(v.n && v.n < 400, "path length");
    uint8_t *copy = map_anonymous(512);
    crypto_copy(copy, v.p, v.n);
    copy[v.n] = 0;
    for (size_t i = 0; i < v.n; ++i) require(copy[i] >= ' ', "path characters");
    return (const char *)copy;
}

static size_t target_index(TlsSpan name)
{
    for (size_t t = 0; t < fuzz_target_count; ++t)
        if (text_eq(name.p, name.n, fuzz_targets[t].name)) return t;
    report(2, "FAIL: unknown fuzz target\n");
    platform_exit(2);
}

static Control parse_control(TlsSpan in)
{
    Control c = {MODE_RUN, {0}, 1, 60, 0, NULL, NULL, {NULL, 0}};
    bool any = false;
    TlsSpan key, value;
    while (line(&in, &key, &value)) {
        if (text_eq(key.p, key.n, "inputs")) { c.records = in; break; }
        if (text_eq(key.p, key.n, "mode")) {
            c.mode = text_eq(value.p, value.n, "run") ? MODE_RUN : text_eq(value.p, value.n, "replay") ? MODE_REPLAY :
                     text_eq(value.p, value.n, "merge") ? MODE_MERGE : text_eq(value.p, value.n, "list") ? MODE_LIST :
                     (require(0, "mode must be run|replay|merge|list"), MODE_RUN);
        } else if (text_eq(key.p, key.n, "target")) {
            any = true;
            if (text_eq(value.p, value.n, "all"))
                for (size_t t = 0; t < fuzz_target_count; ++t) c.selected[t] = true;
            else c.selected[target_index(value)] = true;
        } else if (text_eq(key.p, key.n, "seed")) c.seed = decimal(value, "seed");
        else if (text_eq(key.p, key.n, "seconds")) c.seconds = decimal(value, "seconds");
        else if (text_eq(key.p, key.n, "execs")) c.execs = decimal(value, "execs");
        else if (text_eq(key.p, key.n, "timeout")) exec_timeout = decimal(value, "timeout");
        else if (text_eq(key.p, key.n, "out")) c.out = path(value);
        else if (text_eq(key.p, key.n, "crash")) c.crash = path(value);
        else require(0, "unknown control key");
    }
    if (!any) for (size_t t = 0; t < fuzz_target_count; ++t) c.selected[t] = true;
    require(exec_timeout > 0 && exec_timeout < 3600, "timeout in 1..3599 seconds");
    return c;
}

/* Framed record: "<target> <decimal length>\n" followed by exactly that many bytes.
 * A NUL byte or end of input at a record boundary ends the stream. */
static bool next_record(TlsSpan *in, size_t *target, TlsSpan *data)
{
    if (!in->n || !in->p[0]) return false;
    TlsSpan name, size;
    require(line(in, &name, &size), "record header");
    *target = target_index(name);
    uint64_t n = decimal(size, "record length");
    require(n <= in->n && n <= fuzz_targets[*target].max, "record length within input and target limit");
    tls_take(in, (size_t)n, data);
    return true;
}

/* ---------- Modes ---------- */

static void stats(size_t t, uint64_t elapsed_ns, uint64_t slice_execs, uint64_t slice_ns)
{
    const Pool *p = &pools[t];
    report(1, "[");
    number(elapsed_ns / 1000000000);
    report(1, "s] ");
    report(1, fuzz_targets[t].name);
    report(1, " execs="); number(p->execs);
    report(1, " rate="); number(slice_ns ? slice_execs * 1000000000 / slice_ns : 0);
    report(1, "/s corpus="); number(p->count);
    report(1, " new="); number(p->added);
    report(1, " edges="); number(edges(p->virgin));
    report(1, " accepted="); number(p->accepted);
    report(1, " dict="); number(dict_count);
    report(1, "\n");
}

static void self_check(const Control *c, uint8_t *buffer)
{
    for (size_t t = 0; t < fuzz_target_count; ++t) {
        if (!c->selected[t]) continue;
        const FuzzTarget *target = &fuzz_targets[t];
        for (unsigned s = 0; s < target->seeds; ++s) {
            fuzz_begin(0);
            size_t n = target->seed(s, buffer, target->max);
            bool accepted = execute(t, buffer, n);
            if (novelty(pools[t].virgin)) have_coverage = true;
            if (s == 0 && !accepted) {
                report(2, "FAIL: self-check: built-in seed 0 of ");
                report(2, target->name);
                report(2, " was not accepted\n");
                platform_exit(1);
            }
            pool_add(t, buffer, n);
        }
    }
    report(1, have_coverage ? "SELFCHECK ok (coverage on)\n" : "SELFCHECK ok (coverage off: uninstrumented build)\n");
}

static void load_records(const Control *c, bool keep_all)
{
    TlsSpan in = c->records, data;
    size_t t, loaded = 0, kept = 0;
    while (next_record(&in, &t, &data)) {
        if (!c->selected[t]) continue;
        ++loaded;
        execute(t, data.p, data.n);
        if (novelty(pools[t].virgin) || keep_all) {
            ++kept;
            pool_add(t, data.p, data.n);
            if (c->mode == MODE_MERGE) corpus_write(fuzz_targets[t].name, data.p, data.n, fnv(data.p, data.n));
        }
    }
    report(1, c->mode == MODE_MERGE ? "MERGE loaded=" : "CORPUS loaded=");
    number(loaded);
    report(1, " kept=");
    number(kept);
    report(1, "\n");
}

static void run(const Control *c, uint8_t *buffer)
{
    size_t selected = 0;
    for (size_t t = 0; t < fuzz_target_count; ++t) selected += c->selected[t];
    require(selected > 0, "no target selected");
    uint64_t start = platform_now(), budget = c->seconds * UINT64_C(1000000000);
    uint64_t slice = budget / (selected * 8);
    if (slice < UINT64_C(250000000)) slice = UINT64_C(250000000);
    uint64_t total = 0, now = start;
    while (now - start < budget && (!c->execs || total < c->execs)) {
        for (size_t t = 0; t < fuzz_target_count && now - start < budget; ++t) {
            if (!c->selected[t] || (c->execs && total >= c->execs)) continue;
            Pool *pool = &pools[t];
            uint64_t slice_start = now, slice_execs = 0;
            while (now - slice_start < slice && now - start < budget && (!c->execs || total < c->execs)) {
                const Entry *e = &pool->entries[rnd(pool->count)];
                size_t n = e->size;
                crypto_copy(buffer, arena + e->offset, n);
                n = mutate(t, buffer, n, fuzz_targets[t].max);
                execute(t, buffer, n);
                ++slice_execs; ++total;
                if (novelty(pool->virgin) && have_coverage) {
                    pool_add(t, buffer, n);
                    ++pool->added;
                    corpus_write(fuzz_targets[t].name, buffer, n, fnv(buffer, n));
                }
                if (!(slice_execs & 15)) now = platform_now();
            }
            now = platform_now();
            stats(t, now - start, slice_execs, now - slice_start);
        }
    }
    report(1, "PASS: nolibc fuzz seed="); number(c->seed);
    report(1, " execs="); number(total);
    report(1, " seconds="); number((now - start) / 1000000000);
    report(1, have_coverage ? " coverage=on\n" : " coverage=off\n");
}

_Noreturn void runtime_entry(void)
{
    Control c = parse_control(read_stdin());
    if (c.mode == MODE_LIST) {
        for (size_t t = 0; t < fuzz_target_count; ++t) { report(1, fuzz_targets[t].name); report(1, "\n"); }
        platform_exit(0);
    }
    require(fuzz_target_count <= TARGETS_MAX, "target table size");
    for (unsigned i = 0; i < 256; ++i)
        bucket[i] = (uint8_t)(i == 0 ? 0 : i == 1 ? 1 : i == 2 ? 2 : i == 3 ? 4 : i < 8 ? 8 :
                              i < 16 ? 16 : i < 32 ? 32 : i < 128 ? 64 : 128);
    for (size_t t = 0; t < fuzz_target_count; ++t)
        for (size_t i = 0; i < MAP_SIZE; ++i) pools[t].virgin[i] = 0xff;
    mutation_state = c.seed;
    out_dir = c.mode == MODE_REPLAY ? NULL : c.out;
    if (c.crash) crash_open(c.crash);
    input_guard = guard_create(FUZZ_INPUT_MAX);
    arena = map_anonymous(arena_cap);
    input_buffer = map_anonymous(FUZZ_INPUT_MAX);
    fuzz_setup();
    for (size_t i = 0; i < MAP_SIZE; ++i) coverage[i] = 0;

    if (c.mode == MODE_REPLAY) {
        TlsSpan in = c.records, data;
        size_t t, count = 0;
        while (next_record(&in, &t, &data)) {
            bool accepted = execute(t, data.p, data.n);
            report(1, "REPLAY "); report(1, fuzz_targets[t].name);
            report(1, " len="); number(data.n);
            report(1, accepted ? " accepted\n" : " rejected\n");
            ++count;
        }
        report(1, "PASS: replayed "); number(count); report(1, " input(s)\n");
        platform_exit(0);
    }
    report(1, "SEED "); number(c.seed); report(1, " SECONDS "); number(c.seconds); report(1, "\n");
    self_check(&c, input_buffer);
    load_records(&c, !have_coverage && c.mode == MODE_RUN);
    if (c.mode == MODE_MERGE) platform_exit(0);
    run(&c, input_buffer);
    platform_exit(0);
}
