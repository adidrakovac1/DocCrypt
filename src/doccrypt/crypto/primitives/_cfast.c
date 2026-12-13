/*
 * DocCrypt C backend: our own C implementation of the two hot spots.
 *
 *   gcm(round_keys, rounds, nonce, data, aad, encrypt[, threads]) -> (output, tag)
 *       AES-CTR + GHASH exactly as in gcm.py (NIST SP 800-38D, 96-bit nonce).
 *       The data is split into 1 MiB chunks that `threads` native threads
 *       (POSIX threads or Win32 threads) process in parallel; each chunk's
 *       GHASH is combined as Y = Y * H^m xor G_chunk, so the result is
 *       identical for any number of threads.
 *       The tag is compared in Python; on decryption the caller discards the
 *       output unless the tag matches.
 *
 *   modexp(base_mont, exponent, modulus, one_mont, limbs) -> result
 *       Modular exponentiation with Montgomery multiplication (CIOS) and a
 *       fixed 5-bit window, for odd moduli (RSA, Miller-Rabin). All numbers
 *       are little-endian byte strings of `limbs` machine words; the caller
 *       converts the base into Montgomery form, the result is returned in
 *       normal form.
 *
 * No external libraries: only the C standard library and the Python C API.
 * Both functions release the GIL while they compute. Like the Python code,
 * this is not hardened against timing side channels.
 */

#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <pthread.h>
#endif

/* ------------------------------------------------------------------------ */
/* AES                                                                      */
/* ------------------------------------------------------------------------ */

static uint8_t SBOX[256];
static uint32_t TE0[256], TE1[256], TE2[256], TE3[256];

static uint8_t xtime8(uint8_t a) { return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1B : 0)); }
static uint8_t rotl8(uint8_t x, int s) { return (uint8_t)((x << s) | (x >> (8 - s))); }
static uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void init_tables(void)
{
    /* Same construction as aes.py: walk GF(2^8)* with generator 3 (p) and
     * its inverse (q); S(p) = affine(p^-1). */
    uint8_t p = 1, q = 1;
    do {
        p = (uint8_t)(p ^ (uint8_t)(p << 1) ^ ((p & 0x80) ? 0x1B : 0));
        q ^= (uint8_t)(q << 1);
        q ^= (uint8_t)(q << 2);
        q ^= (uint8_t)(q << 4);
        if (q & 0x80) q ^= 0x09;
        SBOX[p] = (uint8_t)(q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63);
    } while (p != 1);
    SBOX[0] = 0x63;
    for (int i = 0; i < 256; i++) {
        uint8_t s = SBOX[i];
        uint32_t w = ((uint32_t)xtime8(s) << 24) | ((uint32_t)s << 16) |
                     ((uint32_t)s << 8) | (uint32_t)(xtime8(s) ^ s);
        TE0[i] = w;
        TE1[i] = ror32(w, 8);
        TE2[i] = ror32(w, 16);
        TE3[i] = ror32(w, 24);
    }
}

#define GETU32(p) (((uint32_t)(p)[0] << 24) | ((uint32_t)(p)[1] << 16) | \
                   ((uint32_t)(p)[2] << 8) | (uint32_t)(p)[3])
#define PUTU32(p, v) do { (p)[0] = (uint8_t)((v) >> 24); (p)[1] = (uint8_t)((v) >> 16); \
                          (p)[2] = (uint8_t)((v) >> 8); (p)[3] = (uint8_t)(v); } while (0)

static void aes_encrypt(const uint32_t *rk, int rounds, const uint8_t in[16], uint8_t out[16])
{
    uint32_t s0 = GETU32(in) ^ rk[0], s1 = GETU32(in + 4) ^ rk[1];
    uint32_t s2 = GETU32(in + 8) ^ rk[2], s3 = GETU32(in + 12) ^ rk[3];
    uint32_t t0, t1, t2, t3;
    for (int r = 1; r < rounds; r++) {
        const uint32_t *k = rk + 4 * r;
        t0 = TE0[s0 >> 24] ^ TE1[(s1 >> 16) & 255] ^ TE2[(s2 >> 8) & 255] ^ TE3[s3 & 255] ^ k[0];
        t1 = TE0[s1 >> 24] ^ TE1[(s2 >> 16) & 255] ^ TE2[(s3 >> 8) & 255] ^ TE3[s0 & 255] ^ k[1];
        t2 = TE0[s2 >> 24] ^ TE1[(s3 >> 16) & 255] ^ TE2[(s0 >> 8) & 255] ^ TE3[s1 & 255] ^ k[2];
        t3 = TE0[s3 >> 24] ^ TE1[(s0 >> 16) & 255] ^ TE2[(s1 >> 8) & 255] ^ TE3[s2 & 255] ^ k[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    const uint32_t *k = rk + 4 * rounds;
    t0 = (((uint32_t)SBOX[s0 >> 24] << 24) | ((uint32_t)SBOX[(s1 >> 16) & 255] << 16) |
          ((uint32_t)SBOX[(s2 >> 8) & 255] << 8) | SBOX[s3 & 255]) ^ k[0];
    t1 = (((uint32_t)SBOX[s1 >> 24] << 24) | ((uint32_t)SBOX[(s2 >> 16) & 255] << 16) |
          ((uint32_t)SBOX[(s3 >> 8) & 255] << 8) | SBOX[s0 & 255]) ^ k[1];
    t2 = (((uint32_t)SBOX[s2 >> 24] << 24) | ((uint32_t)SBOX[(s3 >> 16) & 255] << 16) |
          ((uint32_t)SBOX[(s0 >> 8) & 255] << 8) | SBOX[s1 & 255]) ^ k[2];
    t3 = (((uint32_t)SBOX[s3 >> 24] << 24) | ((uint32_t)SBOX[(s0 >> 16) & 255] << 16) |
          ((uint32_t)SBOX[(s1 >> 8) & 255] << 8) | SBOX[s2 & 255]) ^ k[3];
    PUTU32(out, t0); PUTU32(out + 4, t1); PUTU32(out + 8, t2); PUTU32(out + 12, t3);
}

/* ------------------------------------------------------------------------ */
/* GHASH (128-bit values as hi/lo 64-bit halves, big-endian bit order)       */
/* ------------------------------------------------------------------------ */

typedef struct { uint64_t hi, lo; } u128;

static uint64_t load64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void store64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

/* T[i][b] = (byte b at byte position i) * H, like _ghash_tables in gcm.py. */
static void ghash_tables(u128 h, u128 *table /* 16 * 256 */)
{
    u128 basis[128];
    u128 v = h;
    for (int j = 0; j < 128; j++) {
        basis[j] = v;
        uint64_t carry = v.lo & 1;
        v.lo = (v.lo >> 1) | (v.hi << 63);
        v.hi >>= 1;
        if (carry) v.hi ^= 0xE100000000000000ULL;
    }
    for (int i = 0; i < 16; i++) {
        u128 *t = table + 256 * i;
        t[0].hi = t[0].lo = 0;
        for (int b = 1; b < 256; b++) {
            int low = b & -b, k = 0;
            while (!((low >> k) & 1)) k++;
            u128 base = basis[8 * i + 7 - k];
            t[b].hi = t[b ^ low].hi ^ base.hi;
            t[b].lo = t[b ^ low].lo ^ base.lo;
        }
    }
}

static u128 ghash_block(const u128 *table, u128 y)
{
    uint8_t x[16];
    store64(x, y.hi);
    store64(x + 8, y.lo);
    u128 z = {0, 0};
    for (int i = 0; i < 16; i++) {
        const u128 *e = table + 256 * i + x[i];
        z.hi ^= e->hi;
        z.lo ^= e->lo;
    }
    return z;
}

static u128 ghash_update(const u128 *table, u128 y, const uint8_t *data, Py_ssize_t len)
{
    Py_ssize_t i = 0;
    for (; i + 16 <= len; i += 16) {
        y.hi ^= load64(data + i);
        y.lo ^= load64(data + i + 8);
        y = ghash_block(table, y);
    }
    if (i < len) {
        uint8_t last[16] = {0};
        memcpy(last, data + i, (size_t)(len - i));
        y.hi ^= load64(last);
        y.lo ^= load64(last + 8);
        y = ghash_block(table, y);
    }
    return y;
}

/* Generic GF(2^128) multiplication (SP 800-38D, Algorithm 1), like _gf_mult
 * in gcm.py. Only used to combine chunk results, so speed does not matter. */
static u128 gf_mult(u128 x, u128 y)
{
    u128 z = {0, 0}, v = y;
    for (int i = 0; i < 128; i++) {
        uint64_t bit = i < 64 ? (x.hi >> (63 - i)) & 1 : (x.lo >> (127 - i)) & 1;
        if (bit) { z.hi ^= v.hi; z.lo ^= v.lo; }
        uint64_t carry = v.lo & 1;
        v.lo = (v.lo >> 1) | (v.hi << 63);
        v.hi >>= 1;
        if (carry) v.hi ^= 0xE100000000000000ULL;
    }
    return z;
}

static u128 gf_pow(u128 h, uint64_t e)
{
    u128 r = {0x8000000000000000ULL, 0};  /* multiplicative identity */
    while (e) {
        if (e & 1) r = gf_mult(r, h);
        h = gf_mult(h, h);
        e >>= 1;
    }
    return r;
}

/* ---- Parallel CTR + GHASH over 1 MiB chunks ---------------------------- */

#define GCM_CHUNK_BYTES ((Py_ssize_t)1 << 20)  /* multiple of 16 */
#define GCM_MAX_THREADS 64

#ifdef _WIN32
typedef CRITICAL_SECTION gcm_lock_t;
#define LOCK_INIT(l) InitializeCriticalSection(l)
#define LOCK_FREE(l) DeleteCriticalSection(l)
#define LOCK(l) EnterCriticalSection(l)
#define UNLOCK(l) LeaveCriticalSection(l)
#else
typedef pthread_mutex_t gcm_lock_t;
#define LOCK_INIT(l) pthread_mutex_init(l, NULL)
#define LOCK_FREE(l) pthread_mutex_destroy(l)
#define LOCK(l) pthread_mutex_lock(l)
#define UNLOCK(l) pthread_mutex_unlock(l)
#endif

typedef struct {
    const uint32_t *rk;
    int rounds;
    const uint8_t *nonce;     /* 12 bytes */
    const uint8_t *in;
    uint8_t *out;
    Py_ssize_t len;
    int encrypt;
    const u128 *table;        /* GHASH tables for H */
    u128 *partials;           /* GHASH of each chunk, starting from 0 */
    Py_ssize_t nchunks;
    Py_ssize_t next;          /* next chunk to take, guarded by lock */
    gcm_lock_t lock;
} gcm_job;

/* CTR-transform chunk c and GHASH its ciphertext in the same pass. */
static void gcm_chunk(gcm_job *j, Py_ssize_t c)
{
    Py_ssize_t start = c * GCM_CHUNK_BYTES;
    Py_ssize_t end = start + GCM_CHUNK_BYTES < j->len ? start + GCM_CHUNK_BYTES : j->len;
    uint8_t cb[16], ks[16];
    memcpy(cb, j->nonce, 12);
    /* Block i uses counter inc32^(i+1)(J0) = 2 + i (mod 2^32). */
    uint32_t ctr = (uint32_t)2 + (uint32_t)(start / 16);
    u128 y = {0, 0};
    for (Py_ssize_t i = start; i < end; i += 16) {
        PUTU32(cb + 12, ctr);
        ctr++;
        aes_encrypt(j->rk, j->rounds, cb, ks);
        Py_ssize_t n = end - i < 16 ? end - i : 16;
        for (Py_ssize_t k = 0; k < n; k++) j->out[i + k] = j->in[i + k] ^ ks[k];
        const uint8_t *ct = j->encrypt ? j->out + i : j->in + i;
        if (n == 16) {
            y.hi ^= load64(ct);
            y.lo ^= load64(ct + 8);
        } else {
            uint8_t last[16] = {0};
            memcpy(last, ct, (size_t)n);
            y.hi ^= load64(last);
            y.lo ^= load64(last + 8);
        }
        y = ghash_block(j->table, y);
    }
    j->partials[c] = y;
}

static void gcm_worker(gcm_job *j)
{
    for (;;) {
        LOCK(&j->lock);
        Py_ssize_t c = j->next++;
        UNLOCK(&j->lock);
        if (c >= j->nchunks) return;
        gcm_chunk(j, c);
    }
}

#ifdef _WIN32
static DWORD WINAPI gcm_thread(LPVOID arg) { gcm_worker((gcm_job *)arg); return 0; }
#else
static void *gcm_thread(void *arg) { gcm_worker((gcm_job *)arg); return NULL; }
#endif

/* Runs gcm_worker on `threads` threads (this one included). If a thread
 * cannot be started, the others simply take over its chunks. */
static void gcm_run_parallel(gcm_job *j, int threads)
{
    int extra = 0;
#ifdef _WIN32
    HANDLE handles[GCM_MAX_THREADS];
    for (int t = 1; t < threads; t++) {
        HANDLE hnd = CreateThread(NULL, 0, gcm_thread, j, 0, NULL);
        if (hnd == NULL) break;
        handles[extra++] = hnd;
    }
    gcm_worker(j);
    for (int t = 0; t < extra; t++) {
        WaitForSingleObject(handles[t], INFINITE);
        CloseHandle(handles[t]);
    }
#else
    pthread_t ids[GCM_MAX_THREADS];
    for (int t = 1; t < threads; t++) {
        if (pthread_create(&ids[extra], NULL, gcm_thread, j) != 0) break;
        extra++;
    }
    gcm_worker(j);
    for (int t = 0; t < extra; t++) pthread_join(ids[t], NULL);
#endif
}

static PyObject *py_gcm(PyObject *self, PyObject *args)
{
    Py_buffer rkbuf, nonce, data, aad;
    int rounds, encrypt, threads = 1;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*iy*y*y*p|i", &rkbuf, &rounds, &nonce, &data, &aad,
                          &encrypt, &threads))
        return NULL;

    PyObject *result = NULL, *out = NULL;
    u128 *table = NULL, *partials = NULL;
    if ((rounds != 10 && rounds != 12 && rounds != 14) ||
        rkbuf.len != 16 * (rounds + 1) || nonce.len != 12) {
        PyErr_SetString(PyExc_ValueError, "invalid round keys or nonce");
        goto done;
    }
    Py_ssize_t len = data.len;
    Py_ssize_t nchunks = (len + GCM_CHUNK_BYTES - 1) / GCM_CHUNK_BYTES;
    if (threads < 1) threads = 1;
    if (threads > GCM_MAX_THREADS) threads = GCM_MAX_THREADS;
    if (threads > nchunks) threads = nchunks > 0 ? (int)nchunks : 1;

    out = PyBytes_FromStringAndSize(NULL, len);
    table = (u128 *)malloc(sizeof(u128) * 16 * 256);
    partials = (u128 *)malloc(sizeof(u128) * (size_t)(nchunks > 0 ? nchunks : 1));
    if (out == NULL || table == NULL || partials == NULL) {
        PyErr_NoMemory();
        goto done;
    }

    uint32_t rk[60];
    const uint8_t *rkb = (const uint8_t *)rkbuf.buf;
    for (int i = 0; i < 4 * (rounds + 1); i++) rk[i] = GETU32(rkb + 4 * i);

    const uint8_t *in = (const uint8_t *)data.buf;
    uint8_t *o = (uint8_t *)PyBytes_AS_STRING(out);
    uint8_t tag[16];

    Py_BEGIN_ALLOW_THREADS
    uint8_t zero[16] = {0}, hb[16], j0[16];
    aes_encrypt(rk, rounds, zero, hb);
    u128 h = {load64(hb), load64(hb + 8)};
    ghash_tables(h, table);

    memcpy(j0, nonce.buf, 12);
    j0[12] = j0[13] = j0[14] = 0; j0[15] = 1;

    gcm_job job;
    job.rk = rk;
    job.rounds = rounds;
    job.nonce = (const uint8_t *)nonce.buf;
    job.in = in;
    job.out = o;
    job.len = len;
    job.encrypt = encrypt;
    job.table = table;
    job.partials = partials;
    job.nchunks = nchunks;
    job.next = 0;
    LOCK_INIT(&job.lock);
    gcm_run_parallel(&job, threads);
    LOCK_FREE(&job.lock);

    /* Continuing GHASH from state y over m blocks gives y * H^m xor G. */
    u128 y = {0, 0};
    y = ghash_update(table, y, (const uint8_t *)aad.buf, aad.len);
    u128 h_full = gf_pow(h, (uint64_t)(GCM_CHUNK_BYTES / 16));
    for (Py_ssize_t c = 0; c < nchunks; c++) {
        Py_ssize_t bytes = c + 1 < nchunks ? GCM_CHUNK_BYTES : len - c * GCM_CHUNK_BYTES;
        u128 hm = bytes == GCM_CHUNK_BYTES ? h_full : gf_pow(h, (uint64_t)((bytes + 15) / 16));
        y = gf_mult(y, hm);
        y.hi ^= partials[c].hi;
        y.lo ^= partials[c].lo;
    }
    uint8_t lengths[16];
    store64(lengths, (uint64_t)aad.len * 8);
    store64(lengths + 8, (uint64_t)len * 8);
    y = ghash_update(table, y, lengths, 16);

    uint8_t ej0[16];
    aes_encrypt(rk, rounds, j0, ej0);
    store64(tag, y.hi);
    store64(tag + 8, y.lo);
    for (int k = 0; k < 16; k++) tag[k] ^= ej0[k];
    Py_END_ALLOW_THREADS

    result = Py_BuildValue("(Oy#)", out, (const char *)tag, (Py_ssize_t)16);

done:
    Py_XDECREF(out);
    free(table);
    free(partials);
    PyBuffer_Release(&rkbuf);
    PyBuffer_Release(&nonce);
    PyBuffer_Release(&data);
    PyBuffer_Release(&aad);
    return result;
}

/* ------------------------------------------------------------------------ */
/* Montgomery modular exponentiation                                        */
/* ------------------------------------------------------------------------ */

#if defined(__SIZEOF_INT128__)
typedef uint64_t limb_t;
typedef unsigned __int128 dlimb_t;
#define LIMB_BYTES 8
#elif defined(_MSC_VER) && defined(_M_X64)
/* MSVC has no 128-bit integer type: use 64-bit limbs with the _umul128 /
 * _addcarry_u64 / _subborrow_u64 intrinsics (see mont_mul_msvc64 below). */
#include <intrin.h>
typedef uint64_t limb_t;
#define LIMB_BYTES 8
#define MONT_MSVC64 1
#else
typedef uint32_t limb_t;
typedef uint64_t dlimb_t;
#define LIMB_BYTES 4
#endif
#define LIMB_BITS (8 * LIMB_BYTES)

static void load_limbs(limb_t *dst, const uint8_t *src, Py_ssize_t n)
{
    for (Py_ssize_t i = 0; i < n; i++) {
        limb_t v = 0;
        for (int b = LIMB_BYTES - 1; b >= 0; b--) v = (v << 8) | src[i * LIMB_BYTES + b];
        dst[i] = v;
    }
}

static void store_limbs(uint8_t *dst, const limb_t *src, Py_ssize_t n)
{
    for (Py_ssize_t i = 0; i < n; i++) {
        limb_t v = src[i];
        for (int b = 0; b < LIMB_BYTES; b++) { dst[i * LIMB_BYTES + b] = (uint8_t)v; v >>= 8; }
    }
}

#if defined(MONT_MSVC64)
/* lo64(a * b + t + *carry); the high 64 bits go to *carry. Cannot overflow:
 * (2^64-1)^2 + 2 * (2^64-1) = 2^128 - 1. */
static __forceinline uint64_t mac64(uint64_t a, uint64_t b, uint64_t t, uint64_t *carry)
{
    uint64_t hi;
    uint64_t lo = _umul128(a, b, &hi);
    hi += _addcarry_u64(0, lo, t, &lo);
    hi += _addcarry_u64(0, lo, *carry, &lo);
    *carry = hi;
    return lo;
}

/* Same CIOS algorithm as the dlimb_t version of mont_mul below, with each
 * 128-bit accumulator split into lo (stored limb) and carry (high limb). */
static void mont_mul(limb_t *r, const limb_t *a, const limb_t *b, const limb_t *m,
                     limb_t minv, Py_ssize_t n, limb_t *t)
{
    memset(t, 0, sizeof(limb_t) * (size_t)(n + 2));
    for (Py_ssize_t i = 0; i < n; i++) {
        uint64_t carry = 0;
        uint64_t bi = b[i];
        for (Py_ssize_t j = 0; j < n; j++)
            t[j] = mac64(a[j], bi, t[j], &carry);
        uint64_t s;
        t[n + 1] = _addcarry_u64(0, t[n], carry, &s);
        t[n] = s;

        uint64_t q = t[0] * minv;
        carry = 0;
        (void)mac64(q, m[0], t[0], &carry);
        for (Py_ssize_t j = 1; j < n; j++)
            t[j - 1] = mac64(q, m[j], t[j], &carry);
        unsigned char ovf = _addcarry_u64(0, t[n], carry, &s);
        t[n - 1] = s;
        t[n] = t[n + 1] + ovf;
    }
    /* Result is t[0..n] < 2m; subtract m once if needed. */
    int ge = t[n] != 0;
    if (!ge) {
        ge = 1;
        for (Py_ssize_t j = n - 1; j >= 0; j--) {
            if (t[j] != m[j]) { ge = t[j] > m[j]; break; }
        }
    }
    if (ge) {
        unsigned char borrow = 0;
        for (Py_ssize_t j = 0; j < n; j++) {
            uint64_t d;
            borrow = _subborrow_u64(borrow, t[j], m[j], &d);
            r[j] = d;
        }
    } else {
        memcpy(r, t, sizeof(limb_t) * (size_t)n);
    }
}
#else
/* r = a * b * R^-1 mod m (CIOS). t has n + 2 limbs of scratch space. */
static void mont_mul(limb_t *r, const limb_t *a, const limb_t *b, const limb_t *m,
                     limb_t minv, Py_ssize_t n, limb_t *t)
{
    memset(t, 0, sizeof(limb_t) * (size_t)(n + 2));
    for (Py_ssize_t i = 0; i < n; i++) {
        dlimb_t c = 0;
        limb_t bi = b[i];
        for (Py_ssize_t j = 0; j < n; j++) {
            c += (dlimb_t)a[j] * bi + t[j];
            t[j] = (limb_t)c;
            c >>= LIMB_BITS;
        }
        c += t[n];
        t[n] = (limb_t)c;
        t[n + 1] = (limb_t)(c >> LIMB_BITS);

        limb_t q = t[0] * minv;
        c = (dlimb_t)q * m[0] + t[0];
        c >>= LIMB_BITS;
        for (Py_ssize_t j = 1; j < n; j++) {
            c += (dlimb_t)q * m[j] + t[j];
            t[j - 1] = (limb_t)c;
            c >>= LIMB_BITS;
        }
        c += t[n];
        t[n - 1] = (limb_t)c;
        t[n] = t[n + 1] + (limb_t)(c >> LIMB_BITS);
    }
    /* Result is t[0..n] < 2m; subtract m once if needed. */
    int ge = t[n] != 0;
    if (!ge) {
        ge = 1;
        for (Py_ssize_t j = n - 1; j >= 0; j--) {
            if (t[j] != m[j]) { ge = t[j] > m[j]; break; }
        }
    }
    if (ge) {
        dlimb_t borrow = 0;
        for (Py_ssize_t j = 0; j < n; j++) {
            dlimb_t d = (dlimb_t)t[j] - m[j] - borrow;
            r[j] = (limb_t)d;
            borrow = (d >> LIMB_BITS) & 1;
        }
    } else {
        memcpy(r, t, sizeof(limb_t) * (size_t)n);
    }
}
#endif /* MONT_MSVC64 */

#define WINDOW 5

static PyObject *py_modexp(PyObject *self, PyObject *args)
{
    Py_buffer base, exp, mod, one;
    Py_ssize_t n;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*y*y*n", &base, &exp, &mod, &one, &n))
        return NULL;

    PyObject *result = NULL;
    limb_t *mem = NULL;
    if (n <= 0 || base.len != n * LIMB_BYTES || mod.len != n * LIMB_BYTES ||
        one.len != n * LIMB_BYTES || !(((const uint8_t *)mod.buf)[0] & 1)) {
        PyErr_SetString(PyExc_ValueError, "invalid modexp arguments");
        goto done;
    }
    /* m, acc, scratch(n+2), tmp, one(n), table[32] */
    mem = (limb_t *)malloc(sizeof(limb_t) * (size_t)(n * (5 + (1 << WINDOW)) + 2));
    if (mem == NULL) { PyErr_NoMemory(); goto done; }
    limb_t *m = mem, *acc = m + n, *t = acc + n, *tmp = t + n + 2, *onem = tmp + n;
    limb_t *table = onem + n;

    const uint8_t *e = (const uint8_t *)exp.buf;
    Py_ssize_t ebits = exp.len * 8;
    uint8_t *outbytes = (uint8_t *)malloc((size_t)(n * LIMB_BYTES));
    if (outbytes == NULL) { PyErr_NoMemory(); goto done; }

    Py_BEGIN_ALLOW_THREADS
    load_limbs(m, (const uint8_t *)mod.buf, n);
    load_limbs(onem, (const uint8_t *)one.buf, n);
    load_limbs(table + n, (const uint8_t *)base.buf, n);  /* table[1] = base */
    memcpy(table, onem, sizeof(limb_t) * (size_t)n);      /* table[0] = 1 */

    /* minv = -m^-1 mod 2^LIMB_BITS by Newton iteration. */
    limb_t inv = 1;
    for (int k = 0; k < 7; k++) inv *= 2 - m[0] * inv;
    limb_t minv = (limb_t)0 - inv;

    for (int i = 2; i < (1 << WINDOW); i++)
        mont_mul(table + i * n, table + (i - 1) * n, table + n, m, minv, n, t);

    memcpy(acc, onem, sizeof(limb_t) * (size_t)n);
    /* Exponent is big-endian bytes; process WINDOW bits at a time from the top,
     * starting so that the first chunk ends on a WINDOW boundary. */
    Py_ssize_t top = ebits % WINDOW ? ebits % WINDOW : WINDOW;
    Py_ssize_t pos = 0;
    while (pos < ebits) {
        int width = (int)(pos == 0 ? top : WINDOW);
        int chunk = 0;
        for (int b = 0; b < width; b++, pos++) {
            int bit = (e[pos / 8] >> (7 - pos % 8)) & 1;
            chunk = (chunk << 1) | bit;
            mont_mul(acc, acc, acc, m, minv, n, t);
        }
        if (chunk) {
            mont_mul(tmp, acc, table + chunk * n, m, minv, n, t);
            memcpy(acc, tmp, sizeof(limb_t) * (size_t)n);
        }
    }
    /* Leave Montgomery form: multiply by plain 1. */
    memset(tmp, 0, sizeof(limb_t) * (size_t)n);
    tmp[0] = 1;
    mont_mul(acc, acc, tmp, m, minv, n, t);
    store_limbs(outbytes, acc, n);
    Py_END_ALLOW_THREADS

    result = PyBytes_FromStringAndSize((const char *)outbytes, n * LIMB_BYTES);
    free(outbytes);

done:
    free(mem);
    PyBuffer_Release(&base);
    PyBuffer_Release(&exp);
    PyBuffer_Release(&mod);
    PyBuffer_Release(&one);
    return result;
}

/* ------------------------------------------------------------------------ */

static PyMethodDef methods[] = {
    {"gcm", py_gcm, METH_VARARGS, "AES-CTR + GHASH: (round_keys, rounds, nonce, data, aad, encrypt[, threads]) -> (out, tag)."},
    {"modexp", py_modexp, METH_VARARGS, "Montgomery modexp on little-endian limb byte strings."},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "_cfast", "DocCrypt C backend (own implementation).", -1, methods,
};

PyMODINIT_FUNC PyInit__cfast(void)
{
    init_tables();
    PyObject *mod = PyModule_Create(&module);
    if (mod != NULL) PyModule_AddIntConstant(mod, "LIMB_BYTES", LIMB_BYTES);
    return mod;
}
