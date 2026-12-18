#include "ed25519_fast.hpp"

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <sys/random.h>

// Minimal self-contained SHA-512 + Ed25519 (RFC 8032) using 10-limb signed radix-2^25.5
// / TweetNaCl-style 16-limb 64-bit arithmetic (compact, fast, zero heap, zero external deps).

using i64 = std::int64_t;
using u64 = std::uint64_t;
using u32 = std::uint32_t;
using u8  = std::uint8_t;
using gf  = i64[16];

// -------------------- SHA-512 (single-block optimized for 32-byte seed) --------------------
static const u64 K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static inline u64 rotr64(u64 x, int n) { return (x >> n) | (x << (64 - n)); }

static inline u64 load_be64(const u8 *p) {
    return (u64(p[0]) << 56) | (u64(p[1]) << 48) | (u64(p[2]) << 40) | (u64(p[3]) << 32) |
           (u64(p[4]) << 24) | (u64(p[5]) << 16) | (u64(p[6]) << 8)  |  u64(p[7]);
}

static inline void store_be64(u8 *p, u64 v) {
    p[0] = u8(v >> 56); p[1] = u8(v >> 48); p[2] = u8(v >> 40); p[3] = u8(v >> 32);
    p[4] = u8(v >> 24); p[5] = u8(v >> 16); p[6] = u8(v >> 8);  p[7] = u8(v);
}

static void sha512_32bytes(const u8 in[32], u8 out[64]) {
    u64 w[80];
    for (int i = 0; i < 4; i++) w[i] = load_be64(in + i * 8);
    w[4] = 0x8000000000000000ULL;
    for (int i = 5; i < 15; i++) w[i] = 0;
    w[15] = 256ULL; // 32 * 8 bits

    for (int i = 16; i < 80; i++) {
        u64 s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        u64 s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    u64 a = 0x6a09e667f3bcc908ULL, b = 0xbb67ae8584caa73bULL;
    u64 c = 0x3c6ef372fe94f82bULL, d = 0xa54ff53a5f1d36f1ULL;
    u64 e = 0x510e527fade682d1ULL, f = 0x9b05688c2b3e6c1fULL;
    u64 g = 0x1f83d9abfb41bd6bULL, h = 0x5be0cd19137e2179ULL;

    for (int i = 0; i < 80; i++) {
        u64 S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        u64 ch = (e & f) ^ ((~e) & g);
        u64 t1 = h + S1 + ch + K512[i] + w[i];
        u64 S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        u64 maj = (a & b) ^ (a & c) ^ (b & c);
        u64 t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    store_be64(out + 0,  a + 0x6a09e667f3bcc908ULL);
    store_be64(out + 8,  b + 0xbb67ae8584caa73bULL);
    store_be64(out + 16, c + 0x3c6ef372fe94f82bULL);
    store_be64(out + 24, d + 0xa54ff53a5f1d36f1ULL);
    store_be64(out + 32, e + 0x510e527fade682d1ULL);
    store_be64(out + 40, f + 0x9b05688c2b3e6c1fULL);
    store_be64(out + 48, g + 0x1f83d9abfb41bd6bULL);
    store_be64(out + 56, h + 0x5be0cd19137e2179ULL);
}

// -------------------- GF(2^255 - 19) field arithmetic (TweetNaCl 16-limb) --------------------
static const gf gf0 = {0};
static const gf gf1 = {1};
static const gf D2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const gf X = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const gf Y = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};

static inline void set25519(gf r, const gf a) {
    for (int i = 0; i < 16; i++) r[i] = a[i];
}

static inline void car25519(gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        i64 c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static inline void sel25519(gf p, gf q, int b) {
    i64 c = ~(i64(b) - 1);
    for (int i = 0; i < 16; i++) {
        i64 t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(u8 o[32], const gf n) {
    gf m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = int((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = u8(t[i] & 0xff);
        o[2 * i + 1] = u8(t[i] >> 8);
    }
}

static inline void A(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static inline void Z(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void M(gf o, const gf a, const gf b) {
    i64 t[31] = {0};
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static inline void S(gf o, const gf a) { M(o, a, a); }

static void inv25519(gf o, const gf i) {
    gf c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        S(c, c);
        if (a != 2 && a != 4) M(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}

static void cswap(gf p[4], gf q[4], u8 b) {
    for (int i = 0; i < 4; i++) sel25519(p[i], q[i], b);
}

static void add(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    Z(a, p[1], p[0]);
    Z(t, q[1], q[0]);
    M(a, a, t);
    A(b, p[0], p[1]);
    A(t, q[0], q[1]);
    M(b, b, t);
    M(c, p[3], q[3]);
    M(c, c, D2);
    M(d, p[2], q[2]);
    A(d, d, d);
    Z(e, b, a);
    Z(f, d, c);
    A(g, d, c);
    A(h, b, a);
    M(p[0], e, f);
    M(p[1], h, g);
    M(p[2], g, f);
    M(p[3], e, h);
}

static void scalarmult(gf p[4], gf q[4], const u8 *s) {
    set25519(p[0], gf0);
    set25519(p[1], gf1);
    set25519(p[2], gf1);
    set25519(p[3], gf0);
    for (int i = 255; i >= 0; i--) {
        u8 b = u8((s[i / 8] >> (i & 7)) & 1);
        cswap(p, q, b);
        add(q, p);
        add(p, p);
        cswap(p, q, b);
    }
}

static void scalarbase(gf p[4], const u8 *s) {
    gf q[4];
    set25519(q[0], X);
    set25519(q[1], Y);
    set25519(q[2], gf1);
    M(q[3], X, Y);
    scalarmult(p, q, s);
}

static void pack_point(u8 r[32], gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    M(tx, p[0], zi);
    M(ty, p[1], zi);
    pack25519(r, ty);
    u8 bx[32];
    pack25519(bx, tx);
    r[31] ^= u8((bx[0] & 1) << 7);
}

void ed25519_fast_pubkey_from_seed(const u8 seed[32], u8 out_pub[32]) {
    u8 d[64];
    sha512_32bytes(seed, d);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;
    gf p[4];
    scalarbase(p, d);
    pack_point(out_pub, p);
}

// Per-thread CSPRNG buffer (refills 4096 bytes = 128 seeds per getrandom() syscall)
void ed25519_fast_keypair(u8 out_seed[32], u8 out_pub[32]) {
    static thread_local u8 rng_buf[4096];
    static thread_local size_t rng_pos = sizeof(rng_buf);

    if (rng_pos + 32 > sizeof(rng_buf)) {
        size_t got = 0;
        while (got < sizeof(rng_buf)) {
            ssize_t n = getrandom(rng_buf + got, sizeof(rng_buf) - got, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                throw std::runtime_error("getrandom failed");
            }
            got += static_cast<size_t>(n);
        }
        rng_pos = 0;
    }

    std::memcpy(out_seed, rng_buf + rng_pos, 32);
    rng_pos += 32;
    ed25519_fast_pubkey_from_seed(out_seed, out_pub);
}
