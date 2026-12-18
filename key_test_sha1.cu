#include "key_test.hpp"

#include <cstring>

static constexpr inline u32 rotl32(u32 x, u32 n) {
    return (x << n) | (x >> (32u - n));
}

void CudaManager::prepare_key(const u8 *pubkey_data, size_t pubkey_len,
                              u32 *out_words,
                              u32 &n_chunk,
                              u32 &a1,
                              u32 &const_r1) const {
    const u32 buf_len = static_cast<u32>(pubkey_len);
    const u32 pad_zero = (119u - (buf_len % 64u)) % 64u;
    const u32 buf_len2 = buf_len + 1u + pad_zero + 8u;
    const u32 n_words = buf_len2 >> 2;

    DIE_ON_ERR(208u >= n_words);

    std::memset(out_words, 0, buf_len2);

    const u8 *src = pubkey_data;
    const u32 full_words = buf_len >> 2;
    for (u32 i = 0; i < full_words; i++) {
        const u32 o = i << 2;
        out_words[i] = (static_cast<u32>(src[o]) << 24) |
                       (static_cast<u32>(src[o + 1]) << 16) |
                       (static_cast<u32>(src[o + 2]) << 8) |
                       static_cast<u32>(src[o + 3]);
    }

    const u32 rem = buf_len & 3u;
    u32 tail = 0;
    const u32 tail_base = full_words << 2;
    for (u32 j = 0; j < rem; j++)
        tail |= static_cast<u32>(src[tail_base + j]) << (24u - (j << 3));
    tail |= 0x80u << (24u - (rem << 3));
    out_words[full_words] = tail;

    const std::uint64_t bit_len = static_cast<std::uint64_t>(buf_len) * 8ull;
    out_words[n_words - 2] = static_cast<u32>(bit_len >> 32);
    out_words[n_words - 1] = static_cast<u32>(bit_len);

    n_chunk = buf_len2 >> 6;

    // Precompute SHA-1 round 0 and the constant portion of round 1 (w[0] is invariant across timestamps).
    constexpr u32 a0 = 0x67452301u;
    constexpr u32 b0 = 0xEFCDAB89u;
    constexpr u32 c0 = 0x98BADCFEu;
    constexpr u32 d0 = 0x10325476u;
    constexpr u32 e0 = 0xC3D2E1F0u;

    const u32 w0 = out_words[0];
    const u32 f0 = d0 ^ (b0 & (c0 ^ d0));
    a1 = rotl32(a0, 5) + f0 + e0 + 0x5A827999u + w0;

    constexpr u32 b1 = a0;
    constexpr u32 c1 = rotl32(b0, 30);
    constexpr u32 d1 = c0;
    constexpr u32 e1 = d0;
    const u32 f1 = d1 ^ (b1 & (c1 ^ d1));
    const_r1 = rotl32(a1, 5) + f1 + e1 + 0x5A827999u;

    // Precompute the 8 chunk-0 expanded message words that are independent of timestamp w[1].
    // Indices: {16, 18, 19, 21, 22, 24, 27, 30} stored at out_words[208..215].
    u32 tmp_w[31];
    for (int i = 0; i < 16; i++)
        tmp_w[i] = out_words[i];
    tmp_w[1] = 0;
    for (int i = 16; i <= 30; i++)
        tmp_w[i] = rotl32(tmp_w[i - 3] ^ tmp_w[i - 8] ^ tmp_w[i - 14] ^ tmp_w[i - 16], 1);
    out_words[208] = tmp_w[16];
    out_words[209] = tmp_w[18];
    out_words[210] = tmp_w[19];
    out_words[211] = tmp_w[21];
    out_words[212] = tmp_w[22];
    out_words[213] = tmp_w[24];
    out_words[214] = tmp_w[27];
    out_words[215] = tmp_w[30];
}
