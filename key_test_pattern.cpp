#include "key_test.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <map>
#include <sstream>
#include <fstream>
#include <vector>

#include <nvrtc.h>
#define NVRTC_CALL(func, args...) error_wrapper<nvrtcResult>(#func, (func)(args), NVRTC_SUCCESS, nvrtcGetErrorString)

static std::string hex_u32(u32 v) {
    std::stringstream ss;
    ss << "0x" << std::uppercase << std::hex << v << "u";
    return ss.str();
}

static constexpr inline u32 rotl32_host(u32 x, u32 n) {
    return (x << n) | (x >> (32u - n));
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int popcount16(u32 m) {
    int c = 0;
    for (int i = 0; i < 16; i++)
        c += static_cast<int>((m >> i) & 1u);
    return c;
}

// Encoding for tmp_out items:
//   -100 .. -85 : exact hex literal (value = item + 100, in 0..15)
//   -200 - mask : character class 16-bit mask (mask = -(item + 200), in 1..65535)
//   >= 0        : variable symbol anchored at first occurrence index
static inline bool is_char_class(int item) { return item <= -200; }
static inline u32 char_class_mask(int item) { return static_cast<u32>(-(item + 200)); }

struct CompiledBranch {
    std::string h4_guard;     // condition depending ONLY on h4 (empty if branch doesn't constrain h4)
    std::string rest_expr;    // condition on h0..h3 (empty if branch only constrains h4)
    std::string full_expr;    // full combined condition
    bool exact_h4_lit = false;
    u32 exact_h4_val = 0;
};

static bool compile_single_pattern(const std::string &pattern,
                                   u32 &used_words,
                                   double &pat_prob,
                                   CompiledBranch &out) {
    out = CompiledBranch{};
    std::vector<int> tmp_out;
    std::map<char, int> symbol_map;

    int bra = -1, ket = -1;

    for (char i = '0'; i <= '9'; i++)
        symbol_map[i] = (i - '0') - 100;

    for (char i = 'A'; i <= 'F'; i++)
        symbol_map[i] = (i - 'A' + 10) - 100;

    for (const char *p = pattern.c_str(); *p; p++) {
        switch (*p) {
            case '(':
                if (bra == -1)
                    bra = static_cast<int>(tmp_out.size());
                else
                    return false;
                break;
            case ')':
                if (bra != -1)
                    ket = static_cast<int>(tmp_out.size());
                else
                    return false;
                break;
            case '[': {
                ++p;
                bool negate = false;
                if (*p == '^') {
                    negate = true;
                    ++p;
                }
                u32 mask = 0;
                while (*p && *p != ']') {
                    int lo = hex_val(*p);
                    if (lo < 0)
                        return false;
                    if (p[1] == '-' && p[2] && p[2] != ']') {
                        int hi = hex_val(p[2]);
                        if (hi < 0 || hi < lo)
                            return false;
                        for (int v = lo; v <= hi; v++)
                            mask |= (1u << v);
                        p += 3;
                    } else {
                        mask |= (1u << lo);
                        p += 1;
                    }
                }
                if (*p != ']')
                    return false;
                if (negate)
                    mask = (~mask) & 0xFFFFu;
                if (mask == 0u)
                    return false;

                // Single-digit class folds directly into exact literal (zero extra cost).
                if (popcount16(mask) == 1) {
                    int digit = 0;
                    while (((mask >> digit) & 1u) == 0) digit++;
                    tmp_out.push_back(digit - 100);
                } else {
                    tmp_out.push_back(-200 - static_cast<int>(mask));
                }

                if (ket != -1)
                    bra = ket = -1;
                break;
            }
            case '{': {
                unsigned long num = std::strtoul(++p, const_cast<char**>(&p), 10);
                if (*p != '}' || num == 0)
                    return false;

                int i0, i1;
                if (ket == -1) {
                    if (tmp_out.empty())
                        return false;
                    i0 = static_cast<int>(tmp_out.size()) - 1;
                    i1 = static_cast<int>(tmp_out.size());
                } else {
                    i0 = bra;
                    i1 = ket;
                    bra = ket = -1;
                }

                for (unsigned long i = 0; i < num - 1; i++)
                    for (int j = i0; j < i1; j++)
                        tmp_out.push_back(tmp_out[j]);
                break;
            }
            default:
                if (std::isdigit(static_cast<unsigned char>(*p)) ||
                    std::isalpha(static_cast<unsigned char>(*p))) {
                    char symbol = static_cast<char>(std::toupper(static_cast<unsigned char>(*p)));
                    if (symbol_map.count(symbol) == 0)
                        symbol_map[symbol] = static_cast<int>(tmp_out.size());
                    tmp_out.push_back(symbol_map[symbol]);
                } else {
                    return false;
                }

                if (ket != -1)
                    bra = ket = -1;
                break;
        }
    }

    const int offset = 40 - static_cast<int>(tmp_out.size());
    if (offset < 0 || (bra != -1 && ket == -1))
        return false;

    u32 lit_mask[5] = {};
    u32 lit_val[5] = {};
    std::map<int, std::vector<int>> eq_groups;
    std::vector<std::string> h4_clauses;
    std::vector<std::string> rest_clauses;

    double prob = 1.0;
    for (size_t i = 0; i < tmp_out.size(); i++) {
        const int item = tmp_out[i];
        const int pos = static_cast<int>(i) + offset;
        const int word = pos >> 3;
        const int nibble = pos & 7;
        const u32 shift = static_cast<u32>((7 - nibble) * 4);

        if (is_char_class(item)) {
            const u32 mask = char_class_mask(item);
            if (mask == 0xFFFFu) {
                // Full hex wildcard [0-9a-f]: emit zero instructions!
                continue;
            }
            used_words |= (1u << word);
            prob *= static_cast<double>(popcount16(mask)) / 16.0;

            const std::string nib_expr = "((h" + std::to_string(word) + " >> " +
                                         std::to_string(shift) + ") & 0xFu)";

            // Check if mask is a contiguous range [lo..hi] -> 2-instruction unsigned wrap check.
            int lo = -1, hi = -1;
            bool is_range = true;
            for (int v = 0; v < 16; v++) {
                if ((mask >> v) & 1u) {
                    if (lo == -1) lo = v;
                    else if (hi != v - 1) { is_range = false; break; }
                    hi = v;
                }
            }

            std::string expr;
            if (is_range) {
                if (lo == 0)
                    expr = "(" + nib_expr + " <= " + hex_u32(static_cast<u32>(hi)) + ")";
                else
                    expr = "((" + nib_expr + " - " + hex_u32(static_cast<u32>(lo)) +
                           ") <= " + hex_u32(static_cast<u32>(hi - lo)) + ")";
            } else {
                // Non-contiguous subset -> 16-bit lookup mask shift.
                expr = "((" + hex_u32(mask) + " >> " + nib_expr + ") & 1u)";
            }

            if (word == 4)
                h4_clauses.push_back(std::move(expr));
            else
                rest_clauses.push_back(std::move(expr));
        } else if (item < 0) {
            const u32 digit = static_cast<u32>(item + 100);
            lit_mask[word] |= (0xFu << shift);
            lit_val[word] |= (digit << shift);
            used_words |= (1u << word);
            prob /= 16.0;
        } else {
            if (item != static_cast<int>(i))
                prob /= 16.0;
            eq_groups[item].push_back(pos);
        }
    }

    pat_prob = prob;

    // 1. Fixed hex literals packed into at most one word comparison per word.
    for (int w = 4; w >= 0; w--) {
        if (lit_mask[w] == 0u)
            continue;
        std::string expr;
        if (lit_mask[w] == 0xFFFFFFFFu) {
            expr = "(h" + std::to_string(w) + " == " + hex_u32(lit_val[w]) + ")";
            if (w == 4) {
                out.exact_h4_lit = true;
                out.exact_h4_val = lit_val[4];
            }
        } else {
            expr = "((h" + std::to_string(w) + " & " + hex_u32(lit_mask[w]) +
                   ") == " + hex_u32(lit_val[w]) + ")";
        }
        if (w == 4)
            h4_clauses.insert(h4_clauses.begin(), std::move(expr));
        else
            rest_clauses.insert(rest_clauses.begin(), std::move(expr));
    }

    // 2. Variable symbol equalities: split h4-only constraints from cross-word constraints.
    for (const auto &kv : eq_groups) {
        const auto &positions = kv.second;
        if (positions.size() < 2)
            continue;

        for (int p : positions)
            used_words |= (1u << (p >> 3));

        std::vector<int> h4_pos;
        std::vector<int> other_pos;
        for (int p : positions) {
            if ((p >> 3) == 4) h4_pos.push_back(p);
            else other_pos.push_back(p);
        }

        auto emit_group = [](const std::vector<int> &pts, std::vector<std::string> &dst) {
            if (pts.size() < 2) return;
            const int first_word = pts.front() >> 3;
            const bool same_word = std::all_of(pts.begin(), pts.end(),
                                               [first_word](int p) { return (p >> 3) == first_word; });
            bool contiguous = same_word;
            if (contiguous) {
                for (size_t i = 1; i < pts.size(); i++) {
                    if (pts[i] != pts[i - 1] + 1) {
                        contiguous = false;
                        break;
                    }
                }
            }

            if (contiguous) {
                const int len = static_cast<int>(pts.size());
                const int end_nib = pts.back() & 7;
                const u32 mask = ((1u << ((len - 1) * 4)) - 1u) << ((7 - end_nib) * 4);
                const std::string hw = "h" + std::to_string(first_word);
                dst.push_back("(((" + hw + " ^ (" + hw + " >> 4)) & " + hex_u32(mask) + ") == 0u)");
            } else {
                const int ref_pos = pts.front();
                const std::string ref_expr = "((h" + std::to_string(ref_pos >> 3) + " >> " +
                                             std::to_string((7 - (ref_pos & 7)) * 4) + ") & 0xFu)";
                for (size_t i = 1; i < pts.size(); i++) {
                    const int p = pts[i];
                    const std::string cmp_expr = "((h" + std::to_string(p >> 3) + " >> " +
                                                 std::to_string((7 - (p & 7)) * 4) + ") & 0xFu)";
                    dst.push_back("(" + cmp_expr + " == " + ref_expr + ")");
                }
            }
        };

        if (h4_pos.size() >= 2 && other_pos.empty()) {
            emit_group(h4_pos, h4_clauses);
        } else if (h4_pos.size() >= 2) {
            emit_group(h4_pos, h4_clauses);
            const int ref_pos = h4_pos.front();
            const std::string ref_expr = "((h4 >> " + std::to_string((7 - (ref_pos & 7)) * 4) + ") & 0xFu)";
            for (int p : other_pos) {
                const std::string cmp_expr = "((h" + std::to_string(p >> 3) + " >> " +
                                             std::to_string((7 - (p & 7)) * 4) + ") & 0xFu)";
                rest_clauses.push_back("(" + cmp_expr + " == " + ref_expr + ")");
            }
        } else {
            emit_group(positions, rest_clauses);
        }
    }

    auto join_and = [](const std::vector<std::string> &vec) {
        if (vec.empty()) return std::string();
        std::stringstream ss;
        for (size_t i = 0; i < vec.size(); i++) {
            if (i > 0) ss << " && ";
            ss << vec[i];
        }
        return ss.str();
    };

    out.h4_guard = join_and(h4_clauses);
    out.rest_expr = join_and(rest_clauses);

    if (out.h4_guard.empty() && out.rest_expr.empty())
        out.full_expr = "1";
    else if (out.h4_guard.empty())
        out.full_expr = out.rest_expr;
    else if (out.rest_expr.empty())
        out.full_expr = out.h4_guard;
    else
        out.full_expr = out.h4_guard + " && " + out.rest_expr;

    return true;
}

static int precomputed_chunk0_ext_idx(int i) {
    switch (i) {
        case 16: case 18: case 19: case 21:
        case 22: case 24: case 27: case 30:
            return i - 16;
        default: return -1;
    }
}

static std::array<std::string, 5> emit_sha1_rounds(
        std::stringstream &ss,
        int start_i,
        int end_i,
        bool is_chunk0,
        std::array<std::string, 5> v,
        bool skip_final_v1_rot) {
    for (int i = start_i; i <= end_i; i++) {
        const char *f_fn;
        const char *k_hex;
        if (i < 20) {
            f_fn = "sha1_ch";
            k_hex = "0x5A827999u";
        } else if (i < 40) {
            f_fn = "sha1_parity";
            k_hex = "0x6ED9EBA1u";
        } else if (i < 60) {
            f_fn = "sha1_maj";
            k_hex = "0x8F1BBCDCu";
        } else {
            f_fn = "sha1_parity";
            k_hex = "0xCA62C1D6u";
        }

        std::string w_expr;
        if (i < 16) {
            w_expr = "w[" + std::to_string(i) + "]";
        } else {
            const int i0 = i & 15;
            const int i3 = (i - 3) & 15;
            const int i8 = (i - 8) & 15;
            const int i14 = (i - 14) & 15;
            const int ext_idx = is_chunk0 ? precomputed_chunk0_ext_idx(i) : -1;
            if (ext_idx >= 0) {
                ss << "    w[" << i0 << "] = cb[" << (208 + ext_idx) << "];\n";
            } else {
                ss << "    w[" << i0 << "] = rotl32(sha1_parity(w[" << i3 << "], w[" << i8
                   << "], w[" << i14 << "]) ^ w[" << i0 << "], 1);\n";
            }
            w_expr = "w[" + std::to_string(i0) + "]";
        }

        ss << "    " << v[4] << " += rotl32(" << v[0] << ", 5) + "
           << f_fn << "(" << v[1] << ", " << v[2] << ", " << v[3] << ") + "
           << k_hex << " + " << w_expr << ";\n";

        if (!(skip_final_v1_rot && i == end_i)) {
            ss << "    " << v[1] << " = rotl32(" << v[1] << ", 30);\n";
        }

        v = {v[4], v[0], v[1], v[2], v[3]};
    }

    return v;
}

static std::string final_word_expr(const std::array<std::string, 5> &v, int end_i, int w) {
    const int skip = 79 - end_i;
    const int src = w - skip;
    if (w >= 2 && src <= 1)
        return "rotl32(" + v[src] + ", 30)";
    return v[src];
}


static std::array<u32, 80> chunk0_rot_masks() {
    std::array<u32, 80> m = {};
    m[1] = 1u;
    for (int i = 16; i < 80; i++) {
        const u32 x = m[i - 3] ^ m[i - 8] ^ m[i - 14] ^ m[i - 16];
        m[i] = (x << 1) | (x >> 31);
    }
    return m;
}

static std::string build_fused_kernel_src_ilp(
        const std::vector<CompiledBranch> &branches,
        u32 thread_per_block,
        u32 ilp,
        int final_end_round,
        bool need_h0, bool need_h1, bool need_h2, bool need_h3, bool need_h4,
        bool use_early_reject,
        bool use_direct_a75,
        u32 target_a75) {
    std::stringstream ss;
    ss << R"(
typedef unsigned int u32;

struct ChunkData { u32 w[272]; };

__device__ __forceinline__ u32 rotl32(u32 x, int n) {
    return __funnelshift_l(x, x, n);
}

__device__ __forceinline__ u32 xor2(u32 a, u32 b) {
#if defined(__CUDA_ARCH__) && __CUDA_ARCH__ >= 500
    u32 r;
    asm("lop3.b32 %0, %1, %2, 0, 0x96;" : "=r"(r) : "r"(a), "r"(b));
    return r;
#else
    return a ^ b;
#endif
}

__device__ __forceinline__ u32 xor3(u32 a, u32 b, u32 c) {
#if defined(__CUDA_ARCH__) && __CUDA_ARCH__ >= 500
    u32 r;
    asm("lop3.b32 %0, %1, %2, %3, 0x96;" : "=r"(r) : "r"(a), "r"(b), "r"(c));
    return r;
#else
    return a ^ b ^ c;
#endif
}

__device__ __forceinline__ u32 add_imad(u32 a, u32 b, u32 one) {
#if defined(__CUDA_ARCH__) && __CUDA_ARCH__ >= 800
    u32 r;
    asm("mad.lo.u32 %0, %1, %2, %3;" : "=r"(r) : "r"(a), "r"(one), "r"(b));
    return r;
#else
    (void)one;
    return a + b;
#endif
}

__device__ __forceinline__ u32 sha1_ch(u32 b, u32 c, u32 d) {
#if __CUDA_ARCH__ >= 500
    u32 r;
    asm("lop3.b32 %0, %1, %2, %3, 0xCA;" : "=r"(r) : "r"(b), "r"(c), "r"(d));
    return r;
#else
    return d ^ (b & (c ^ d));
#endif
}

__device__ __forceinline__ u32 sha1_parity(u32 b, u32 c, u32 d) {
#if __CUDA_ARCH__ >= 500
    u32 r;
    asm("lop3.b32 %0, %1, %2, %3, 0x96;" : "=r"(r) : "r"(b), "r"(c), "r"(d));
    return r;
#else
    return b ^ c ^ d;
#endif
}

__device__ __forceinline__ u32 sha1_maj(u32 b, u32 c, u32 d) {
#if __CUDA_ARCH__ >= 500
    u32 r;
    asm("lop3.b32 %0, %1, %2, %3, 0xE8;" : "=r"(r) : "r"(b), "r"(c), "r"(d));
    return r;
#else
    return (b & c) | (b & d) | (c & d);
#endif
}

#if defined(__CUDACC_VER_MAJOR__) && __CUDACC_VER_MAJOR__ >= 13 && defined(__CUDA_ARCH__) && __CUDA_ARCH__ >= 750
#pragma enable_smem_spilling
#endif

extern "C" __global__ __launch_bounds__()" << thread_per_block << R"()
void fused_sha1_pattern(
        u32 t0, u32 a1, u32 const_r1, u32 one, ChunkData cbd, u32 * __restrict__ result) {
    const u32 base_idx = (blockIdx.x * blockDim.x + threadIdx.x) * )" << ilp << R"(u;
    const u32 * __restrict__ cb = cbd.w;

    // Chunk-0 words 0..15; word 1 is replaced by the per-thread timestamp.
    u32 ws[16];
    #pragma unroll
    for (int i = 0; i < 16; i++)
        ws[i] = cb[i];
)";

    const auto rot_masks = chunk0_rot_masks();
    bool need_rot[32] = {};
    for (int i = 16; i <= final_end_round; i++)
        for (int r = 1; r < 32; r++)
            if ((rot_masks[i] >> r) & 1u)
                need_rot[r] = true;

    // Reuse pairs of rotations that co-occur in several schedule words.
    const u32 share_bits48 = (1u << 4) | (1u << 8);
    const u32 share_bits67 = (1u << 6) | (1u << 7);
    bool share48 = false;
    bool share67 = false;
    for (int i = 16; i <= final_end_round; i++) {
        if ((rot_masks[i] & share_bits48) == share_bits48)
            share48 = true;
        if ((rot_masks[i] & share_bits67) == share_bits67)
            share67 = true;
    }

    for (u32 k = 0; k < ilp; k++) {
        const std::string ks = std::to_string(k);
        ss << "    const u32 idx_" << ks << " = base_idx + " << ks << "u;\n";
        ss << "    const u32 w1_" << ks << " = t0 - idx_" << ks << ";\n";
        for (int r = 1; r < 32; r++) {
            if (!need_rot[r])
                continue;
            ss << "    const u32 R_" << ks << "_" << r << " = rotl32(w1_" << ks << ", " << r << ");\n";
        }
        if (share48)
            ss << "    const u32 X48_" << ks << " = xor2(R_" << ks << "_4, R_" << ks << "_8);\n";
        if (share67)
            ss << "    const u32 X67_" << ks << " = xor2(R_" << ks << "_6, R_" << ks << "_7);\n";
        ss << "    u32 a_" << ks << " = const_r1 + w1_" << ks << ";\n";
        ss << "    u32 b_" << ks << " = a1;\n";
        ss << "    u32 c_" << ks << " = 0x59D148C0u;\n";
        ss << "    u32 d_" << ks << " = 0x7BF36AE2u;\n";
        ss << "    u32 e_" << ks << " = 0x98BADCFEu;\n";
    }

    auto linear_expr = [&](int i, u32 lane) -> std::string {
        u32 mask = rot_masks[i];
        const bool use48 = share48 && ((mask & share_bits48) == share_bits48);
        const bool use67 = share67 && ((mask & share_bits67) == share_bits67);
        if (use48)
            mask &= ~share_bits48;
        if (use67)
            mask &= ~share_bits67;

        std::vector<std::string> terms;
        terms.push_back("cb[" + std::to_string(208 + i - 16) + "]");
        if (mask & 1u)
            terms.push_back("w1_" + std::to_string(lane));
        if (use48)
            terms.push_back("X48_" + std::to_string(lane));
        if (use67)
            terms.push_back("X67_" + std::to_string(lane));
        for (int r = 1; r < 32; r++) {
            if ((mask >> r) & 1u)
                terms.push_back("R_" + std::to_string(lane) + "_" + std::to_string(r));
        }

        // Reduce with 3-input XOR gates (lop3 0x96), balancing tree depth.
        while (terms.size() > 2) {
            std::vector<std::string> next;
            size_t t = 0;
            for (; t + 2 < terms.size(); t += 3)
                next.push_back("xor3(" + terms[t] + ", " + terms[t + 1] + ", " + terms[t + 2] + ")");
            for (; t < terms.size(); t++)
                next.push_back(terms[t]);
            terms.swap(next);
        }
        if (terms.size() == 2)
            return "xor2(" + terms[0] + ", " + terms[1] + ")";
        return terms[0];
    };

    std::vector<std::array<std::string, 5>> vs(ilp);
    for (u32 k = 0; k < ilp; k++) {
        const std::string ks = std::to_string(k);
        vs[k] = {"a_" + ks, "b_" + ks, "c_" + ks, "d_" + ks, "e_" + ks};
    }

    const int main_end = use_early_reject ? 75 : final_end_round;
    const bool skip_main_rot = !use_early_reject && (final_end_round <= 76);
    // With early reject, round-75 b rotation is only consumed by the rare tail branch.
    const bool defer_main_rot75 = use_early_reject;

    auto round_consts = [](int i, const char *&f_fn, const char *&k_hex) {
        if (i < 20)      { f_fn = "sha1_ch";     k_hex = "0x5A827999u"; }
        else if (i < 40) { f_fn = "sha1_parity"; k_hex = "0x6ED9EBA1u"; }
        else if (i < 60) { f_fn = "sha1_maj";    k_hex = "0x8F1BBCDCu"; }
        else             { f_fn = "sha1_parity"; k_hex = "0xCA62C1D6u"; }
    };

    auto emit_round = [&](int i, u32 k, const std::array<std::string, 5> &v,
                          const char *f_fn, const char *k_hex, const std::string &ind) {
        const std::string w_expr = (i < 16) ? ("ws[" + std::to_string(i) + "]") : linear_expr(i, k);
        const std::string t = "_t_" + std::to_string(k) + "_" + std::to_string(i);
        ss << ind << "u32 wi = " << w_expr << ";\n";
        ss << ind << "u32 " << t << " = rotl32(" << v[0] << ", 5) + "
           << f_fn << "(" << v[1] << ", " << v[2] << ", " << v[3] << ");\n";
        ss << ind << t << " = add_imad(" << t << ", " << k_hex << ", one);\n";
        ss << ind << v[4] << " = add_imad(" << v[4] << ", " << t << ", one);\n";
        ss << ind << v[4] << " = add_imad(" << v[4] << ", wi, one);\n";
    };

    // Interleaved rounds 2..main_end (round-major to expose ILP across lanes).
    for (int i = 2; i <= main_end; i++) {
        const char *f_fn, *k_hex;
        round_consts(i, f_fn, k_hex);
        for (u32 k = 0; k < ilp; k++) {
            ss << "    {\n";
            emit_round(i, k, vs[k], f_fn, k_hex, "        ");
            ss << "    }\n";
        }
        if (!(skip_main_rot && i == main_end) && !(defer_main_rot75 && i == main_end)) {
            for (u32 k = 0; k < ilp; k++)
                ss << "    " << vs[k][1] << " = rotl32(" << vs[k][1] << ", 30);\n";
        }
        for (u32 k = 0; k < ilp; k++)
            vs[k] = {vs[k][4], vs[k][0], vs[k][1], vs[k][2], vs[k][3]};
    }

    // Per-lane check & optional rare tail rounds (76..final_end_round).
    for (u32 k = 0; k < ilp; k++) {
        ss << "    {\n";
        if (use_early_reject) {
            if (use_direct_a75) {
                ss << "        if (" << vs[k][0] << " == " << hex_u32(target_a75) << ") {\n";
            } else {
                ss << "        u32 h4 = rotl32(" << vs[k][0] << ", 30) + 0xC3D2E1F0u;\n";
                ss << "        if (";
                for (size_t i = 0; i < branches.size(); i++) {
                    if (i > 0) ss << " || ";
                    ss << "(" << branches[i].h4_guard << ")";
                }
                ss << ") {\n";
            }

            std::array<std::string, 5> vk = vs[k];
            if (defer_main_rot75)
                ss << "            " << vk[2] << " = rotl32(" << vk[2] << ", 30);\n";
            const bool skip_last_rot = (final_end_round <= 76);
            for (int i = 76; i <= final_end_round; i++) {
                const char *f_fn, *k_hex;
                round_consts(i, f_fn, k_hex);
                ss << "            {\n";
                emit_round(i, k, vk, f_fn, k_hex, "                ");
                ss << "            }\n";
                if (!(skip_last_rot && i == final_end_round))
                    ss << "            " << vk[1] << " = rotl32(" << vk[1] << ", 30);\n";
                vk = {vk[4], vk[0], vk[1], vk[2], vk[3]};
            }

            if (need_h0) ss << "            u32 h0 = " << final_word_expr(vk, final_end_round, 0) << " + 0x67452301u;\n";
            if (need_h1) ss << "            u32 h1 = " << final_word_expr(vk, final_end_round, 1) << " + 0xEFCDAB89u;\n";
            if (need_h2) ss << "            u32 h2 = " << final_word_expr(vk, final_end_round, 2) << " + 0x98BADCFEu;\n";
            if (need_h3) ss << "            u32 h3 = " << final_word_expr(vk, final_end_round, 3) << " + 0x10325476u;\n";

            if (use_direct_a75) {
                if (branches[0].rest_expr.empty())
                    ss << "            atomicMin(result, idx_" << k << ");\n";
                else
                    ss << "            if (" << branches[0].rest_expr << ") atomicMin(result, idx_" << k << ");\n";
            } else {
                ss << "            if (";
                for (size_t i = 0; i < branches.size(); i++) {
                    if (i > 0) ss << " || ";
                    ss << "(" << branches[i].full_expr << ")";
                }
                ss << ") atomicMin(result, idx_" << k << ");\n";
            }
            ss << "        }\n";
        } else if (final_end_round == 75 && use_direct_a75) {
            ss << "        if (" << vs[k][0] << " == " << hex_u32(target_a75)
               << ") atomicMin(result, idx_" << k << ");\n";
        } else {
            if (need_h0) ss << "        u32 h0 = " << final_word_expr(vs[k], final_end_round, 0) << " + 0x67452301u;\n";
            if (need_h1) ss << "        u32 h1 = " << final_word_expr(vs[k], final_end_round, 1) << " + 0xEFCDAB89u;\n";
            if (need_h2) ss << "        u32 h2 = " << final_word_expr(vs[k], final_end_round, 2) << " + 0x98BADCFEu;\n";
            if (need_h3) ss << "        u32 h3 = " << final_word_expr(vs[k], final_end_round, 3) << " + 0x10325476u;\n";
            if (need_h4) ss << "        u32 h4 = " << final_word_expr(vs[k], final_end_round, 4) << " + 0xC3D2E1F0u;\n";
            ss << "        if (";
            for (size_t i = 0; i < branches.size(); i++) {
                if (i > 0) ss << " || ";
                ss << "(" << branches[i].full_expr << ")";
            }
            ss << ") atomicMin(result, idx_" << k << ");\n";
        }
        ss << "    }\n";
    }

    ss << "}\n";
    return ss.str();
}

static std::string build_fused_kernel_src(
        const std::string &input, u32 n_chunk, u32 thread_per_block, u32 ilp) {
    u32 used_words = 0;
    std::string buffer = input + "|";
    std::vector<CompiledBranch> branches;

    size_t pos;
    while ((pos = buffer.find('|')) != std::string::npos) {
        std::string pat = buffer.substr(0, pos);
        buffer.erase(0, pos + 1);
        double pat_prob = 0.0;
        CompiledBranch br;
        if (!compile_single_pattern(pat, used_words, pat_prob, br))
            return "";
        branches.push_back(std::move(br));
    }

    if (branches.empty())
        return "";

    int final_end_round = 75;
    if (used_words & 0x01u)      final_end_round = 79;
    else if (used_words & 0x02u) final_end_round = 78;
    else if (used_words & 0x04u) final_end_round = 77;
    else if (used_words & 0x08u) final_end_round = 76;
    else                         final_end_round = 75;

    const bool single_chunk = (n_chunk == 1);
    const bool need_h0 = (used_words & 0x01u) != 0;
    const bool need_h1 = (used_words & 0x02u) != 0;
    const bool need_h2 = (used_words & 0x04u) != 0;
    const bool need_h3 = (used_words & 0x08u) != 0;
    const bool need_h4 = (used_words & 0x10u) != 0;

    const bool all_have_h4_guard = std::all_of(
        branches.begin(), branches.end(),
        [](const CompiledBranch &b) { return !b.h4_guard.empty(); });
    const bool use_early_reject = all_have_h4_guard && (final_end_round > 75);

    const bool use_direct_a75 = single_chunk && (branches.size() == 1) && branches[0].exact_h4_lit;
    const u32 target_a75 = use_direct_a75
        ? rotl32_host(branches[0].exact_h4_val - 0xC3D2E1F0u, 2u)
        : 0u;

    if (single_chunk) {
        return build_fused_kernel_src_ilp(
            branches, thread_per_block, ilp, final_end_round,
            need_h0, need_h1, need_h2, need_h3, need_h4,
            use_early_reject, use_direct_a75, target_a75);
    }

    std::stringstream ss;
    ss << R"(
typedef unsigned int u32;

struct ChunkData { u32 w[272]; };

__device__ __forceinline__ u32 rotl32(u32 x, int n) {
    return __funnelshift_l(x, x, n);
}

__device__ __forceinline__ u32 sha1_ch(u32 b, u32 c, u32 d) {
#if __CUDA_ARCH__ >= 500
    u32 r;
    asm("lop3.b32 %0, %1, %2, %3, 0xCA;" : "=r"(r) : "r"(b), "r"(c), "r"(d));
    return r;
#else
    return d ^ (b & (c ^ d));
#endif
}

__device__ __forceinline__ u32 sha1_parity(u32 b, u32 c, u32 d) {
#if __CUDA_ARCH__ >= 500
    u32 r;
    asm("lop3.b32 %0, %1, %2, %3, 0x96;" : "=r"(r) : "r"(b), "r"(c), "r"(d));
    return r;
#else
    return b ^ c ^ d;
#endif
}

__device__ __forceinline__ u32 sha1_maj(u32 b, u32 c, u32 d) {
#if __CUDA_ARCH__ >= 500
    u32 r;
    asm("lop3.b32 %0, %1, %2, %3, 0xE8;" : "=r"(r) : "r"(b), "r"(c), "r"(d));
    return r;
#else
    return (b & c) | (b & d) | (c & d);
#endif
}

#if defined(__CUDACC_VER_MAJOR__) && __CUDACC_VER_MAJOR__ >= 13 && defined(__CUDA_ARCH__) && __CUDA_ARCH__ >= 750
#pragma enable_smem_spilling
#endif

extern "C" __global__ __launch_bounds__()" << thread_per_block << R"()
void fused_sha1_pattern(
        u32 t0, u32 a1, u32 const_r1, u32 one, ChunkData cbd, u32 * __restrict__ result) {
    (void)one;
    const u32 index = blockIdx.x * blockDim.x + threadIdx.x;
    const u32 w1 = t0 - index;
    const u32 * __restrict__ cb = cbd.w;

    u32 w[16];
    #pragma unroll
    for (int i = 0; i < 16; i++)
        w[i] = cb[i];
    w[1] = w1;

    // Start directly after round 0 and round 1's constant math.
    u32 a = const_r1 + w1;
    u32 b = a1;
    u32 c = 0x59D148C0u;
    u32 d = 0x7BF36AE2u;
    u32 e = 0x98BADCFEu;
)";

    const std::array<std::string, 5> init_v = {"a", "b", "c", "d", "e"};

    auto emit_tail_and_check = [&](bool is_ch0, const std::array<std::string, 5> &v_start,
                                   const char *h0_init, const char *h1_init,
                                   const char *h2_init, const char *h3_init,
                                   bool add_assign) {
        const std::string op = add_assign ? " += " : " = ";
        const std::string decl = add_assign ? "    " : "    u32 ";

        if (use_early_reject) {
            auto v75 = emit_sha1_rounds(ss, is_ch0 ? 2 : 0, 75, is_ch0, v_start, false);

            if (use_direct_a75) {
                ss << "    if (" << v75[0] << " == " << hex_u32(target_a75) << ") {\n";
            } else {
                ss << decl << "h4" << op << "rotl32(" << v75[0] << ", 30)"
                   << (add_assign ? "" : " + 0xC3D2E1F0u") << ";\n";
                ss << "    if (";
                for (size_t i = 0; i < branches.size(); i++) {
                    if (i > 0) ss << " || ";
                    ss << "(" << branches[i].h4_guard << ")";
                }
                ss << ") {\n";
            }

            const bool skip_last_rot = (final_end_round <= 76);
            auto vfin = emit_sha1_rounds(ss, 76, final_end_round, is_ch0, v75, skip_last_rot);
            if (need_h0) ss << (add_assign ? "        h0 += " : "        u32 h0 = ") << final_word_expr(vfin, final_end_round, 0) << (add_assign ? "" : h0_init) << ";\n";
            if (need_h1) ss << (add_assign ? "        h1 += " : "        u32 h1 = ") << final_word_expr(vfin, final_end_round, 1) << (add_assign ? "" : h1_init) << ";\n";
            if (need_h2) ss << (add_assign ? "        h2 += " : "        u32 h2 = ") << final_word_expr(vfin, final_end_round, 2) << (add_assign ? "" : h2_init) << ";\n";
            if (need_h3) ss << (add_assign ? "        h3 += " : "        u32 h3 = ") << final_word_expr(vfin, final_end_round, 3) << (add_assign ? "" : h3_init) << ";\n";

            if (use_direct_a75) {
                if (branches[0].rest_expr.empty())
                    ss << "        atomicMin(result, index);\n";
                else
                    ss << "        if (" << branches[0].rest_expr << ") atomicMin(result, index);\n";
            } else {
                ss << "        if (";
                for (size_t i = 0; i < branches.size(); i++) {
                    if (i > 0) ss << " || ";
                    ss << "(" << branches[i].full_expr << ")";
                }
                ss << ") atomicMin(result, index);\n";
            }
            ss << "    }\n";
        } else if (final_end_round == 75 && use_direct_a75) {
            auto v75 = emit_sha1_rounds(ss, is_ch0 ? 2 : 0, 75, is_ch0, v_start, true);
            ss << "    if (" << v75[0] << " == " << hex_u32(target_a75) << ") atomicMin(result, index);\n";
        } else {
            const bool skip_last_rot = (final_end_round <= 76);
            auto vfin = emit_sha1_rounds(ss, is_ch0 ? 2 : 0, final_end_round, is_ch0, v_start, skip_last_rot);
            if (need_h0) ss << decl << "h0" << op << final_word_expr(vfin, final_end_round, 0) << (add_assign ? "" : h0_init) << ";\n";
            if (need_h1) ss << decl << "h1" << op << final_word_expr(vfin, final_end_round, 1) << (add_assign ? "" : h1_init) << ";\n";
            if (need_h2) ss << decl << "h2" << op << final_word_expr(vfin, final_end_round, 2) << (add_assign ? "" : h2_init) << ";\n";
            if (need_h3) ss << decl << "h3" << op << final_word_expr(vfin, final_end_round, 3) << (add_assign ? "" : h3_init) << ";\n";
            if (need_h4) ss << decl << "h4" << op << final_word_expr(vfin, final_end_round, 4) << (add_assign ? "" : " + 0xC3D2E1F0u") << ";\n";

            ss << "    if (";
            for (size_t i = 0; i < branches.size(); i++) {
                if (i > 0) ss << " || ";
                ss << "(" << branches[i].full_expr << ")";
            }
            ss << ") atomicMin(result, index);\n";
        }
    };

    if (single_chunk) {
        emit_tail_and_check(true, init_v,
                            " + 0x67452301u", " + 0xEFCDAB89u",
                            " + 0x98BADCFEu", " + 0x10325476u", false);
    } else {
        auto v0 = emit_sha1_rounds(ss, 2, 79, true, init_v, false);
        ss << "    u32 h0 = " << v0[0] << " + 0x67452301u;\n"
           << "    u32 h1 = " << v0[1] << " + 0xEFCDAB89u;\n"
           << "    u32 h2 = " << v0[2] << " + 0x98BADCFEu;\n"
           << "    u32 h3 = " << v0[3] << " + 0x10325476u;\n"
           << "    u32 h4 = " << v0[4] << " + 0xC3D2E1F0u;\n";

        for (u32 ch = 1; ch < n_chunk; ch++) {
            const bool last = (ch + 1 == n_chunk);
            ss << "\n    #pragma unroll\n"
               << "    for (int i = 0; i < 16; i++) w[i] = cb[" << (ch * 16) << " + i];\n"
               << "    a = h0; b = h1; c = h2; d = h3; e = h4;\n";
            if (!last) {
                auto vc = emit_sha1_rounds(ss, 0, 79, false, init_v, false);
                ss << "    h0 += " << vc[0] << ";\n"
                   << "    h1 += " << vc[1] << ";\n"
                   << "    h2 += " << vc[2] << ";\n"
                   << "    h3 += " << vc[3] << ";\n"
                   << "    h4 += " << vc[4] << ";\n";
            } else {
                emit_tail_and_check(false, init_v, "", "", "", "", true);
            }
        }
    }

    ss << "}\n";
    return ss.str();
}

static double compute_pattern_probability(const std::string &input) {
    double total_prob = 0.0;
    std::string buffer = input + "|";
    size_t pos;
    u32 dummy_words = 0;
    while ((pos = buffer.find('|')) != std::string::npos) {
        std::string pat = buffer.substr(0, pos);
        buffer.erase(0, pos + 1);
        double pat_prob = 0.0;
        CompiledBranch br;
        if (!compile_single_pattern(pat, dummy_words, pat_prob, br))
            return 0.0;
        total_prob += pat_prob;
    }
    return std::min(total_prob, 1.0);
}

void CudaManager::load_patterns(const std::string &input) {
    pattern_ = input;
    pattern_prob_ = compute_pattern_probability(input);
    compiled_n_chunk_ = 0;
}

void CudaManager::compile_fused_kernel(u32 n_chunk) {
    auto cuda_src = build_fused_kernel_src(pattern_, n_chunk, thread_per_block_, ilp_);
    if (cuda_src.empty())
        throw std::runtime_error("invalid pattern: " + pattern_);

    if (cu_module != nullptr) {
        cuModuleUnload(cu_module);
        cu_module = nullptr;
        cu_kernel = nullptr;
    }

    nvrtcProgram prog;
    NVRTC_CALL(nvrtcCreateProgram, &prog, cuda_src.c_str(), NULL, 0, NULL, NULL);

    int dev_major = 0, dev_minor = 0;
    CU_CALL(cuDeviceGetAttribute, &dev_major, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, cu_device);
    CU_CALL(cuDeviceGetAttribute, &dev_minor, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, cu_device);

    std::string arch = "-arch=compute_" + std::to_string(dev_major) + std::to_string(dev_minor);

    try {
        const char *opts[] = { arch.c_str() };
        NVRTC_CALL(nvrtcCompileProgram, prog, 1, opts);
    } catch (const std::runtime_error &) {
        size_t log_size = 0;
        NVRTC_CALL(nvrtcGetProgramLogSize, prog, &log_size);
        std::vector<char> log(log_size);
        NVRTC_CALL(nvrtcGetProgramLog, prog, log.data());
        fprintf(stderr, "nvrtcCompileProgram failed:\n%s\n", log.data());
        nvrtcDestroyProgram(&prog);
        throw;
    }

    size_t ptx_size = 0;
    NVRTC_CALL(nvrtcGetPTXSize, prog, &ptx_size);
    std::vector<char> ptx(ptx_size);
    NVRTC_CALL(nvrtcGetPTX, prog, ptx.data());
    NVRTC_CALL(nvrtcDestroyProgram, &prog);

    if (!dump_ptx_path_.empty()) {
        std::ofstream ofs(dump_ptx_path_, std::ios::binary | std::ios::trunc);
        if (ofs) {
            ofs.write(ptx.data(), static_cast<std::streamsize>(ptx.size() > 0 && ptx.back() == '\0' ? ptx.size() - 1 : ptx.size()));
            fprintf(stderr, "Dumped PTX (%zu bytes) to %s\n", ptx.size(), dump_ptx_path_.c_str());
        } else {
            fprintf(stderr, "Warning: failed to write PTX to %s\n", dump_ptx_path_.c_str());
        }
    }

    CU_CALL(cuModuleLoadData, &cu_module, ptx.data());
    CU_CALL(cuModuleGetFunction, &cu_kernel, cu_module, "fused_sha1_pattern");
    compiled_n_chunk_ = n_chunk;
}
