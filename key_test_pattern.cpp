#include "key_test.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <map>
#include <sstream>
#include <vector>

#include <nvrtc.h>
#define NVRTC_CALL(func, args...) error_wrapper<nvrtcResult>(#func, (func)(args), NVRTC_SUCCESS, nvrtcGetErrorString)

static std::string hex_u32(u32 v) {
    std::stringstream ss;
    ss << "0x" << std::uppercase << std::hex << v << "u";
    return ss.str();
}

static std::string compile_single_pattern(const std::string &pattern, u32 &used_words, double &pat_prob) {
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
                    return "";
                break;
            case ')':
                if (bra != -1)
                    ket = static_cast<int>(tmp_out.size());
                else
                    return "";
                break;
            case '{': {
                unsigned long num = std::strtoul(++p, const_cast<char**>(&p), 10);
                if (*p != '}' || num == 0)
                    return "";

                int i0, i1;
                if (ket == -1) {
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
                    return "";
                }

                if (ket != -1)
                    bra = ket = -1;
                break;
        }
    }

    const int offset = 40 - static_cast<int>(tmp_out.size());
    if (offset < 0 || (bra != -1 && ket == -1))
        return "";

    u32 lit_mask[5] = {};
    u32 lit_val[5] = {};
    std::map<int, std::vector<int>> eq_groups;

    int constraints = 0;
    for (size_t i = 0; i < tmp_out.size(); i++) {
        const int item = tmp_out[i];
        if (item != static_cast<int>(i))
            constraints++;
        const int pos = static_cast<int>(i) + offset;
        const int word = pos >> 3;
        const int nibble = pos & 7;
        const u32 shift = static_cast<u32>((7 - nibble) * 4);

        if (item < 0) {
            const u32 digit = static_cast<u32>(item + 100);
            lit_mask[word] |= (0xFu << shift);
            lit_val[word] |= (digit << shift);
            used_words |= (1u << word);
        } else {
            eq_groups[item].push_back(pos);
        }
    }

    std::vector<std::string> clauses;

    // 1. Fixed hex literals packed into at most one word comparison per word.
    for (int w = 4; w >= 0; w--) {
        if (lit_mask[w] == 0u)
            continue;
        if (lit_mask[w] == 0xFFFFFFFFu)
            clauses.push_back("(h" + std::to_string(w) + " == " + hex_u32(lit_val[w]) + ")");
        else
            clauses.push_back("((h" + std::to_string(w) + " & " + hex_u32(lit_mask[w]) +
                              ") == " + hex_u32(lit_val[w]) + ")");
    }

    // 2. Variable symbol equalities: use shift-XOR-mask for contiguous runs inside one word.
    for (const auto &kv : eq_groups) {
        const auto &positions = kv.second;
        if (positions.size() < 2)
            continue;

        for (int p : positions)
            used_words |= (1u << (p >> 3));

        const int first_word = positions.front() >> 3;
        const bool same_word = std::all_of(positions.begin(), positions.end(),
                                           [first_word](int p) { return (p >> 3) == first_word; });
        bool contiguous = same_word;
        if (contiguous) {
            for (size_t i = 1; i < positions.size(); i++) {
                if (positions[i] != positions[i - 1] + 1) {
                    contiguous = false;
                    break;
                }
            }
        }

        if (contiguous) {
            const int len = static_cast<int>(positions.size());
            const int end_nib = positions.back() & 7;
            const u32 mask = ((1u << ((len - 1) * 4)) - 1u) << ((7 - end_nib) * 4);
            const std::string hw = "h" + std::to_string(first_word);
            clauses.push_back("(((" + hw + " ^ (" + hw + " >> 4)) & " + hex_u32(mask) + ") == 0u)");
        } else {
            const int ref_pos = positions.front();
            const std::string ref_expr = "((h" + std::to_string(ref_pos >> 3) + " >> " +
                                         std::to_string((7 - (ref_pos & 7)) * 4) + ") & 0xFu)";
            for (size_t i = 1; i < positions.size(); i++) {
                const int p = positions[i];
                const std::string cmp_expr = "((h" + std::to_string(p >> 3) + " >> " +
                                             std::to_string((7 - (p & 7)) * 4) + ") & 0xFu)";
                clauses.push_back("(" + cmp_expr + " == " + ref_expr + ")");
            }
        }
    }

    pat_prob = std::pow(16.0, -constraints);
    if (clauses.empty())
        return "1";

    std::stringstream ss;
    for (size_t i = 0; i < clauses.size(); i++) {
        if (i > 0)
            ss << " && ";
        ss << clauses[i];
    }
    return ss.str();
}

// Emits unrolled SHA-1 rounds [start_i, end_i] using cyclic register naming (zero MOVs).
static int precomputed_chunk0_ext_idx(int i) {
    switch (i) {
        case 16: return 0;
        case 18: return 1;
        case 19: return 2;
        case 21: return 3;
        case 22: return 4;
        case 24: return 5;
        case 27: return 6;
        case 30: return 7;
        default: return -1;
    }
}

static std::array<std::string, 5> emit_sha1_rounds(
        std::stringstream &ss, int start_i, int end_i, bool is_chunk0) {
    std::array<std::string, 5> v = {"a", "b", "c", "d", "e"};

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

        if (i < 16) {
            ss << "    " << v[4] << " += rotl32(" << v[0] << ", 5) + "
               << f_fn << "(" << v[1] << ", " << v[2] << ", " << v[3] << ") + "
               << k_hex << " + w[" << i << "];\n";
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
            ss << "    " << v[4] << " += rotl32(" << v[0] << ", 5) + "
               << f_fn << "(" << v[1] << ", " << v[2] << ", " << v[3] << ") + "
               << k_hex << " + w[" << i0 << "];\n";
        }

        // Skip rotating v[1] on the final round if no subsequent round reads it.
        if (i < end_i || end_i >= 77) {
            ss << "    " << v[1] << " = rotl32(" << v[1] << ", 30);\n";
        }

        // Rotate variable names right by 1: (a,b,c,d,e) -> (e,a,b,c,d).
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

static std::string build_fused_kernel_src(
        const std::string &input, u32 n_chunk, u32 thread_per_block) {
    u32 used_words = 0;
    std::string buffer = input + "|";
    std::vector<std::string> branches;

    size_t pos;
    while ((pos = buffer.find('|')) != std::string::npos) {
        std::string pat = buffer.substr(0, pos);
        buffer.erase(0, pos + 1);
        double pat_prob = 0.0;
        std::string code = compile_single_pattern(pat, used_words, pat_prob);
        if (code.empty())
            return "";
        branches.push_back(std::move(code));
    }

    if (branches.empty())
        return "";

    // Truncate final SHA-1 chunk to the minimum round needed for the lowest inspected word.
    int final_end_round = 75;
    if (used_words & 0x01u)      final_end_round = 79;
    else if (used_words & 0x02u) final_end_round = 78;
    else if (used_words & 0x04u) final_end_round = 77;
    else if (used_words & 0x08u) final_end_round = 76;
    else                         final_end_round = 75;

    std::stringstream ss;
    ss << R"(
typedef unsigned int u32;

extern "C" {
__constant__ u32 chunk_buffer[2][216];
}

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
        u32 t0, u32 a1, u32 const_r1, u32 slot, u32 * __restrict__ result) {
    const u32 index = blockIdx.x * blockDim.x + threadIdx.x;
    const u32 w1 = t0 - index;
    const u32 * __restrict__ cb = chunk_buffer[slot];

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

    const bool single_chunk = (n_chunk == 1);
    const bool need_h0 = (used_words & 0x01u) != 0;
    const bool need_h1 = (used_words & 0x02u) != 0;
    const bool need_h2 = (used_words & 0x04u) != 0;
    const bool need_h3 = (used_words & 0x08u) != 0;
    const bool need_h4 = (used_words & 0x10u) != 0;

    const int chunk0_end = single_chunk ? final_end_round : 79;
    auto v0 = emit_sha1_rounds(ss, 2, chunk0_end, true);

    if (single_chunk) {
        if (need_h0) ss << "    u32 h0 = " << final_word_expr(v0, chunk0_end, 0) << " + 0x67452301u;\n";
        if (need_h1) ss << "    u32 h1 = " << final_word_expr(v0, chunk0_end, 1) << " + 0xEFCDAB89u;\n";
        if (need_h2) ss << "    u32 h2 = " << final_word_expr(v0, chunk0_end, 2) << " + 0x98BADCFEu;\n";
        if (need_h3) ss << "    u32 h3 = " << final_word_expr(v0, chunk0_end, 3) << " + 0x10325476u;\n";
        if (need_h4) ss << "    u32 h4 = " << final_word_expr(v0, chunk0_end, 4) << " + 0xC3D2E1F0u;\n";
    } else {
        ss << "    u32 h0 = " << v0[0] << " + 0x67452301u;\n"
           << "    u32 h1 = " << v0[1] << " + 0xEFCDAB89u;\n"
           << "    u32 h2 = " << v0[2] << " + 0x98BADCFEu;\n"
           << "    u32 h3 = " << v0[3] << " + 0x10325476u;\n"
           << "    u32 h4 = " << v0[4] << " + 0xC3D2E1F0u;\n";

        for (u32 ch = 1; ch < n_chunk; ch++) {
            const bool last = (ch + 1 == n_chunk);
            const int end_r = last ? final_end_round : 79;
            ss << "\n    #pragma unroll\n"
               << "    for (int i = 0; i < 16; i++) w[i] = cb[" << (ch * 16) << " + i];\n"
               << "    a = h0; b = h1; c = h2; d = h3; e = h4;\n";
            auto vc = emit_sha1_rounds(ss, 0, end_r, false);
            if (!last || need_h0) ss << "    h0 += " << final_word_expr(vc, end_r, 0) << ";\n";
            if (!last || need_h1) ss << "    h1 += " << final_word_expr(vc, end_r, 1) << ";\n";
            if (!last || need_h2) ss << "    h2 += " << final_word_expr(vc, end_r, 2) << ";\n";
            if (!last || need_h3) ss << "    h3 += " << final_word_expr(vc, end_r, 3) << ";\n";
            if (!last || need_h4) ss << "    h4 += " << final_word_expr(vc, end_r, 4) << ";\n";
        }
    }

    ss << "\n    if (";
    for (size_t i = 0; i < branches.size(); i++) {
        if (i > 0)
            ss << " || ";
        ss << "(" << branches[i] << ")";
    }
    ss << ") atomicMin(result, index);\n}\n";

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
        if (compile_single_pattern(pat, dummy_words, pat_prob).empty())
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
    auto cuda_src = build_fused_kernel_src(pattern_, n_chunk, thread_per_block_);
    if (cuda_src.empty())
        throw std::runtime_error("invalid pattern: " + pattern_);

    if (cu_module != nullptr) {
        cuModuleUnload(cu_module);
        cu_module = nullptr;
        cu_kernel = nullptr;
        d_chunks = 0;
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

    CU_CALL(cuModuleLoadData, &cu_module, ptx.data());
    CU_CALL(cuModuleGetFunction, &cu_kernel, cu_module, "fused_sha1_pattern");

    size_t chunks_bytes = 0;
    CU_CALL(cuModuleGetGlobal, &d_chunks, &chunks_bytes, cu_module, "chunk_buffer");
    compiled_n_chunk_ = n_chunk;
}
