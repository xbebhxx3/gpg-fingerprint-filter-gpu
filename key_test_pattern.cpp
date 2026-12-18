#include "key_test.hpp"

#include <algorithm>
#include <cctype>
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

static std::string compile_single_pattern(const std::string &pattern, u32 &used_words) {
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

    for (size_t i = 0; i < tmp_out.size(); i++) {
        const int item = tmp_out[i];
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

static std::string build_fused_kernel_src(const std::string &input, u32 n_chunk) {
    u32 used_words = 0;
    std::string buffer = input + "|";
    std::vector<std::string> branches;

    size_t pos;
    while ((pos = buffer.find('|')) != std::string::npos) {
        std::string pat = buffer.substr(0, pos);
        buffer.erase(0, pos + 1);
        std::string code = compile_single_pattern(pat, used_words);
        if (code.empty())
            return "";
        branches.push_back(std::move(code));
    }

    if (branches.empty())
        return "";

    std::stringstream ss;
    ss << R"(
typedef unsigned int u32;

__constant__ u32 chunk_buffer[2][208];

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

#define SHA1_STEP(f, k, wi) do { \
    u32 _t = rotl32(a, 5) + (f) + e + (k) + (wi); \
    e = d; d = c; c = rotl32(b, 30); b = a; a = _t; \
} while (0)

#define SHA1_W(i) (w[(i) & 15] = rotl32(w[((i) - 3) & 15] ^ w[((i) - 8) & 15] ^ w[((i) - 14) & 15] ^ w[(i) & 15], 1))

__device__ __forceinline__ void sha1_rounds_from2(u32 w[16], u32 &a, u32 &b, u32 &c, u32 &d, u32 &e) {
    #pragma unroll
    for (int i = 2; i < 16; i++)
        SHA1_STEP(sha1_ch(b, c, d), 0x5A827999u, w[i]);
    #pragma unroll
    for (int i = 16; i < 20; i++)
        SHA1_STEP(sha1_ch(b, c, d), 0x5A827999u, SHA1_W(i));
    #pragma unroll
    for (int i = 20; i < 40; i++)
        SHA1_STEP(sha1_parity(b, c, d), 0x6ED9EBA1u, SHA1_W(i));
    #pragma unroll
    for (int i = 40; i < 60; i++)
        SHA1_STEP(sha1_maj(b, c, d), 0x8F1BBCDCu, SHA1_W(i));
    #pragma unroll
    for (int i = 60; i < 80; i++)
        SHA1_STEP(sha1_parity(b, c, d), 0xCA62C1D6u, SHA1_W(i));
}

__device__ __forceinline__ void sha1_rounds_full(u32 w[16], u32 &a, u32 &b, u32 &c, u32 &d, u32 &e) {
    #pragma unroll
    for (int i = 0; i < 16; i++)
        SHA1_STEP(sha1_ch(b, c, d), 0x5A827999u, w[i]);
    #pragma unroll
    for (int i = 16; i < 20; i++)
        SHA1_STEP(sha1_ch(b, c, d), 0x5A827999u, SHA1_W(i));
    #pragma unroll
    for (int i = 20; i < 40; i++)
        SHA1_STEP(sha1_parity(b, c, d), 0x6ED9EBA1u, SHA1_W(i));
    #pragma unroll
    for (int i = 40; i < 60; i++)
        SHA1_STEP(sha1_maj(b, c, d), 0x8F1BBCDCu, SHA1_W(i));
    #pragma unroll
    for (int i = 60; i < 80; i++)
        SHA1_STEP(sha1_parity(b, c, d), 0xCA62C1D6u, SHA1_W(i));
}

extern "C" __global__ void fused_sha1_pattern(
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

    sha1_rounds_from2(w, a, b, c, d, e);
)";

    const bool single_chunk = (n_chunk == 1);
    const bool need_h0 = (used_words & 0x01u) != 0;
    const bool need_h1 = (used_words & 0x02u) != 0;
    const bool need_h2 = (used_words & 0x04u) != 0;
    const bool need_h3 = (used_words & 0x08u) != 0;
    const bool need_h4 = (used_words & 0x10u) != 0;

    if (!single_chunk || need_h0) ss << "    u32 h0 = a + 0x67452301u;\n";
    if (!single_chunk || need_h1) ss << "    u32 h1 = b + 0xEFCDAB89u;\n";
    if (!single_chunk || need_h2) ss << "    u32 h2 = c + 0x98BADCFEu;\n";
    if (!single_chunk || need_h3) ss << "    u32 h3 = d + 0x10325476u;\n";
    if (!single_chunk || need_h4) ss << "    u32 h4 = e + 0xC3D2E1F0u;\n";

    for (u32 ch = 1; ch < n_chunk; ch++) {
        const bool last = (ch + 1 == n_chunk);
        ss << "\n    #pragma unroll\n"
           << "    for (int i = 0; i < 16; i++) w[i] = cb[" << (ch * 16) << " + i];\n"
           << "    a = h0; b = h1; c = h2; d = h3; e = h4;\n"
           << "    sha1_rounds_full(w, a, b, c, d, e);\n";
        if (!last || need_h0) ss << "    h0 += a;\n";
        if (!last || need_h1) ss << "    h1 += b;\n";
        if (!last || need_h2) ss << "    h2 += c;\n";
        if (!last || need_h3) ss << "    h3 += d;\n";
        if (!last || need_h4) ss << "    h4 += e;\n";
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

void CudaManager::load_patterns(const std::string &input) {
    pattern_ = input;
    compiled_n_chunk_ = 0;
}

void CudaManager::compile_fused_kernel(u32 n_chunk) {
    auto cuda_src = build_fused_kernel_src(pattern_, n_chunk);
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
