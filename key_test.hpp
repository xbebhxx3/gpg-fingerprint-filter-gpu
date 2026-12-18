#ifndef _KEY_TEST_HPP_
#define _KEY_TEST_HPP_

#include <string>
#include <vector>
#include <cstdint>

#include <cuda.h>

#include "error_check.hpp"
#define CU_CALL(func, args...) error_wrapper<CUresult>(#func, (func)(args), CUDA_SUCCESS, cuGetErrorName_wrapper)

using u32 = std::uint32_t;
using u8 = std::uint8_t;

class CudaManager {
private:
    static constexpr int NUM_STREAMS = 2;
    static constexpr u32 MAX_CHUNK_WORDS = 216; // 208 chunk words + 8 precomputed chunk-0 expanded words

    u32 n_block_;
    u32 thread_per_block_;
    u32 batch_size_;
    u32 base_time_;
    u32 ilp_ = 1;

    std::string pattern_;
    std::string dump_ptx_path_;
    double pattern_prob_ = 1.0;
    u32 compiled_n_chunk_ = 0;

    CUcontext cu_context = nullptr;
    CUdevice cu_device = 0;
    CUmodule cu_module = nullptr;
    CUfunction cu_kernel = nullptr;
    CUdeviceptr d_chunks = 0;

    CUstream streams_[NUM_STREAMS] = {};
    CUdeviceptr d_result_[NUM_STREAMS] = {};
    u32 *h_result_[NUM_STREAMS] = {};
    u32 *h_chunks_[NUM_STREAMS] = {};
    u32 slot_key_time0_[NUM_STREAMS] = {};
    bool slot_pending_[NUM_STREAMS] = {};

    void compile_fused_kernel(u32 n_chunk);
    void prepare_key(const u8 *pubkey_data, size_t pubkey_len, u32 *out_words, u32 &n_chunk, u32 &a1, u32 &const_r1) const;

public:
    CudaManager(int n_block, int thread_per_block, unsigned long base_time);

    CudaManager(const CudaManager&) = delete;
    CudaManager& operator= (const CudaManager&) = delete;

    ~CudaManager();

    void load_patterns(const std::string &input);
    void submit_key(int slot, const u8 *key_data, size_t key_len);
    void submit_key(int slot, const std::vector<u8> &key) { submit_key(slot, key.data(), key.size()); }
    u32 finish_slot(int slot);
    bool is_pending(int slot) const { return slot_pending_[slot]; }
    int num_streams() const { return NUM_STREAMS; }
    double pattern_probability() const { return pattern_prob_; }
    void set_ilp(u32 ilp) { ilp_ = ilp; compiled_n_chunk_ = 0; }
    void set_dump_ptx(const std::string &path) { dump_ptx_path_ = path; }
    u32 ilp() const { return ilp_; }
};

const char *cuGetErrorName_wrapper(CUresult);

#endif
