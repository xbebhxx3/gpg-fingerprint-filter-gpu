#include "key_test.hpp"

const char *cuGetErrorName_wrapper(CUresult err) {
    const char *msg;
    cuGetErrorName(err, &msg);
    return msg;
}

CudaManager::CudaManager(int n_block, int thread_per_block, unsigned long base_time)
    : n_block_(static_cast<u32>(n_block)),
      thread_per_block_(static_cast<u32>(thread_per_block)),
      batch_size_(static_cast<u32>(n_block) * static_cast<u32>(thread_per_block)),
      base_time_(static_cast<u32>(base_time)) {
    CU_CALL(cuInit, 0);
    CU_CALL(cuDeviceGet, &cu_device, 0);
    CU_CALL(cuDevicePrimaryCtxRetain, &cu_context, cu_device);
    CU_CALL(cuCtxSetCurrent, cu_context);

    for (int s = 0; s < NUM_STREAMS; s++) {
        CU_CALL(cuStreamCreate, &streams_[s], CU_STREAM_NON_BLOCKING);
        CU_CALL(cuMemAlloc, &d_result_[s], sizeof(u32));
        CU_CALL(cuMemsetD32Async, d_result_[s], UINT32_MAX, 1, streams_[s]);
        CU_CALL(cuMemAllocHost, reinterpret_cast<void**>(&h_result_[s]), sizeof(u32));
        CU_CALL(cuMemAllocHost, reinterpret_cast<void**>(&h_chunks_[s]), MAX_CHUNK_WORDS * sizeof(u32));
        *h_result_[s] = UINT32_MAX;
        slot_key_time0_[s] = 0;
        slot_pending_[s] = false;
    }
}

CudaManager::~CudaManager() {
    for (int s = 0; s < NUM_STREAMS; s++) {
        if (streams_[s] != nullptr)
            cuStreamSynchronize(streams_[s]);
    }

    if (cu_module != nullptr)
        cuModuleUnload(cu_module);

    for (int s = 0; s < NUM_STREAMS; s++) {
        if (d_result_[s])
            cuMemFree(d_result_[s]);
        if (h_result_[s] != nullptr)
            cuMemFreeHost(h_result_[s]);
        if (h_chunks_[s] != nullptr)
            cuMemFreeHost(h_chunks_[s]);
        if (streams_[s] != nullptr)
            cuStreamDestroy(streams_[s]);
    }

    if (cu_context != nullptr)
        CU_CALL(cuDevicePrimaryCtxRelease, cu_device);
}

void CudaManager::submit_key(int slot, const u8 *key_data, size_t key_len) {
    u32 n_chunk = 0;
    u32 a1 = 0;
    u32 const_r1 = 0;
    prepare_key(key_data, key_len, h_chunks_[slot], n_chunk, a1, const_r1);

    if (compiled_n_chunk_ != n_chunk) {
        if (cu_module != nullptr) {
            for (int s = 0; s < NUM_STREAMS; s++)
                CU_CALL(cuStreamSynchronize, streams_[s]);
        }
        compile_fused_kernel(n_chunk);
    }

    const u32 key_time0 = base_time_;
    const u32 slot_u = static_cast<u32>(slot);
    slot_key_time0_[slot] = key_time0;

    CUdeviceptr dst_chunks = d_chunks + static_cast<size_t>(slot) * MAX_CHUNK_WORDS * sizeof(u32);
    CU_CALL(cuMemcpyHtoDAsync, dst_chunks, h_chunks_[slot],
            static_cast<size_t>(n_chunk) * 16u * sizeof(u32), streams_[slot]);
    CU_CALL(cuMemcpyHtoDAsync, dst_chunks + 208u * sizeof(u32), h_chunks_[slot] + 208u,
            8u * sizeof(u32), streams_[slot]);

    void *args[] = {
        const_cast<u32*>(&key_time0),
        &a1,
        &const_r1,
        const_cast<u32*>(&slot_u),
        &d_result_[slot]
    };
    CU_CALL(cuLaunchKernel,
            cu_kernel,
            n_block_, 1, 1,
            thread_per_block_, 1, 1,
            0, streams_[slot], args, nullptr);

    CU_CALL(cuMemcpyDtoHAsync, h_result_[slot], d_result_[slot], sizeof(u32), streams_[slot]);
    slot_pending_[slot] = true;
}

u32 CudaManager::finish_slot(int slot) {
    if (!slot_pending_[slot])
        return UINT32_MAX;

    CU_CALL(cuStreamSynchronize, streams_[slot]);
    slot_pending_[slot] = false;

    const u32 offset = *h_result_[slot];
    if (offset == UINT32_MAX)
        return UINT32_MAX;

    CU_CALL(cuMemsetD32Async, d_result_[slot], UINT32_MAX, 1, streams_[slot]);
    *h_result_[slot] = UINT32_MAX;
    return slot_key_time0_[slot] - offset;
}
