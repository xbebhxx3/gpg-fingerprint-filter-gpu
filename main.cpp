#include <chrono>
#include <cmath>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>

#include <csignal>
#include <cstring>
#include <ctime>
#include <cstdint>

extern "C" {
#include <sys/stat.h>
#include <sys/sysinfo.h>
}

#include "key_test.hpp"
#include "gpg_helper.hpp"

volatile sig_atomic_t cleanup_flag = 0;

void signal_handler(int sig) {
    (void)sig;
    cleanup_flag = 1;
}

struct Config {
    std::string pattern;
    std::string output;
    std::string algorithm;
    unsigned long time_offset;
    unsigned long thread_per_block;
    unsigned long gpg_thread;
    unsigned long base_time;
    unsigned long ilp;
    std::string dump_ptx;
    bool batch_mode;
};

static std::string format_rate(double hps) {
    const char *units[] = { "H/s", "kH/s", "MH/s", "GH/s", "TH/s" };
    int u = 0;
    while (hps >= 1000.0 && u < 4) {
        hps /= 1000.0;
        u++;
    }
    char buf[64];
    snprintf(buf, sizeof(buf), "%.2f %s", hps, units[u]);
    return buf;
}

static std::string format_duration(double sec) {
    if (!std::isfinite(sec) || sec > 1e12)
        return ">30ky";
    char buf[64];
    if (sec < 60.0)
        snprintf(buf, sizeof(buf), "%.1fs", sec);
    else if (sec < 3600.0)
        snprintf(buf, sizeof(buf), "%.1fm", sec / 60.0);
    else if (sec < 86400.0)
        snprintf(buf, sizeof(buf), "%.1fh", sec / 3600.0);
    else
        snprintf(buf, sizeof(buf), "%.1fd", sec / 86400.0);
    return buf;
}

static std::string compute_sha1_hex(const std::vector<uint8_t> &data) {
    auto rotl = [](uint32_t x, uint32_t n) -> uint32_t {
        return (x << n) | (x >> (32u - n));
    };
    std::vector<uint8_t> buf = data;
    uint64_t bit_len = static_cast<uint64_t>(buf.size()) * 8ull;
    buf.push_back(0x80);
    while ((buf.size() % 64) != 56)
        buf.push_back(0x00);
    for (int i = 7; i >= 0; i--)
        buf.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFF));

    uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu;
    uint32_t h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
    for (size_t off = 0; off < buf.size(); off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            size_t o = off + static_cast<size_t>(i) * 4;
            w[i] = (static_cast<uint32_t>(buf[o]) << 24) |
                   (static_cast<uint32_t>(buf[o + 1]) << 16) |
                   (static_cast<uint32_t>(buf[o + 2]) << 8) |
                   static_cast<uint32_t>(buf[o + 3]);
        }
        for (int i = 16; i < 80; i++)
            w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20)      { f = d ^ (b & (c ^ d));           k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else             { f = b ^ c ^ d;                   k = 0xCA62C1D6u; }
            uint32_t tmp = rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl(b, 30); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    char hex[41];
    snprintf(hex, sizeof(hex), "%08X%08X%08X%08X%08X", h0, h1, h2, h3, h4);
    return hex;
}

static void save_found_key(const Config &conf, GPGKey &key, u32 result_time, double elapsed_sec) {
    key.set_creation_time(result_time);
    auto fpr_hex = compute_sha1_hex(key.load_fpr_hash_packet());
    auto packet = key.load_seckey_packet();
    // Trailing 16-char fingerprint short ID avoids collisions between matched keys.
    auto filename = conf.output + "/" + std::to_string(result_time) +
                    "." + fpr_hex.substr(fpr_hex.size() - 16) + ".gpg";
    std::ofstream fout(filename, std::ios::binary);
    fout.write(reinterpret_cast<const char*>(packet.data()), packet.size());

    // user-id packet
    fout.write("\xb4\x06NONAME", 8);

    std::time_t tt = static_cast<std::time_t>(result_time);
    std::tm utc_tm{};
    gmtime_r(&tt, &utc_tm);
    char time_buf[32];
    std::strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S UTC", &utc_tm);

    puts("\nResult found!");
    printf("Fingerprint:   %s\n", fpr_hex.c_str());
    printf("Creation time: %u (%s)\n", result_time, time_buf);
    printf("Elapsed time:  %s (%.3fs)\n", format_duration(elapsed_sec).c_str(), elapsed_sec);
    printf("GPG key written to %s\n", filename.c_str());
}

int _main(const Config &conf) {
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    umask(0077);

    const unsigned long thread_per_block = conf.thread_per_block;
    const unsigned long ilp = conf.ilp;
    const unsigned long time_offset = conf.time_offset;
    const unsigned long num_block = time_offset / (thread_per_block * ilp);
    const unsigned long long batch_hashes =
        static_cast<unsigned long long>(num_block) *
        static_cast<unsigned long long>(thread_per_block) *
        static_cast<unsigned long long>(ilp);

    GPGWorker key_worker(conf.gpg_thread, conf.algorithm);
    CudaManager manager(static_cast<int>(num_block),
                        static_cast<int>(thread_per_block),
                        conf.base_time);
    manager.set_ilp(static_cast<u32>(ilp));
    if (!conf.dump_ptx.empty())
        manager.set_dump_ptx(conf.dump_ptx);
    manager.load_patterns(conf.pattern);
    const double hit_prob = manager.pattern_probability();
    constexpr double LN_100 = 4.60517018598809136804;

    GPGKey inflight[2];
    bool has_inflight[2] = { false, false };
    uint8_t fast_pkt[54];
    int slot = 0;
    bool found_and_stop = false;

    unsigned long long count = 0ULL;
    auto t0 = std::chrono::steady_clock::now();
    auto last_print = t0;

    while (!found_and_stop) {
        if (cleanup_flag) {
            fprintf(stderr, "\nSignal caught! Let's exit...\n");
            break;
        }

        // Overlap next key preparation & H2D/kernel launch with the other stream (zero heap on ed25519).
        inflight[slot] = key_worker.recv_key();
        has_inflight[slot] = true;
        if (inflight[slot].is_fast_ed25519()) {
            const size_t pkt_len = inflight[slot].write_fast_ed25519_fpr_packet(fast_pkt);
            manager.submit_key(slot, fast_pkt, pkt_len);
        } else {
            auto packet = inflight[slot].load_fpr_hash_packet();
            manager.submit_key(slot, packet);
        }

        const int prev = slot ^ 1;
        if (manager.is_pending(prev)) {
            const u32 result_time = manager.finish_slot(prev);
            count += batch_hashes;

            if (result_time != UINT32_MAX) {
                save_found_key(conf, inflight[prev], result_time, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
                if (!conf.batch_mode)
                    found_and_stop = true;
            }
            has_inflight[prev] = false;

            auto t1 = std::chrono::steady_clock::now();
            if (std::chrono::duration<double>(t1 - last_print).count() >= 1.0) {
                double elapsed = std::chrono::duration<double>(t1 - t0).count();
                double speed = count / elapsed;
                double cum_hit_pct = -std::expm1(-hit_prob * static_cast<double>(count)) * 100.0;
                double avg_sec = (hit_prob > 0.0 && speed > 0.0) ? (1.0 / (hit_prob * speed)) : INFINITY;
                double eta_sec = (avg_sec > elapsed) ? (avg_sec - elapsed) : 0.0;
                double p99_sec = avg_sec * LN_100;
                printf("\rSpeed: %s | HitP: %.2f%% | Avg: %s | ETA: %s | P99: %s   ",
                       format_rate(speed).c_str(),
                       cum_hit_pct,
                       format_duration(avg_sec).c_str(),
                       format_duration(eta_sec).c_str(),
                       format_duration(p99_sec).c_str());
                fflush(stdout);
                last_print = t1;
            }
        }

        slot = prev;
    }

    // Drain any remaining in-flight stream on exit/signal.
    if (!found_and_stop) {
        for (int s = 0; s < manager.num_streams(); s++) {
            const int drain = (slot + s) & 1;
            if (!manager.is_pending(drain))
                continue;
            const u32 result_time = manager.finish_slot(drain);
            count += batch_hashes;
            if (result_time != UINT32_MAX && has_inflight[drain]) {
                save_found_key(conf, inflight[drain], result_time, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
                if (!conf.batch_mode)
                    break;
            }
            has_inflight[drain] = false;
        }
    }

    auto t1 = std::chrono::steady_clock::now();
    double elapsed = std::chrono::duration<double>(t1 - t0).count();
    if (elapsed > 0.0)
        printf("\rSpeed: %.4lf hashes / sec\n", count / elapsed);

    key_worker.shutdown();
    return 0;
}

void print_help(std::map<std::string, std::string> arg_map) {
    printf("  gpg-fingerprint-filter-gpu [OPTIONS] <pattern> <output>\n\n");
    printf("  <pattern>                   "
           "Fingerprint pattern to match, for example 'X{8}|(AB){4}'\n");
    printf("  <output>                    "
           "Save the secret key(s) to this folder\n");
    printf("  -a, --algorithm <ALGO>      "
           "PGP key algorithm [default: %s]\n",
           arg_map["algorithm"].c_str());
    printf("  -b, --base-time <N>         "
           "Base key timestamp in UNIX epoch [default: %s]\n",
           "now");
    printf("  -t, --time-offset <N>       "
           "Max key timestamp offset in seconds [default: %s]\n",
           arg_map["time-offset"].c_str());
    printf("  -w, --thread-per-block <N>  "
           "Number of CUDA threads per block [default: %s]\n",
           arg_map["thread-per-block"].c_str());
    printf("  -j, --gpg-thread <N>        "
           "Number of threads to generate keys [default: %s]\n",
           "# of CPUs");
    printf("  -i, --ilp <1|2|4>           "
           "Hashes interleaved per thread (single-chunk, e.g. ed25519) [default: %s]\n",
           arg_map["ilp"].c_str());
    printf("  -p, --dump-ptx <file>       "
           "Write compiled NVRTC PTX to file for SASS/ptxas inspection\n");
    printf("  -m, --batch-mode <Y/N>      "
           "Continue to generate keys even if a match is found [default: %s]\n",
           "N");
    printf("  -h, --help\n");
}

int main(int argc, char* argv[]) {
    const std::string positional_args[] = { "pattern", "output" };
    const std::string named_args[][2] = {
        { "a", "algorithm" },
        { "b", "base-time" },
        { "t", "time-offset" },
        { "w", "thread-per-block" },
        { "i", "ilp" },
        { "p", "dump-ptx" },
        { "j", "gpg-thread" },
        { "m", "batch-mode" },
    };

    // default args
    std::map<std::string, std::string> arg_map_default;
    arg_map_default["algorithm"] = "rsa";
    arg_map_default["base-time"] = std::to_string(time(NULL));
    arg_map_default["time-offset"] = "15552000";
    arg_map_default["thread-per-block"] = "512";
    arg_map_default["ilp"] = "1";
    arg_map_default["dump-ptx"] = "";
    arg_map_default["gpg-thread"] = std::to_string(std::max(get_nprocs(), 1));
    arg_map_default["batch-mode"] = "N";

    auto arg_map = arg_map_default;
    std::string next_key = "";

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];

        if (arg == "-h" || arg == "--help") {
            print_help(arg_map_default);
            return 0;
        }

        if (next_key != "") {
            arg_map[next_key] = arg;
            next_key = "";
            continue;
        }

        for (auto &row: named_args)
            if (arg == "-" + row[0] || arg == "--" + row[1]) {
                next_key = row[1];
                break;
            }

        if (next_key == "") {
            bool parsed = false;

            for (auto &pos_arg: positional_args)
                if (arg_map.count(pos_arg) == 0) {
                    arg_map[pos_arg] = arg;
                    parsed = true;
                    break;
                }

            if (!parsed) {
                fprintf(stderr, "Unknown argument: %s\n\n", arg.c_str());
                print_help(arg_map_default);
                return EXIT_FAILURE;
            }
        }
    }

    Config config;
    try {
        config.pattern = arg_map.at("pattern");
        config.output = arg_map.at("output");
        config.algorithm = arg_map.at("algorithm");
        config.base_time = std::stoul(arg_map.at("base-time"));
        config.time_offset = std::stoul(arg_map.at("time-offset"));
        config.thread_per_block = std::stoul(arg_map.at("thread-per-block"));
        config.ilp = std::stoul(arg_map.at("ilp"));
        if (config.ilp != 1 && config.ilp != 2 && config.ilp != 4) {
            fprintf(stderr, "Invalid --ilp value: %lu (supported: 1, 2, 4)\n", config.ilp);
            return EXIT_FAILURE;
        }
        config.dump_ptx = arg_map.at("dump-ptx");
        config.gpg_thread = std::stoul(arg_map.at("gpg-thread"));
        config.batch_mode = arg_map.at("batch-mode")[0] == 'Y' ||
                            arg_map.at("batch-mode")[0] == 'y';
    } catch (const std::out_of_range &e) {
        fprintf(stderr, "Missing argument!\n\n");
        print_help(arg_map_default);
        return EXIT_FAILURE;
    }

    try {
        mkdir(config.output.c_str(), 0700);
        return _main(config);
    } catch (const std::runtime_error &e) {
        // avoid annoying SIGABRT
        std::cerr << e.what() << std::endl;
        return EXIT_FAILURE;
    }
}
