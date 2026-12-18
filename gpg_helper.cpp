#include "gpg_helper.hpp"
#include "ed25519_fast.hpp"

#include <csignal>
#include <cstring>
#include <fstream>

using sexp_ptr = std::unique_ptr<gcry_sexp, decltype(&gcry_sexp_release)>;
using mpi_ptr = std::unique_ptr<gcry_mpi, decltype(&gcry_free)>;

static const uint8_t ED25519_CURVE_OID[10] = {
    9, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01
};

static std::vector<uint8_t> encode_pgp_mpi(const uint8_t *data, size_t len) {
    size_t i = 0;
    while (i < len && data[i] == 0)
        i++;
    std::vector<uint8_t> out;
    if (i == len) {
        out.push_back(0);
        out.push_back(0);
        return out;
    }
    const uint8_t msb = data[i];
    size_t msb_bits = 8;
    while (msb_bits > 0 && ((msb >> (msb_bits - 1)) & 1u) == 0)
        msb_bits--;
    const size_t nbytes = len - i;
    const uint16_t nbits = static_cast<uint16_t>((nbytes - 1) * 8 + msb_bits);
    out.reserve(2 + nbytes);
    out.push_back(static_cast<uint8_t>(nbits >> 8));
    out.push_back(static_cast<uint8_t>(nbits & 0xFF));
    out.insert(out.end(), data + i, data + len);
    return out;
}

static std::vector<uint8_t> load_key_param(const sexp_ptr &key, char name) {
    char tmp[2] = { name, 0 };
    sexp_ptr n_sexp(gcry_sexp_find_token(key.get(), tmp, 0), gcry_sexp_release);

    if (n_sexp == nullptr)
        throw std::runtime_error(std::string("bad key parameter: ") + name);

    mpi_ptr mp(gcry_sexp_nth_mpi(n_sexp.get(), 1, GCRYMPI_FMT_USG), gcry_free);
    if (mp == nullptr)
        throw std::runtime_error(std::string("bad key parameter: ") + name);

    uint8_t *buf;
    size_t nbytes;
    GCRY_CALL(gcry_mpi_aprint, GCRYMPI_FMT_PGP, &buf, &nbytes, mp.get());
    std::vector<uint8_t> ret(buf, buf + nbytes);
    gcry_free(buf);

    return ret;
}

GPGKey::GPGKey(const std::string &algorithm) {
    if (algorithm == "ed25519") {
        // Lock-free, zero-heap, zero-libgcrypt fast path.
        pk_algo = PK_EDDSA;
        creation_time = 0;
        fast_ed25519_ = true;
        ed25519_fast_keypair(ed_seed_, ed_pub_);
        return;
    }

    std::string s_expr;
    std::vector<uint8_t> curve_oid;

    if (algorithm == "rsa" || algorithm == "rsa2048") {
        s_expr = "(genkey(rsa(nbits 4:2048)))";
        pk_algo = PK_RSA;
    } else if (algorithm == "rsa3072") {
        s_expr = "(genkey(rsa(nbits 4:3072)))";
        pk_algo = PK_RSA;
    } else if (algorithm == "rsa4096") {
        s_expr = "(genkey(rsa(nbits 4:4096)))";
        pk_algo = PK_RSA;
    } else if (algorithm == "nistp256") {
        s_expr = "(genkey(ecc(curve nistp256)(flags nocomp)))";
        curve_oid = { 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
        pk_algo = PK_ECDSA;
    } else if (algorithm == "nistp384") {
        s_expr = "(genkey(ecc(curve nistp384)(flags nocomp)))";
        curve_oid = { 5, 0x2B, 0x81, 0x04, 0x00, 0x22 };
        pk_algo = PK_ECDSA;
    } else if (algorithm == "nistp521") {
        s_expr = "(genkey(ecc(curve nistp521)(flags nocomp)))";
        curve_oid = { 5, 0x2B, 0x81, 0x04, 0x00, 0x23 };
        pk_algo = PK_ECDSA;
    } else if (algorithm == "cv25519") {
        s_expr = "(genkey(ecc(curve Curve25519)(flags djb-tweak comp)))";
        curve_oid = { 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01 };
        pk_algo = PK_ECDH;
    } else {
        throw std::runtime_error("unsupported algorithm: " + algorithm);
    }

    gcry_sexp_t tmp;

    GCRY_CALL(gcry_sexp_build, &tmp, NULL, s_expr.c_str());
    sexp_ptr genkey_param(tmp, gcry_sexp_release);

    GCRY_CALL(gcry_pk_genkey, &tmp, genkey_param.get());
    sexp_ptr keypair(tmp, gcry_sexp_release);

    sexp_ptr public_key(gcry_sexp_find_token(keypair.get(), "public-key", 0), gcry_sexp_release);
    sexp_ptr private_key(gcry_sexp_find_token(keypair.get(), "private-key", 0), gcry_sexp_release);

    std::string private_param_names;
    std::string public_param_names;

    if (pk_algo == PK_RSA) {
        public_param_names = "ne";
        private_param_names = "dpqu";
    } else if (pk_algo == PK_ECDSA || pk_algo == PK_EDDSA || pk_algo == PK_ECDH) {
        public_params.push_back(curve_oid);
        public_param_names = "q";
        private_param_names = "d";
    }

    for (auto k: public_param_names)
        public_params.emplace_back(load_key_param(public_key, k));

    if (pk_algo == PK_ECDH)
        public_params.push_back({0x03, 0x01, 0x08, 0x07});

    for (auto k: private_param_names)
        private_params.emplace_back(load_key_param(private_key, k));

    creation_time = 0;
}

size_t GPGKey::write_fast_ed25519_fpr_packet(uint8_t out[54]) const {
    // 0x99, octet_count=0x0033 (51), version=0x04, time=0, algo=22 (PK_EDDSA)
    out[0] = 0x99;
    out[1] = 0x00;
    out[2] = 0x33;
    out[3] = 0x04;
    out[4] = static_cast<uint8_t>(creation_time >> 24);
    out[5] = static_cast<uint8_t>((creation_time >> 16) & 0xFF);
    out[6] = static_cast<uint8_t>((creation_time >> 8) & 0xFF);
    out[7] = static_cast<uint8_t>(creation_time & 0xFF);
    out[8] = PK_EDDSA;
    std::memcpy(out + 9, ED25519_CURVE_OID, 10);
    // MPI(0x40 || ed_pub[32]) -> bit length 263 (0x0107)
    out[19] = 0x01;
    out[20] = 0x07;
    out[21] = 0x40;
    std::memcpy(out + 22, ed_pub_, 32);
    return 54;
}

std::vector<uint8_t> GPGKey::load_fpr_hash_packet() const {
    if (fast_ed25519_) {
        std::vector<uint8_t> buf(54);
        write_fast_ed25519_fpr_packet(buf.data());
        return buf;
    }

    std::vector<uint8_t> buf;
    uint16_t octet_count;

    buf.push_back(0x99);

    octet_count = 6;
    for (auto &item: public_params)
        octet_count += item.size();

    buf.reserve(octet_count + 3);
    buf.push_back(octet_count >> 8);
    buf.push_back(octet_count & 0xFF);

    buf.push_back(0x04);

    buf.push_back(creation_time >> 24);
    buf.push_back((creation_time >> 16) & 0xFF);
    buf.push_back((creation_time >> 8) & 0xFF);
    buf.push_back(creation_time & 0xFF);

    buf.push_back(pk_algo);

    for (auto &item: public_params)
        buf.insert(buf.end(), item.begin(), item.end());

    return buf;
}

std::vector<uint8_t> GPGKey::load_seckey_packet() const {
    std::vector<uint8_t> buf;
    uint32_t octet_count;

    if (fast_ed25519_) {
        const auto mpi_d = encode_pgp_mpi(ed_seed_, 32);
        octet_count = static_cast<uint32_t>(9 + 10 + 35 + mpi_d.size());
        buf.reserve(octet_count + 2);
        buf.push_back(0x94);
        buf.push_back(static_cast<uint8_t>(octet_count & 0xFF));
        buf.push_back(0x04);
        buf.push_back(static_cast<uint8_t>(creation_time >> 24));
        buf.push_back(static_cast<uint8_t>((creation_time >> 16) & 0xFF));
        buf.push_back(static_cast<uint8_t>((creation_time >> 8) & 0xFF));
        buf.push_back(static_cast<uint8_t>(creation_time & 0xFF));
        buf.push_back(PK_EDDSA);
        buf.insert(buf.end(), ED25519_CURVE_OID, ED25519_CURVE_OID + 10);
        buf.push_back(0x01);
        buf.push_back(0x07);
        buf.push_back(0x40);
        buf.insert(buf.end(), ed_pub_, ed_pub_ + 32);
        buf.push_back(0); // unencrypted S2K
        uint16_t csum = 0;
        for (uint8_t b : mpi_d) {
            csum += b;
            buf.push_back(b);
        }
        buf.push_back(static_cast<uint8_t>(csum >> 8));
        buf.push_back(static_cast<uint8_t>(csum & 0xFF));
        return buf;
    }

    octet_count = 9;
    for (auto &params: { public_params, private_params })
        for (auto &item: params)
            octet_count += item.size();

    if (octet_count < 192) {
        buf.reserve(octet_count + 2);
        buf.push_back(0x94);
        buf.push_back(octet_count & 0xFF);
    } else if (octet_count < 8384) {
        buf.reserve(octet_count + 3);
        buf.push_back(0x95);
        buf.push_back(octet_count >> 8);
        buf.push_back(octet_count & 0xFF);
    } else {
        buf.reserve(octet_count + 5);
        buf.push_back(0x96);
        buf.push_back(octet_count >> 24);
        buf.push_back((octet_count >> 16) & 0xFF);
        buf.push_back((octet_count >> 8) & 0xFF);
        buf.push_back(octet_count & 0xFF);
    }

    buf.push_back(0x04);

    buf.push_back(creation_time >> 24);
    buf.push_back((creation_time >> 16) & 0xFF);
    buf.push_back((creation_time >> 8) & 0xFF);
    buf.push_back(creation_time & 0xFF);

    buf.push_back(pk_algo);

    for (auto &item: public_params)
        buf.insert(buf.end(), item.begin(), item.end());

    buf.push_back(0);

    uint16_t csum = 0;
    for (auto &item: private_params)
        for (auto n: item) {
            csum += n;
            buf.push_back(n);
        }

    buf.push_back(csum >> 8);
    buf.push_back(csum & 0xFF);

    return buf;
}

void GPGKey::set_creation_time(uint32_t timestamp) {
    creation_time = timestamp;
}

GPGWorker::GPGWorker(size_t n_thread, const std::string &algo):
        algorithm(algo),
        key_stack(n_thread * 4) {
    if (algo != "ed25519") {
        // Only initialize libgcrypt when using non-ed25519 algorithms.
        NULLABLE_CALL(gcry_check_version, GCRYPT_VERSION);
        GCRY_CALL(gcry_control, GCRYCTL_DISABLE_SECMEM, 0);
        GCRY_CALL(gcry_control, GCRYCTL_INITIALIZATION_FINISHED, 0);
    }

    for (size_t i = 0; i < n_thread; i++) {
        threads.emplace_back([this]() {
            sigset_t signal_mask;
            sigemptyset(&signal_mask);
            sigaddset(&signal_mask, SIGINT);
            sigaddset(&signal_mask, SIGTERM);
            DIE_ON_ERR(pthread_sigmask(SIG_BLOCK, &signal_mask, NULL) == 0);
            worker();
        });
    }
}

GPGWorker::~GPGWorker() {
    if (!shutdown_flag)
        shutdown();
}

void GPGWorker::worker() {
    while (!shutdown_flag)
        key_stack.emplace(algorithm);
}

GPGKey GPGWorker::recv_key() {
    return key_stack.pop();
}

void GPGWorker::shutdown() {
    shutdown_flag = true;
    key_stack.stop();

    for (auto &t: threads)
        t.join();
}
