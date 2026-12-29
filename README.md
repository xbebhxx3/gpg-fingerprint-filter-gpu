## gpg-fingerprint-filter-gpu — Faster! Even Faster!

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25756466.svg)](https://doi.org/10.5281/zenodo.25756466)

Generate an OpenPGP key whose fingerprint matches a specific pattern — nearly **3× faster** than upstream on `ed25519`.

Key optimizations:
* **Fused single NVRTC kernel** (eliminates intermediate `h[0..4]` VRAM round-trips and cuts kernel launches to 1 per key).
* **Self-contained lock-free `ed25519_fast`** (bypasses `libgcrypt` global RNG locks and S-expression overhead, zero per-key heap allocations).
* **SHA-1 micro-optimizations**: CPU precomputation of Round 0/1 and the timestamp-independent part of all chunk-0 words (`w[16..79]`), GPU linear rotation-mask schedule using 20/21 `rotl(w[1], r)` basis values plus balanced 3-input `lop3.b32` XOR trees with shared rotation-pair CSE, Port-2 `IMAD` add balancing, kernel-parameter chunk data (zero constant-memory loads), `__funnelshift_l` PTX intrinsics, cyclic register naming, final-chunk tail truncation (`r75`–`r79`), Round-75 early-reject (with the round-75 `b` rotation deferred into the rare tail branch), and compile-time `target_a75` literal inversion.
* **Word-level pattern compiler** with zero-overhead lightweight character classes (`[...]`) and exact probability tracking.
* **Double-buffered asynchronous CUDA streams** overlapping CPU preparation, H2D/DtoH transfers, and kernel execution.

### Benchmark Comparison

Tested on **NVIDIA GeForce RTX 4060 Laptop GPU** (`sm_89`), `-a ed25519 'ffffffffffff'`:

| Version | `-t 15552000` (default) | `-t 100000000` | Speedup (default) |
| :--- | :---: | :---: | :---: |
| Upstream original | `4.44 GH/s` | `4.62 GH/s` | `1.00×` |
| GPU optimizations only | `4.50 GH/s` | `8.20 GH/s` | `1.01×` (`1.85×` w/ `-t`) |
| Prior baseline (`ed25519_fast` + early-reject) | `8.47 GH/s` | — | `1.91×` |
| **This fork (full + linear schedule + `mad.lo.u32` + `cmem[0]`)** | **`12.38 GH/s`** | **`~12.2-12.36 GH/s`** | **`2.79×`** |


### Build Dependencies & Installation

Required components:
* **CUDA Toolkit** (`nvcc`, `libnvrtc`, CUDA Driver API `libcuda`)
* **libgcrypt** development headers (`libgcrypt` + `pkg-config`, used for non-`ed25519` algorithms)
* **C++ compiler** (`g++`), `make`
* **GnuPG 2.1+** (`gpg`, needed only for post-processing/export via `finalize_key.sh`)

#### Ubuntu / Debian
```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libgcrypt20-dev gnupg
# Install CUDA Toolkit from NVIDIA's official repo:
# https://developer.nvidia.com/cuda-downloads
```

#### Fedora / RHEL
```bash
sudo dnf install -y gcc-c++ make pkgconf-pkg-config libgcrypt-devel gnupg2
# Install CUDA Toolkit from NVIDIA's official repo:
# https://developer.nvidia.com/cuda-downloads
```

#### Arch Linux
```bash
sudo pacman -S --needed base-devel pkgconf libgcrypt gnupg cuda
```

Ensure `nvcc` is in your `PATH`:
```bash
export PATH=/usr/local/cuda/bin:$PATH
nvcc --version
```

### Build Instructions

```bash
# Default (auto-detects native GPU architecture via -arch=native):
make clean && make

# Specify GPU architecture explicitly (e.g., RTX 30xx=sm_86, RTX 40xx=sm_89, RTX 50xx=sm_120):
make clean && make ARCH=sm_89

# For CUDA < 11.5 (where -arch=native is unavailable), pass ARCH=sm_XX explicitly:
make clean && make ARCH=sm_75
```

### Usage

```text
$ ./gpg-fingerprint-filter-gpu --help
  gpg-fingerprint-filter-gpu [OPTIONS] <pattern> <output>

  <pattern>                   Fingerprint pattern to match, for example 'X{8}|(AB){4}'
  <output>                    Save the secret key(s) to this folder
  -a, --algorithm <ALGO>      PGP key algorithm [default: rsa]
                              (rsa, rsa2048, rsa3072, rsa4096, nistp256, nistp384, nistp521, ed25519, cv25519)
  -b, --base-time <N>         Base key timestamp in UNIX epoch [default: now]
  -t, --time-offset <N>       Max key timestamp offset in seconds [default: 15552000]
  -w, --thread-per-block <N>  Number of CUDA threads per block [default: 512]
  -j, --gpg-thread <N>        Number of threads to generate keys [default: # of CPUs]
  -m, --batch-mode <Y/N>      Continue to generate keys even if a match is found [default: N]
  -h, --help
```

Live progress is printed once per second with zero GPU overhead:
```text
Speed: 12.0 GH/s | HitP: 0.05% | Avg: 6.5h | ETA: 6.5h | P99: 1.2d
```
`Avg` is the expected time to the next hit from launch; `ETA` is the remaining time estimated from `Avg` (`max(Avg - elapsed, 0)`).
When a match is found, the full 40-char fingerprint, exact creation timestamp, and elapsed time are printed:
```text
Result found!
Fingerprint:   <40-HEX-FINGERPRINT>
Creation time: <UNIX_TS> (YYYY-MM-DD HH:MM:SS UTC)
Elapsed time:  <duration> (<exact>s)
GPG key written to output/<ts>.<16-hex-fingerprint>.gpg
```
(e.g. `1700000000.37768BBF10FFFFFF.gpg`).

### Pattern Syntax

* Only matches the **trailing** part of the 40-hex-digit fingerprint.
* A hex digit (`0`–`9`, `a`–`f`) matches itself.
* Any other Latin letter (`g`–`z`) matches any hex digit (same letter = same digit).
* **`[...]` lightweight character classes** (ranges, sets, negation, zero runtime regex engine):
  * `[1-9]`, `[a-f]`, `[0-9a-f]` (full wildcard, emits zero instructions)
  * `[02468ace]` (16-bit lookup mask)
  * `[^0]` (negated class)
* `{N}` repeats the previous digit, character class, or group `N` times.
* `(PATTERN)` groups a sub-pattern.
* `|` separates multiple alternative patterns.

Examples:
* `deadbeef` equals regex `deadbeef$`
* `x{8}` equals regex `([0-9a-f])\1{7}$`
* `(xy){4}` equals regex `([0-9a-f][0-9a-f])\1{3}$`
* `xxxxa{4}` equals regex `([0-9a-f])\1{3}aaaa$`
* `[0-9a-f]{4}ffaa[1-9]{4}[a-f]{4}`

### Post-Processing & Clean Key Export (`finalize_key.sh`)

The raw output file (`<output>/<timestamp>.<last-16-hex-fingerprint>.gpg`) contains an unencrypted primary secret key plus a placeholder `NONAME` UID. Use `finalize_key.sh` inside an isolated temporary `GNUPGHOME` (never touching `~/.gnupg`) to remove `NONAME`, add one or more UIDs (email optional), complete the key to **3 keys total** (primary + `encr` + `auth`/`sign`), and export clean standalone key files (`<FPR>.pub.asc`, `<FPR>.sec.asc`, `<FPR>.sub.asc`):

```bash
./finalize_key.sh <key.gpg> -u "<uid>" [-u "<uid>" ...] [out_dir] [options]
```

Examples:
```bash
# Single name only (no email), default output directory (./exported_keys):
./finalize_key.sh out/1700000000.0123456789ABCDEF.gpg -u "Alice"

# Multiple UIDs (with and without email) and custom output directory:
./finalize_key.sh out/1700000000.0123456789ABCDEF.gpg \
  -u "Alice <alice@example.com>" \
  -u "Alice <alice@work.example.com>" \
  -u "Alice" \
  ./exported_keys

# Extra options:
./finalize_key.sh out/1700000000.0123456789ABCDEF.gpg -u "Alice <alice@example.com>" ./exported_keys -t 0 --third-usage sign --binary
```

### Manual Import (Optional)

```bash
gpg --allow-non-selfsigned-uid --import <output>/<timestamp>.<last-16-hex-fingerprint>.gpg
gpg --edit-key <KEY_FINGERPRINT>
# adduid -> uid 1 -> deluid -> save
```

### Merge `cv25519` as a Subkey

Since `cv25519` cannot be used as a primary key, merge it into an existing master key:

```bash
gpg -k --with-colons
gpg --with-keygrip -k
gpg --expert --faked-system-time="[subkey timestamp]!" --ignore-time-conflict --edit-key [master key id]
# addkey -> 13 (existing key)
```
## License

GNU General Public License v3.0, see `LICENSE`.
