## gpg-fingerprint-filter-gpu

Generate an OpenPGP key whose fingerprint matches a specific pattern.

CUDA-powered with a fused single-kernel SHA-1 + word-level pattern matcher, `LOP3.LUT` / `SHF.L` PTX intrinsics, round 0/1 CPU precomputation, final-chunk round truncation (`r75`–`r79`), cyclic register naming, and double-buffered asynchronous CUDA streams.

### CUDA 13.x Compatibility

* **Supported Toolkits**: CUDA 11.5+ through **CUDA 13.x** (drivers **r580+** for CUDA 13.x).
* **Supported Architectures under CUDA 13.x**: Turing (`sm_75`) through Blackwell (`sm_100` / `sm_120`).
  * Note: CUDA 13.0 removed support for Maxwell, Pascal, and Volta (`sm_50`–`sm_72`). If you use an older GPU, build with CUDA 12.x.
* **Enabled Optimizations**:
  * Dynamic NVRTC compilation matching the detected GPU compute capability (`-arch=compute_XY`).
  * Native `lop3.b32` and `__funnelshift_l` hardware instructions.
  * Opt-in `#pragma enable_smem_spilling` automatically enabled on CUDA 13+ / `sm_75+` so any rare register spills use shared memory (~10× lower latency than L2).
  * `Makefile` defaults to `ARCH=native` (supports GCC 15 / Clang 20 on CUDA 13.0+).

### Build Dependencies & Installation

Required components:
* **CUDA Toolkit** (`nvcc`, `libnvrtc`, CUDA Driver API `libcuda`)
* **libgcrypt** development headers (`libgcrypt` + `pkg-config`)
* **C++ compiler** (`g++`), `make`
* **GnuPG 2.1+** (`gpg`, needed only for post-processing/export via `finalize_key.sh`)

#### Ubuntu / Debian
```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libgcrypt20-dev gnupg
# Install CUDA Toolkit from NVIDIA's official repo (example for CUDA 13.x):
# https://developer.nvidia.com/cuda-downloads
# Or distro package if available:
# sudo apt-get install -y nvidia-cuda-toolkit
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

# For CUDA < 11.5 (where -arch=native is unavailable), always pass ARCH=sm_XX:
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

During execution, progress is printed once per second with zero GPU overhead:
```text
Speed: 1.24 GH/s | HitP: 2.34% | Avg: 3.5s | P99: 16.0s
```
* **`Speed`**: End-to-end effective throughput (auto-scaled `H/s`–`TH/s`).
* **`HitP`**: Cumulative probability of having found at least one match so far ($1 - e^{-p \cdot \text{count}}$).
* **`Avg`**: Expected average time ($1 / (p \cdot \text{speed})$).
* **`P99`**: 99% confidence upper bound ($-\ln(0.01) / (p \cdot \text{speed})$).

### Pattern Syntax

* Only matches the **trailing** part of the 40-hex-digit fingerprint.
* A hex digit (`0`–`9`, `a`–`f`) matches itself.
* Any other Latin letter (`g`–`z`) matches any hex digit (same letter = same digit).
* `{N}` repeats the previous digit or group `N` times.
* `(PATTERN)` groups a sub-pattern.
* `|` separates multiple alternative patterns.

Examples:
* `deadbeef` equals regex `deadbeef$`
* `x{8}` equals regex `([0-9a-f])\1{7}$`
* `(xy){4}` equals regex `([0-9a-f][0-9a-f])\1{3}$`
* `xxxxa{4}` equals regex `([0-9a-f])\1{3}aaaa$`

### Post-Processing & Clean Key Export (`finalize_key.sh`)

The raw output file (`<output>/<timestamp>.<rand>.gpg`) contains an unencrypted primary secret key plus a placeholder `NONAME` UID. Use `finalize_key.sh` to process it inside an isolated temporary `GNUPGHOME` (never touching your `~/.gnupg`):

1. Imports the matched `.gpg` artifact.
2. Adds your real UID(s) (multiple optional emails supported).
3. Deletes the placeholder `NONAME` UID completely.
4. Completes the key to **3 keys total**: primary key (preserving the vanity fingerprint) + encryption subkey (`encr`) + 3rd subkey (`auth` by default, or `sign`).
5. Exports clean, standalone key files containing only this key and no extra data:
   * `<FPR>.pub.asc` (public key)
   * `<FPR>.sec.asc` (full secret key with all 3 keys)
   * `<FPR>.sub.asc` (secret subkeys only)

Example:
```bash
./finalize_key.sh \
  -i ./out/1700000000.12345.gpg \
  -n "Alice" \
  -e alice@example.com \
  -a alice@work.example.com \
  -t 2y \
  -o ./exported_keys
```

Optional flags:
* `--third-usage sign` to make the 3rd subkey a signing subkey instead of authentication.
* `--binary` to export binary `.gpg` files instead of ASCII-armored `.asc`.
* `--passphrase "<pass>"` to encrypt the exported secret keys.

### Manual Import (Optional)

```bash
gpg --allow-non-selfsigned-uid --import <output>/<timestamp>.<rand>.gpg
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