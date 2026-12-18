#ifndef _ED25519_FAST_HPP_
#define _ED25519_FAST_HPP_

#include <cstdint>

// Self-contained, lock-free, zero-allocation Ed25519 keypair generation.
// Generates a fresh CSPRNG 32-byte seed and computes the RFC 8032 compressed public key.
void ed25519_fast_keypair(uint8_t out_seed[32], uint8_t out_pub[32]);

// Deterministic public key derivation from a 32-byte seed (RFC 8032).
void ed25519_fast_pubkey_from_seed(const uint8_t seed[32], uint8_t out_pub[32]);

#endif
