// SPDX-License-Identifier: GPL-3.0-or-later
// ZPanxcz - compile-time string obfuscation.
//
// Threat: an app (or a static scanner over the mapped payload before eviction
// would be too late, but a scanner over the *zygote* image or a dumped core)
// greps .rodata for "zpanxcz", "/data/adb", "system_server", module ids, etc.
//
// Every identifier or path that would be a useful signature is stored XORed
// with a per-string seed and only materialized on the stack for the few
// instructions that need it, then wiped. This is anti-signature, not
// cryptography: it stops string scanning and trivially-dumped cores, nothing
// more. Never put a secret in here.
#pragma once

#include <cstddef>
#include <cstdint>

namespace zpanxcz {

template <size_t N, uint32_t Seed>
struct ObfString {
    char data[N];

    constexpr explicit ObfString(const char (&s)[N]) : data{} {
        for (size_t i = 0; i < N; i++) {
            data[i] = static_cast<char>(static_cast<uint8_t>(s[i]) ^ key(i));
        }
    }

    static constexpr uint8_t key(size_t i) {
        uint32_t x = Seed * 0x9E3779B1u + static_cast<uint32_t>(i) * 0x85EBCA6Bu;
        x ^= x >> 13;
        x *= 0xC2B2AE35u;
        x ^= x >> 16;
        return static_cast<uint8_t>(x & 0xFFu);
    }

    void decode(char (&out)[N]) const {
        for (size_t i = 0; i < N; i++) {
            out[i] = static_cast<char>(static_cast<uint8_t>(data[i]) ^ key(i));
        }
        out[N - 1] = '\0';
    }
};

// Decode into a local buffer and wipe it when the scope ends.
template <size_t N, uint32_t Seed>
class ScopedString {
public:
    explicit ScopedString(const ObfString<N, Seed>& s) { s.decode(buf_); }
    ~ScopedString() {
        for (size_t i = 0; i < N; i++) buf_[i] = 0;
    }
    ScopedString(const ScopedString&) = delete;
    ScopedString& operator=(const ScopedString&) = delete;

    const char* c_str() const { return buf_; }
    size_t size() const { return N - 1; }

private:
    char buf_[N];
};

inline void secure_zero(void* p, size_t n) {
    volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
    while (n-- > 0) *v++ = 0;
}

// Usage:
//   static constexpr ObfString<sizeof("/proc/self/maps"), 0x51A7u> kMaps("/proc/self/maps");
//   ScopedString s(kMaps);
//   open(s.c_str(), ...);
//
// The seed is per-callsite; distinct seeds guarantee the same plaintext does
// not produce the same ciphertext in two places.
#define ZP_OBF(name, lit, seed) \
    static constexpr ::zpanxcz::ObfString<sizeof(lit), static_cast<uint32_t>(seed)> name(lit)

} // namespace zpanxcz
