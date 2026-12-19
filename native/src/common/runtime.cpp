// SPDX-License-Identifier: GPL-3.0-or-later
// Freestanding runtime bits for the payload (-nostdlib): the compiler is
// allowed to emit calls to memcpy/memset for struct copies and zeroing.
#include <cstddef>

extern "C" void* memcpy(void* dst, const void* src, size_t n) {
    auto* d = static_cast<unsigned char*>(dst);
    auto* s = static_cast<const unsigned char*>(src);
    while (n-- > 0) *d++ = *s++;
    return dst;
}

extern "C" void* memset(void* dst, int c, size_t n) {
    auto* d = static_cast<unsigned char*>(dst);
    while (n-- > 0) *d++ = static_cast<unsigned char>(c);
    return dst;
}
