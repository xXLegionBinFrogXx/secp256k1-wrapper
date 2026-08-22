/*
 * secp256k1_wrapper - convenience wrapper around libsecp256k1
 *
 * Copyright (c) 2025 xXLegionBinFrogXx
 *
 * This file is licensed under the MIT License.
 * See the LICENSE file in the project root for details.
 *
 * This project incorporates code from libsecp256k1,
 * copyright (c) 2013 Bitcoin Core Developers, MIT License.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#define __STDC_WANT_LIB_EXT1__ 1

#include "secp256k1_wrapper.h"
#include "secp256k1.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_schnorrsig.h"
#include <string.h>
#if defined(HAVE_EXPLICIT_BZERO)
#include <strings.h>
#endif

#if defined(__cplusplus)
#error Trying to compile a C project with a C++ compiler.
#endif

/* ---------- Platform headers ---------- */

#if defined(_WIN32)
  /*
   * The defined WIN32_NO_STATUS macro disables return code definitions in
   * windows.h, which avoids "macro redefinition" MSVC warnings in ntstatus.h.
   */
  #define WIN32_NO_STATUS
  #include <windows.h>
  #undef WIN32_NO_STATUS
  #include <ntstatus.h>
  #include <bcrypt.h>
  #include <limits.h>
#elif defined(__linux__) || defined(__FreeBSD__)
  #include <sys/random.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <unistd.h>
#elif defined(__APPLE__)
  // CCRandomGenerateBytes (in libSystem)
  #include <CommonCrypto/CommonRandom.h>
  #if defined(USE_SECURITY_RNG)
    #include <Security/SecRandom.h>
  #endif
  #include <sys/random.h>
  #include <unistd.h>
#elif defined(__OpenBSD__) || defined(__FreeBSD__) || defined(__NetBSD__)
  #include <sys/random.h>
  #include <unistd.h>
  #include <stdlib.h>
#else
  #error "Couldn't identify the OS"
#endif


/* Secure memory zeroing that won't be optimized away */
void secp256k1_wrapper_memzero(void *p, size_t n) {
    if (p == NULL || n == 0) {
        return;
    }
#if defined(_WIN32)
    SecureZeroMemory(p, n);
#elif defined(HAVE_EXPLICIT_BZERO)
    explicit_bzero(p, n);   // libc-guaranteed, not reliant on compiler-barrier semantics
#elif defined(__STDC_LIB_EXT1__)
    (void)memset_s(p, n, 0, n);   // In case someone actually implemented section K
#elif defined(__GNUC__) || defined(__clang__)

    /* Let the compiler emit an efficient memset, then block DSE with a
       compiler barrier that "uses" ptr and clobbers memory.
       This method is used in Linux kernel : `memzero_explicit()` see the `barrier_data`
       ```
       static inline void memzero_explicit(void *s, size_t count){
	        memset(s, 0, count);
	        barrier_data(s);
        }
        ```*/

    memset(p, 0, n);
    __asm__ __volatile__ ("" : : "r"(p) : "memory");
#else
    /* Fallback. cannot be optimized away, I hope */
    typedef void *(*memset_fn)(void *, int, size_t);
    volatile memset_fn vmemset = memset;
    vmemset(p, 0, n);

#endif
}

const char* secp256k1_wrapper_get_version(void) {
    return SECP256K1_WRAPPER_STR(SECP256K1_WRAPPER_VERSION_MAJOR) "." SECP256K1_WRAPPER_STR(SECP256K1_WRAPPER_VERSION_MINOR) "." SECP256K1_WRAPPER_STR(SECP256K1_WRAPPER_VERSION_PATCH);
}


static int create_randomized_context(secp256k1_context** ctx_out) {
    if (ctx_out == NULL) {
        return -1;
    }

    *ctx_out = NULL;

    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (ctx == NULL) {
        return -2;
    }

    unsigned char randomize[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    if (secp256k1_wrapper_fill_random(randomize, sizeof(randomize)) != 0) {
        secp256k1_wrapper_memzero(randomize, sizeof(randomize));
        secp256k1_context_destroy(ctx);
        return -3;
    }

    int randomized = secp256k1_context_randomize(ctx, randomize);
    secp256k1_wrapper_memzero(randomize, sizeof(randomize));

    if (!randomized) {
        secp256k1_context_destroy(ctx);
        return -4;
    }

    *ctx_out = ctx;
    return 0;
}

// Function that generates and returns both private and public keys
int secp256k1_wrapper_generate_keys(unsigned char* privkey_out, unsigned char* pubkey_out, size_t pubkey_out_len, int compressed) {

    if (privkey_out == NULL || pubkey_out == NULL || (compressed != 0 && compressed != 1)) {
        return -1;
    }

    size_t pubkey_len = compressed ? SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE : SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE;
    if (pubkey_out_len < pubkey_len) {
        return -8;
    }
    int flags = compressed ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED;


    secp256k1_context* ctx = NULL;
    int context_result = create_randomized_context(&ctx);
    if (context_result != 0) {
        return context_result;
    }

    // Generate private key
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    do {
        if (secp256k1_wrapper_fill_random(privkey, sizeof(privkey)) != 0) {
            secp256k1_wrapper_memzero(privkey, sizeof(privkey));
            secp256k1_context_destroy(ctx);
            return -3;
        }
    } while (!secp256k1_ec_seckey_verify(ctx, privkey));

    // Create public key
    secp256k1_pubkey pubkey;
    if (!secp256k1_ec_pubkey_create(ctx, &pubkey, privkey)) {
        secp256k1_wrapper_memzero(privkey, sizeof(privkey));
        secp256k1_context_destroy(ctx);
        return -5;
    }

    if (!secp256k1_ec_pubkey_serialize(ctx, pubkey_out, &pubkey_len, &pubkey, flags)) {
        secp256k1_wrapper_memzero(privkey, sizeof(privkey));
        secp256k1_context_destroy(ctx);
        return -6;
    }

    // Safe since both are 32 bytes
    memcpy(privkey_out, privkey, sizeof(privkey));

    secp256k1_wrapper_memzero(privkey, sizeof(privkey));
    secp256k1_context_destroy(ctx);
    return 0;
}


int secp256k1_wrapper_derive_pubkey(const unsigned char* privkey, unsigned char* pubkey_out, size_t pubkey_out_len, int compressed) {

    if (privkey == NULL || pubkey_out == NULL || (compressed != 0 && compressed != 1)) {
        return -1;
    }

    size_t pubkey_len = compressed ? SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE : SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE;
    if (pubkey_out_len < pubkey_len) {
        return -8;
    }
    int flags = compressed ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED;

    secp256k1_context* ctx = NULL;
    int context_result = create_randomized_context(&ctx);
    if (context_result != 0) {
        return context_result;
    }

    if (!secp256k1_ec_seckey_verify(ctx, privkey)) {
        secp256k1_context_destroy(ctx);
        return -7;
    }

    secp256k1_pubkey pubkey;
    if (!secp256k1_ec_pubkey_create(ctx, &pubkey, privkey)) {
        secp256k1_context_destroy(ctx);
        return -5;
    }

    if (!secp256k1_ec_pubkey_serialize(ctx, pubkey_out, &pubkey_len, &pubkey, flags)) {
        secp256k1_context_destroy(ctx);
        return -6;
    }

    secp256k1_context_destroy(ctx);
    return 0;
}


int secp256k1_wrapper_verify_privkey(const unsigned char* privkey) {
    if (privkey == NULL) {
        return -1;
    }

    secp256k1_selftest();

    if (!secp256k1_ec_seckey_verify(secp256k1_context_static, privkey)) {
        return -7;
    }
    return 0;
}


int secp256k1_wrapper_derive_xonly_pubkey(const unsigned char* privkey, unsigned char* xonly_out, size_t xonly_out_len) {
    if (privkey == NULL || xonly_out == NULL) {
        return -1;
    }
    if (xonly_out_len < SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE) {
        return -8;
    }

    secp256k1_context* ctx = NULL;
    if (create_randomized_context(&ctx) != 0) {
        return -2;
    }

    if (!secp256k1_ec_seckey_verify(ctx, privkey)) {
        secp256k1_context_destroy(ctx);
        return -7;
    }

    secp256k1_pubkey pubkey;
    if (!secp256k1_ec_pubkey_create(ctx, &pubkey, privkey)) {
        secp256k1_context_destroy(ctx);
        return -5;
    }

    secp256k1_xonly_pubkey xonly;
    if (!secp256k1_xonly_pubkey_from_pubkey(ctx, &xonly, NULL, &pubkey)) {
        secp256k1_context_destroy(ctx);
        return -5;
    }

    if (!secp256k1_xonly_pubkey_serialize(ctx, xonly_out, &xonly)) {
        secp256k1_context_destroy(ctx);
        return -6;
    }

    secp256k1_context_destroy(ctx);
    return 0;
}

int secp256k1_wrapper_taproot_tweak_pubkey(const unsigned char* internal_xonly,const unsigned char* tweak32,unsigned char* output_key_out, size_t output_key_out_len) {
    if (internal_xonly == NULL || tweak32 == NULL || output_key_out == NULL) {
        return -1;
    }
    if (output_key_out_len < SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE) {
        return -8;
    }

    secp256k1_context* ctx = NULL;
    if (create_randomized_context(&ctx) != 0) {
        return -2;
    }

    secp256k1_xonly_pubkey internal;
    if (!secp256k1_xonly_pubkey_parse(ctx, &internal, internal_xonly)) {
        secp256k1_context_destroy(ctx);
        return -5;
    }

    /* The tweaked result is a full pubkey; it is converted to its x-only
       (even-Y) representation on serialization below. */
    secp256k1_pubkey tweaked;
    if (!secp256k1_xonly_pubkey_tweak_add(ctx, &tweaked, &internal, tweak32)) {
        secp256k1_context_destroy(ctx);
        return -5;
    }

    secp256k1_xonly_pubkey tweaked_xonly;
    if (!secp256k1_xonly_pubkey_from_pubkey(ctx, &tweaked_xonly, NULL, &tweaked)) {
        secp256k1_context_destroy(ctx);
        return -6;
    }

    if (!secp256k1_xonly_pubkey_serialize(ctx, output_key_out, &tweaked_xonly)) {
        secp256k1_context_destroy(ctx);
        return -6;
    }

    secp256k1_context_destroy(ctx);
    return 0;
}

int secp256k1_wrapper_taproot_tweak_privkey(const unsigned char* privkey, const unsigned char* tweak32, unsigned char* tweaked_privkey_out) {
    if (privkey == NULL || tweak32 == NULL || tweaked_privkey_out == NULL) {
        return -1;
    }

    secp256k1_context* ctx = NULL;
    if (create_randomized_context(&ctx) != 0) {
        return -2;
    }

    secp256k1_keypair keypair;
    if (!secp256k1_keypair_create(ctx, &keypair, privkey)) {
        secp256k1_context_destroy(ctx);
        return -7;
    }

    /* Normalizes the secret to the even-Y representative of its public
       point before adding the tweak (BIP341 semantics), so the result can
       differ from a plain modular addition when parity is odd. */
    if (!secp256k1_keypair_xonly_tweak_add(ctx, &keypair, tweak32)) {
        secp256k1_wrapper_memzero(&keypair, sizeof(keypair));
        secp256k1_context_destroy(ctx);
        return -5; // tweak >= n, overflow or degenerate result)
    }

    if (!secp256k1_keypair_sec(ctx, tweaked_privkey_out, &keypair)) {
        secp256k1_wrapper_memzero(&keypair, sizeof(keypair));
        secp256k1_context_destroy(ctx);
        return -5;
    }

    secp256k1_wrapper_memzero(&keypair, sizeof(keypair));
    secp256k1_context_destroy(ctx);
    return 0;
}

int secp256k1_wrapper_schnorr_sign(const unsigned char* privkey, const unsigned char* msg32, const unsigned char* aux_rand32, unsigned char* sig64_out) {
    if (privkey == NULL || msg32 == NULL || sig64_out == NULL) {
        return -1;
    }

    unsigned char msg_local[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    memcpy(msg_local, msg32, sizeof(msg_local));

    secp256k1_context* ctx = NULL;
    if (create_randomized_context(&ctx) != 0) {
        return -2;
    }

    secp256k1_keypair keypair;
    if (!secp256k1_keypair_create(ctx, &keypair, privkey)) {
        secp256k1_context_destroy(ctx);
        return -7;
    }

    if (!secp256k1_schnorrsig_sign32(ctx, sig64_out, msg_local, &keypair, aux_rand32)) {
        secp256k1_wrapper_memzero(sig64_out, SECP256K1_WRAPPER_SCHNORR_SIG_SIZE);
        secp256k1_wrapper_memzero(&keypair, sizeof(keypair));
        secp256k1_context_destroy(ctx);
        return -5;
    }

    secp256k1_xonly_pubkey xonly;
    if (!secp256k1_keypair_xonly_pub(ctx, &xonly, NULL, &keypair)) {
        secp256k1_wrapper_memzero(sig64_out, SECP256K1_WRAPPER_SCHNORR_SIG_SIZE);
        secp256k1_wrapper_memzero(&keypair, sizeof(keypair));
        secp256k1_context_destroy(ctx);
        return -5;
    }

    if (secp256k1_schnorrsig_verify(ctx, sig64_out, msg_local, SECP256K1_WRAPPER_PRIVKEY_SIZE, &xonly) != 1) {
        secp256k1_wrapper_memzero(sig64_out, SECP256K1_WRAPPER_SCHNORR_SIG_SIZE);
        secp256k1_wrapper_memzero(&keypair, sizeof(keypair));
        secp256k1_context_destroy(ctx);
        return -5;
    }

    secp256k1_wrapper_memzero(&keypair, sizeof(keypair));
    secp256k1_context_destroy(ctx);
    return 0;
}

int secp256k1_wrapper_schnorr_verify(const unsigned char* msg32, const unsigned char* sig64, const unsigned char* xonly_pubkey) {
    if (msg32 == NULL || sig64 == NULL || xonly_pubkey == NULL) {
        return -1; // Invalid input
    }

    /* Verification handles only public data, so context blinding provides no
       benefit. The static context also avoids making verification depend on
       memory allocation or OS entropy. */
    secp256k1_selftest();
    const secp256k1_context* ctx = secp256k1_context_static;

    secp256k1_xonly_pubkey pubkey;
    if (!secp256k1_xonly_pubkey_parse(ctx, &pubkey, xonly_pubkey)) {
        return -9;
    }

    if (secp256k1_schnorrsig_verify(ctx, sig64, msg32, SECP256K1_WRAPPER_PRIVKEY_SIZE, &pubkey) != 1) {
        return -9;
    }
    return 0;
}

int secp256k1_wrapper_fill_random(unsigned char* data, size_t size) {
    if (size == 0) {
        return 0;
    }
    if (data == NULL) {
        return -1;
    }

#if defined(_WIN32)

    if (size > ULONG_MAX) return -3;
    NTSTATUS res = BCryptGenRandom(NULL, data, (ULONG)size, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return res == STATUS_SUCCESS ? 0 : -3;

#elif defined(__linux__) || defined(__FreeBSD__)

    size_t off = 0;
    while (off < size) {
        ssize_t res = getrandom(data + off, size - off, 0);
        if (res > 0) {
            off += (size_t)res;
            continue;
        }
        if (res < 0 && errno == EINTR) {
            continue;
        }
        if (res < 0 && errno == ENOSYS) {
            break;
        }
        return -3;
    }
    if (off < size) {
        int open_flags = O_RDONLY;
        #if defined(O_CLOEXEC)
        open_flags |= O_CLOEXEC;
        #endif
        int fd = open("/dev/urandom", open_flags);
        if (fd < 0) {
            return -3;
        }
        while (off < size) {
            ssize_t r = read(fd, data + off, size - off);
            if (r > 0) {
                off += (size_t)r;
                continue;
            }
            if (r < 0 && errno == EINTR) {
                continue;
            }
            if (r <= 0) {
                close(fd);
                return -3;
            }
        }
        close(fd);
    }
    return 0;

#elif defined(__APPLE__)

    #if defined(USE_SECURITY_RNG)
        if (SecRandomCopyBytes(kSecRandomDefault, size, data) == errSecSuccess) return 0;
    #endif

    // Try CCRandomGenerateBytes (macOS 10.7+)
    if (CCRandomGenerateBytes(data, size) == kCCSuccess) {
        return 0;
    }
    // Try getentropy (macOS 10.12+), limited to 256 bytes
    #if defined(__MAC_10_12)
    if (size <= 256 && getentropy(data, size) == 0) {
        return 0;
    }
    #endif
   return -3;

#elif defined(__OpenBSD__)
    // getentropy() on OpenBSD is limited to 256 bytes per call
    if (size <= 256 && getentropy(data, size) == 0) {
        return 0;
    }
    return -3;

#else
    #error "Couldn't identify the OS"
#endif
}
