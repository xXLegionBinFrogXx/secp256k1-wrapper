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

#ifndef SECP256K1_WRAPPER_H
#define SECP256K1_WRAPPER_H

#include <stddef.h>

#define SECP256K1_WRAPPER_VERSION_MAJOR 3
#define SECP256K1_WRAPPER_VERSION_MINOR 0
#define SECP256K1_WRAPPER_VERSION_PATCH 0

#define SECP256K1_WRAPPER_STR_HELPER(x) #x
#define SECP256K1_WRAPPER_STR(x) SECP256K1_WRAPPER_STR_HELPER(x)

// Define constants
#define SECP256K1_WRAPPER_PRIVKEY_SIZE 32
#define SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE 33
#define SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE 65

// Taproot / BIP340 constants
#define SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE 32
#define SECP256K1_WRAPPER_TWEAK_SIZE 32
#define SECP256K1_WRAPPER_SCHNORR_SIG_SIZE 64

// Compile-time size sanity checks
#if defined(__cplusplus) && (__cplusplus >= 201103L)
  static_assert(SECP256K1_WRAPPER_PRIVKEY_SIZE == 32, "SECP256K1_WRAPPER_PRIVKEY_SIZE must be 32");
  static_assert(SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE == 33, "SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE must be 33");
  static_assert(SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE == 65, "SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE must be 65");
  static_assert(SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE == 32, "SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE must be 32");
  static_assert(SECP256K1_WRAPPER_TWEAK_SIZE == 32, "SECP256K1_WRAPPER_TWEAK_SIZE must be 32");
  static_assert(SECP256K1_WRAPPER_SCHNORR_SIG_SIZE == 64, "SECP256K1_WRAPPER_SCHNORR_SIG_SIZE must be 64");
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
  _Static_assert(SECP256K1_WRAPPER_PRIVKEY_SIZE == 32, "SECP256K1_WRAPPER_PRIVKEY_SIZE must be 32");
  _Static_assert(SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE == 33, "SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE must be 33");
  _Static_assert(SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE == 65, "SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE must be 65");
  _Static_assert(SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE == 32, "SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE must be 32");
  _Static_assert(SECP256K1_WRAPPER_TWEAK_SIZE == 32, "SECP256K1_WRAPPER_TWEAK_SIZE must be 32");
  _Static_assert(SECP256K1_WRAPPER_SCHNORR_SIG_SIZE == 64, "SECP256K1_WRAPPER_SCHNORR_SIG_SIZE must be 64");
#endif

#if defined(__GNUC__) || defined(__clang__)
#  define SECP256K1_WRAPPER_API __attribute__((visibility("default")))
#else
#  define SECP256K1_WRAPPER_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Get the version string of the library.
 *
 * This function returns a pointer to a constant character string that represents
 * the version of the library. The version string is usually in the format "major.minor.patch",
 * e.g., "1.2.3".
 *
 * @return A pointer to a null-terminated constant character string containing
 *         the version of the library.
 *
 * @note The returned string is static and should not be modified. It is guaranteed
 *       to be valid for the duration of the program.
 */
SECP256K1_WRAPPER_API const char* secp256k1_wrapper_get_version(void);

/**
 * @brief Generates a secp256k1 private and public key pair.
 *
 * This function generates a random private key and its corresponding
 * public key using the secp256k1 elliptic curve. The public key can be
 * either compressed (33 bytes) or uncompressed (65 bytes), depending on
 * the compressed parameter. It fills the provided output buffers with the
 * generated keys. It takes care of context creation and destruction.
 *
 * @param[out] privkey_out Pointer to a 32-byte array where the generated
 *                         private key will be stored. This buffer must
 *                         be pre-allocated by the caller. Contents are
 *                         undefined on failure.
 * @param[out] pubkey_out  Pointer to an array where the public key will be stored.
 *                         Must be at least pubkey_out_len bytes, and
 *                         pubkey_out_len must be at least 33 bytes for
 *                         compressed or 65 bytes for uncompressed. This
 *                         buffer must be pre-allocated. Contents are
 *                         undefined on failure.
 * @param[in] pubkey_out_len Size in bytes of the pubkey_out buffer.
 * @param[in] compressed   1 for compressed public key (33 bytes), 0 for
 *                         uncompressed public key (65 bytes). Any other
 *                         value returns -1.
 *
 * @return int Returns 0 on success, or a negative value on error:
 *             - -1: Invalid input (null buffers or invalid compressed value).
 *             - -2: Context creation failed.
 *             - -3: Random number generation failed.
 *             - -4: Context randomization failed.
 *             - -5: Public key creation failed.
 *             - -6: Public key serialization failed.
 *             - -8: pubkey_out_len is smaller than the size required by compressed.
 *
 * @note Callers that only check `result != 0` (or `result < 0`) for failure
 *       are unaffected by the specific code returned.
 *
 * @note pubkey_out_len is validated before any key material is generated.
 *       The private key buffer must still be sized correctly by the caller
 *       (32 bytes); this is not separately checked. On failure, the contents
 *       of output buffers are undefined and should not be used.
 *
 * @warning It is the caller's responsibility to ensure the output buffers
 *          are valid and to manage the keys securely after generation to
 *          prevent unintended exposure.
 *
 * @warning The pinned libsecp256k1 may abort the process if context
 *          allocation fails (out of memory). This is fail-fast behavior.
 *          When this function returns, -2 is a reported context-setup
 *          failure, not an allocation abort.
 */
SECP256K1_WRAPPER_API int secp256k1_wrapper_generate_keys(unsigned char* privkey_out, unsigned char* pubkey_out, size_t pubkey_out_len, int compressed);


/**
 * @brief Derives a public key from a given private key.
 *
 * This function derives a public key (compressed or uncompressed) from a given
 * 32-byte private key using the secp256k1 elliptic curve.
 *
 * @param[in] privkey      A 32-byte private key.
 * @param[out] pubkey_out  A buffer to store the public key. Must be at least
 *                         pubkey_out_len bytes, and pubkey_out_len must be at
 *                         least 33 bytes for compressed or 65 bytes for
 *                         uncompressed. Must be pre-allocated. Contents are
 *                         undefined on failure.
 * @param[in] pubkey_out_len Size in bytes of the pubkey_out buffer.
 * @param[in] compressed   1 for compressed public key (33 bytes), 0 for
 *                         uncompressed public key (65 bytes). Any other
 *                         value returns -1.
 *
 * @return int Returns 0 on success, or a negative value on error:
 *             - -1: Invalid input (null buffers or invalid compressed value).
 *             - -2: Context creation failed.
 *             - -3: Random number generation failed.
 *             - -4: Context randomization failed.
 *             - -5: Public key creation failed.
 *             - -6: Public key serialization failed.
 *             - -7: Private key verification failed.
 *             - -8: pubkey_out_len is smaller than the size required by compressed.
 *
 * @note Callers that only check `result != 0` (or `result < 0`) for failure
 *       are unaffected by the specific code returned.
 *
 * @note On failure, the contents of pubkey_out are undefined and should not be used.
 *
 * @warning The pinned libsecp256k1 may abort the process if context
 *          allocation fails (out of memory). This is fail-fast behavior.
 *          When this function returns, -2 is a reported context-setup
 *          failure, not an allocation abort.
 */
SECP256K1_WRAPPER_API int secp256k1_wrapper_derive_pubkey(const unsigned char* privkey, unsigned char* pubkey_out, size_t pubkey_out_len, int compressed);


/**
 * @brief Verifies that a 32-byte buffer holds a valid secp256k1 private key.
 *
 * A private key is valid if it is non-zero and strictly less than the curve
 * order n. This is a pure computation on public constants: it creates no
 * context, allocates no memory, and is safe to call concurrently from
 * multiple threads.
 *
 * @param[in] privkey A 32-byte private key to check.
 *
 * @return int Returns 0 if the key is valid, or a negative value on error:
 *             - -1: privkey is NULL.
 *             - -7: Private key verification failed (zero, or >= curve order n).
 *
 * @note Callers that only check `result != 0` (or `result < 0`) for failure
 *       are unaffected by the specific code returned.
 *
 * @warning This function runs libsecp256k1's self-test on every call as a
 *          build-sanity canary (e.g. to catch a library built for the wrong
 *          endianness). If the self-test fails, libsecp256k1's default error
 *          callback is invoked, which aborts the process. This does not
 *          happen on a correctly built library; it exists to fail fast on a
 *          broken one rather than silently returning invalid results.
 */
SECP256K1_WRAPPER_API int secp256k1_wrapper_verify_privkey(const unsigned char* privkey);

/**
 * @brief Derives the 32-byte x-only public key (BIP340) from a private key.
 *
 * An x-only public key is the 32-byte X coordinate of the public key point,
 * implicitly representing the point with an even Y coordinate. This is the
 * key format used by Taproot output keys and Schnorr signatures.
 *
 * @param[in] privkey      A 32-byte private key.
 * @param[out] xonly_out   Buffer receiving the 32-byte x-only public key.
 *                         Must be pre-allocated. Contents are undefined on
 *                         failure.
 * @param[in] xonly_out_len Size in bytes of the xonly_out buffer; must be at
 *                          least SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE (32).
 *
 * @return int Returns 0 on success, or a negative value on error:
 *             - -1: Invalid input (null pointers).
 *             - -2: Context creation or randomization failed.
 *             - -5: Public key creation failed.
 *             - -6: Public key serialization failed.
 *             - -7: Private key verification failed.
 *             - -8: xonly_out_len smaller than 32 bytes.
 *
 * @note Callers that only check `result != 0` (or `result < 0`) for failure
 *       are unaffected by the specific code returned.
 *
 * @warning The pinned libsecp256k1 may abort the process if context
 *          allocation fails (out of memory). This is fail-fast behavior.
 *          When this function returns, -2 is a reported context-setup
 *          failure, not an allocation abort.
 */
SECP256K1_WRAPPER_API int secp256k1_wrapper_derive_xonly_pubkey(const unsigned char* privkey, unsigned char* xonly_out, size_t xonly_out_len);

/**
 * @brief Applies the BIP341 TapTweak to an internal x-only public key.
 *
 * Computes the tweaked output key Q = int(xonly_P) + t*G, where t is the
 * provided 32-byte tweak (the caller-computed TapTweak tagged hash) and P
 * is the point represented by the internal x-only key. This is the public
 * counterpart of secp256k1_wrapper_taproot_tweak_privkey(); both produce
 * consistent results.
 *
 * @param[in] internal_xonly  32-byte internal x-only public key.
 * @param[in] tweak32         32-byte tweak. Must be < curve order n;
 *                            otherwise -5 is returned.
 * @param[out] output_key_out Buffer receiving the 32-byte tweaked x-only
 *                            output key. Contents are undefined on failure.
 * @param[in] output_key_out_len Size in bytes of output_key_out; must be at
 *                               least SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE (32).
 *
 * @return int Returns 0 on success, or a negative value on error:
 *             - -1: Invalid input (null pointers).
 *             - -2: Context creation or randomization failed.
 *             - -5: Invalid internal key, invalid tweak, or tweak failed
 *                   (e.g. tweak >= n or the result would be the point at
 *                   infinity).
 *             - -6: Serialization failed.
 *             - -8: output_key_out_len smaller than 32 bytes.
 *
 * @note Callers that only check `result != 0` (or `result < 0`) for failure
 *       are unaffected by the specific code returned.
 *
 * @warning The pinned libsecp256k1 may abort the process if context
 *          allocation fails (out of memory). This is fail-fast behavior.
 *          When this function returns, -2 is a reported context-setup
 *          failure, not an allocation abort.
 */
SECP256K1_WRAPPER_API int secp256k1_wrapper_taproot_tweak_pubkey(const unsigned char* internal_xonly, const unsigned char* tweak32, unsigned char* output_key_out, size_t output_key_out_len);

/**
 * @brief Applies the BIP341 TapTweak to a private key.
 *
 * Produces the private key corresponding to the tweaked output key of
 * secp256k1_wrapper_taproot_tweak_pubkey() for the same inputs. Internally
 * uses libsecp256k1's keypair API, which first normalizes the secret to the
 * even-Y representative of its public point before adding the tweak — so the
 * result can differ from a plain modular addition of the tweak when the
 * internal key has odd Y parity. That normalization is exactly what BIP341
 * requires.
 *
 * @param[in] privkey            32-byte internal private key.
 * @param[in] tweak32            32-byte tweak (caller-computed TapTweak
 *                               tagged hash); must be < curve order n.
 * @param[out] tweaked_privkey_out 32-byte buffer receiving the tweaked secret
 *                                 key. Must be pre-allocated by the caller
 *                                 (like privkey_out elsewhere, the length is
 *                                 not separately checked). Contents are
 *                                 undefined on failure.
 *
 * @return int Returns 0 on success, or a negative value on error:
 *             - -1: Invalid input (null pointers).
 *             - -2: Context creation or randomization failed.
 *             - -5: Tweak failed (tweak >= n, overflow, or degenerate
 *                   result).
 *             - -7: Private key verification failed.
 *
 * @warning The pinned libsecp256k1 may abort the process if context
 *          allocation fails (out of memory). This is fail-fast behavior.
 *          When this function returns, -2 is a reported context-setup
 *          failure, not an allocation abort.
 */
SECP256K1_WRAPPER_API int secp256k1_wrapper_taproot_tweak_privkey(const unsigned char* privkey, const unsigned char* tweak32, unsigned char* tweaked_privkey_out);

/**
 * @brief Creates a 64-byte BIP340 Schnorr signature over a 32-byte message.
 *
 * Signs with the x-only public key derived from privkey, i.e. the signature
 * verifies against the output of secp256k1_wrapper_derive_xonly_pubkey()
 * (and against Taproot tweaked output keys produced from it). A successful
 * return means the signature was created and then verified internally.
 *
 * @param[in] privkey     32-byte private key.
 * @param[in] msg32       32-byte message to sign.
 * @param[in] aux_rand32  Optional 32 bytes of auxiliary randomness for nonce
 *                        derivation. Strongly recommended; may be NULL, in
 *                        which case libsecp256k1 treats it as 32 zero bytes
 *                        and produces a deterministic signature. Use
 *                        secp256k1_wrapper_fill_random() to generate it.
 * @param[out] sig64_out  Buffer receiving the 64-byte signature. Must be
 *                        pre-allocated. On signing or post-sign verification
 *                        failure the buffer is wiped. Earlier failures leave
 *                        it untouched.
 *
 * @return int Returns 0 on success, or a negative value on error:
 *             - -1: Invalid input (null pointers).
 *             - -2: Context creation or randomization failed.
 *             - -5: Signing or post-sign verification failed.
 *             - -7: Private key verification failed.
 *
 * @warning The pinned libsecp256k1 may abort the process if context
 *          allocation fails (out of memory). This is fail-fast behavior.
 *          When this function returns, -2 is a reported context-setup
 *          failure, not an allocation abort.
 */
SECP256K1_WRAPPER_API int secp256k1_wrapper_schnorr_sign(const unsigned char* privkey, const unsigned char* msg32, const unsigned char* aux_rand32, unsigned char* sig64_out);

/**
 * @brief Verifies a 64-byte BIP340 Schnorr signature over a 32-byte message.
 *
 * @param[in] msg32           32-byte message that was signed.
 * @param[in] sig64           64-byte signature to verify.
 * @param[in] xonly_pubkey    32-byte x-only public key to verify against.
 *
 * @return int Returns 0 if the signature is valid, or a negative value:
 *             - -1: Invalid input (null pointers).
 *             - -9: Signature is invalid (including an unparseable public
 *                   key or malformed signature encoding).
 *
 * @warning v3.0 broke the 2.x convention (`1` valid / `0` invalid). Callers
 *          must treat `0` as valid and any negative value as failure.
 */
SECP256K1_WRAPPER_API int secp256k1_wrapper_schnorr_verify(const unsigned char* msg32, const unsigned char* sig64, const unsigned char* xonly_pubkey);


/**
 * @brief Fills a buffer with random bytes.
 *
 * This function generates random bytes and fills the provided buffer with them.
 * The method of generating random bytes depends on the operating system:
 * - On Windows, it uses the BCryptGenRandom function.
 * - On Linux and FreeBSD, it uses the getrandom system call (with /dev/urandom fallback).
 * - On macOS, it uses CCRandomGenerateBytes (with getentropy fallback for ≤256 bytes).
 * - On OpenBSD, it uses the getentropy function (limited to 256 bytes).
 *
 * @param[out] data A pointer to the buffer where the random bytes will be stored.
 *                  Must not be NULL when size is non-zero.
 * @param[in] size The number of random bytes to generate. Zero is allowed and
 *                 succeeds without accessing data.
 *
 * @return int Returns 0 on success, or a negative value on error:
 *             - -1: Invalid input (NULL data with non-zero size).
 *             - -3: Random number generation failed.
 *
 * @warning v3.0 broke the 2.x convention (`1` success / `0` failure). Callers
 *          must treat `0` as success. Do not write `if (!fill_random(...))`.
 *
 * @note
 * - On Linux and FreeBSD, if `getrandom` fails with ENOSYS, falls back to /dev/urandom.
 * - On macOS, tries CCRandomGenerateBytes first, then getentropy for sizes ≤256 bytes.
 * - On OpenBSD, getentropy is limited to 256 bytes per call.
 * - On Windows, fails if the requested size is greater than `ULONG_MAX`.
 *
 */
SECP256K1_WRAPPER_API int secp256k1_wrapper_fill_random(unsigned char* data, size_t size);


/**
 * @brief Securely zeroes a buffer, guaranteed not to be optimized away.
 *
 * Uses the best available platform mechanism to ensure the write is not
 * elided by the compiler as a dead store:
 * - On Windows, SecureZeroMemory.
 * - Where available, the libc explicit_bzero function.
 * - Where C11 Annex K is implemented, memset_s.
 * - Otherwise, memset followed by a compiler barrier (GCC/Clang), or a
 *   volatile function pointer indirection as a last resort.
 *
 * @param[out] p   Pointer to the buffer to zero. If NULL, this is a no-op.
 * @param[in]  len Number of bytes to zero. If 0, this is a no-op.
 */
SECP256K1_WRAPPER_API void secp256k1_wrapper_memzero(void* p, size_t len);

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif // SECP256K1_WRAPPER_H
