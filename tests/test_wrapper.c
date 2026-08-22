#include <unity.h>
#include <string.h>
#include <stdio.h>
#include "secp256k1_wrapper.h"
#include "vectors/bip340_vectors.h"
#include "vectors/bip341_vectors.h"
/* Secure memory zeroing */
static void secure_memzero(void *p, size_t n) {
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;
}

/* Helper function to verify if key is proper private key */
static int is_valid_privkey(const unsigned char* privkey) {
    return secp256k1_wrapper_verify_privkey(privkey) == 0 ? 1 : 0;
}

/* Helper to check if buffer contains all zeros */
static int is_all_zeros(const unsigned char* buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) return 0;
    }
    return 1;
}

void setUp(void) {
    // Setup code if needed
}

void tearDown(void) {
    // Cleanup code if needed
}

/* ========== Basic Functionality Tests ========== */

void test_generate_compressed_keys(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];

    int result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 1);  // 1 = compressed
    TEST_ASSERT_EQUAL_INT(0, result);
    TEST_ASSERT_EQUAL_INT(1, is_valid_privkey(privkey));
    TEST_ASSERT_EQUAL_INT(0, is_all_zeros(pubkey, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE));

    secure_memzero(privkey, sizeof(privkey));
}

void test_generate_uncompressed_keys(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];

    int result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 0);  // 0 = uncompressed
    TEST_ASSERT_EQUAL_INT(0, result);
    TEST_ASSERT_EQUAL_INT(1, is_valid_privkey(privkey));
    TEST_ASSERT_EQUAL_INT(0, is_all_zeros(pubkey, SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE));

    // Verify uncompressed key starts with 0x04
    TEST_ASSERT_EQUAL_HEX8(0x04, pubkey[0]);

    secure_memzero(privkey, sizeof(privkey));
}

/* ========== derive_pubkey Tests ========== */

void test_derive_pubkey_compressed(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char generated_pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char derived_pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];

    // Generate a key pair
    int gen_result = secp256k1_wrapper_generate_keys(privkey, generated_pubkey, sizeof(generated_pubkey), 1);
    TEST_ASSERT_EQUAL_INT(0, gen_result);

    // Derive public key from the same private key
    int derive_result = secp256k1_wrapper_derive_pubkey(privkey, derived_pubkey, sizeof(derived_pubkey), 1);
    TEST_ASSERT_EQUAL_INT(0, derive_result);

    // They should match exactly
    TEST_ASSERT_EQUAL_MEMORY(generated_pubkey, derived_pubkey, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE);

    secure_memzero(privkey, sizeof(privkey));
}

void test_derive_pubkey_uncompressed(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char generated_pubkey[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];
    unsigned char derived_pubkey[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];

    // Generate a key pair
    int gen_result = secp256k1_wrapper_generate_keys(privkey, generated_pubkey, sizeof(generated_pubkey), 0);
    TEST_ASSERT_EQUAL_INT(0, gen_result);

    // Derive public key from the same private key
    int derive_result = secp256k1_wrapper_derive_pubkey(privkey, derived_pubkey, sizeof(derived_pubkey), 0);
    TEST_ASSERT_EQUAL_INT(0, derive_result);

    // They should match exactly
    TEST_ASSERT_EQUAL_MEMORY(generated_pubkey, derived_pubkey, SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE);

    secure_memzero(privkey, sizeof(privkey));
}

void test_same_privkey_different_formats(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char compressed_pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char derived_compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char derived_uncompressed[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];

    // Generate compressed keys
    int result = secp256k1_wrapper_generate_keys(privkey, compressed_pubkey, sizeof(compressed_pubkey), 1);
    TEST_ASSERT_EQUAL_INT(0, result);

    // Derive both formats from the same private key
    result = secp256k1_wrapper_derive_pubkey(privkey, derived_compressed, sizeof(derived_compressed), 1);
    TEST_ASSERT_EQUAL_INT(0, result);

    result = secp256k1_wrapper_derive_pubkey(privkey, derived_uncompressed, sizeof(derived_uncompressed), 0);
    TEST_ASSERT_EQUAL_INT(0, result);

    // Compressed should match
    TEST_ASSERT_EQUAL_MEMORY(compressed_pubkey, derived_compressed, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE);

    // Both should be valid and related (can't directly compare due to different formats)
    TEST_ASSERT_EQUAL_HEX8(0x04, derived_uncompressed[0]);  // Uncompressed prefix
    TEST_ASSERT_TRUE(compressed_pubkey[0] == 0x02 || compressed_pubkey[0] == 0x03);  // Compressed prefix

    secure_memzero(privkey, sizeof(privkey));
}

/* ========== Error Handling Tests ========== */

void test_generate_keys_null_privkey(void) {
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    int result = secp256k1_wrapper_generate_keys(NULL, pubkey, sizeof(pubkey), 1);
    TEST_ASSERT_EQUAL_INT(-1, result);
}

void test_generate_keys_null_pubkey(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    int result = secp256k1_wrapper_generate_keys(privkey, NULL, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 1);
    TEST_ASSERT_EQUAL_INT(-1, result);
}

void test_generate_keys_invalid_compressed(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];

    // Test with invalid compressed values
    int result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 2);
    TEST_ASSERT_EQUAL_INT(-1, result);

    result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), -1);
    TEST_ASSERT_EQUAL_INT(-1, result);

    result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 255);
    TEST_ASSERT_EQUAL_INT(-1, result);
}

void test_generate_keys_short_buffer(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];

    // Buffer sized for compressed only, but requesting uncompressed
    int result = secp256k1_wrapper_generate_keys(privkey, pubkey, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 0);
    TEST_ASSERT_EQUAL_INT(-8, result);

    // Exactly the compressed boundary succeeds
    result = secp256k1_wrapper_generate_keys(privkey, pubkey, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 1);
    TEST_ASSERT_EQUAL_INT(0, result);
    secure_memzero(privkey, sizeof(privkey));

    // One byte short of the compressed boundary fails
    result = secp256k1_wrapper_generate_keys(privkey, pubkey, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE - 1, 1);
    TEST_ASSERT_EQUAL_INT(-8, result);

    // Exactly the uncompressed boundary succeeds
    result = secp256k1_wrapper_generate_keys(privkey, pubkey, SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE, 0);
    TEST_ASSERT_EQUAL_INT(0, result);
    secure_memzero(privkey, sizeof(privkey));

    // Zero length fails
    result = secp256k1_wrapper_generate_keys(privkey, pubkey, 0, 1);
    TEST_ASSERT_EQUAL_INT(-8, result);

    // NULL pubkey takes precedence over a short length
    result = secp256k1_wrapper_generate_keys(privkey, NULL, 0, 1);
    TEST_ASSERT_EQUAL_INT(-1, result);
}

void test_derive_pubkey_null_privkey(void) {
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    int result = secp256k1_wrapper_derive_pubkey(NULL, pubkey, sizeof(pubkey), 1);
    TEST_ASSERT_EQUAL_INT(-1, result);
}

void test_derive_pubkey_null_pubkey(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    memset(privkey, 0x42, sizeof(privkey));  // Some valid-looking data
    int result = secp256k1_wrapper_derive_pubkey(privkey, NULL, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 1);
    TEST_ASSERT_EQUAL_INT(-1, result);
}

void test_derive_pubkey_invalid_compressed(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];

    // Generate a valid private key first
    int gen_result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 1);
    TEST_ASSERT_EQUAL_INT(0, gen_result);

    // Test with invalid compressed values
    int result = secp256k1_wrapper_derive_pubkey(privkey, pubkey, sizeof(pubkey), 2);
    TEST_ASSERT_EQUAL_INT(-1, result);

    result = secp256k1_wrapper_derive_pubkey(privkey, pubkey, sizeof(pubkey), -1);
    TEST_ASSERT_EQUAL_INT(-1, result);

    secure_memzero(privkey, sizeof(privkey));
}

void test_derive_pubkey_invalid_privkey(void) {
    unsigned char invalid_privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];

    // All zeros is invalid
    memset(invalid_privkey, 0x00, sizeof(invalid_privkey));
    int result = secp256k1_wrapper_derive_pubkey(invalid_privkey, pubkey, sizeof(pubkey), 1);
    TEST_ASSERT_EQUAL_INT(-7, result);

    // All 0xFF is likely invalid (exceeds curve order)
    memset(invalid_privkey, 0xFF, sizeof(invalid_privkey));
    result = secp256k1_wrapper_derive_pubkey(invalid_privkey, pubkey, sizeof(pubkey), 1);
    TEST_ASSERT_EQUAL_INT(-7, result);
}

void test_derive_pubkey_short_buffer(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];

    memset(privkey, 0x00, sizeof(privkey));
    privkey[31] = 0x01;  // Valid private key (= 1)

    // Buffer sized for compressed only, but requesting uncompressed
    int result = secp256k1_wrapper_derive_pubkey(privkey, pubkey, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 0);
    TEST_ASSERT_EQUAL_INT(-8, result);

    // Exactly the compressed boundary succeeds
    result = secp256k1_wrapper_derive_pubkey(privkey, pubkey, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 1);
    TEST_ASSERT_EQUAL_INT(0, result);

    // One byte short of the compressed boundary fails
    result = secp256k1_wrapper_derive_pubkey(privkey, pubkey, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE - 1, 1);
    TEST_ASSERT_EQUAL_INT(-8, result);

    // Exactly the uncompressed boundary succeeds
    result = secp256k1_wrapper_derive_pubkey(privkey, pubkey, SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE, 0);
    TEST_ASSERT_EQUAL_INT(0, result);

    // Zero length fails
    result = secp256k1_wrapper_derive_pubkey(privkey, pubkey, 0, 1);
    TEST_ASSERT_EQUAL_INT(-8, result);

    // NULL pubkey takes precedence over a short length
    result = secp256k1_wrapper_derive_pubkey(privkey, NULL, 0, 1);
    TEST_ASSERT_EQUAL_INT(-1, result);

    secure_memzero(privkey, sizeof(privkey));
}

void test_derive_pubkey_short_buffer_no_write(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];

    memset(privkey, 0x00, sizeof(privkey));
    privkey[31] = 0x01;  // Valid private key (= 1)

    // Canary the whole buffer, then claim a length too short for the
    // requested (uncompressed) format. On rejection, not a single byte
    // -- including bytes within the compressed-sized prefix -- must be
    // touched: this is what would have caught upstream's memset-before-
    // ARG_CHECK behavior in secp256k1_ec_pubkey_serialize.
    memset(pubkey, 0xAA, sizeof(pubkey));
    int result = secp256k1_wrapper_derive_pubkey(privkey, pubkey, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 0);
    TEST_ASSERT_EQUAL_INT(-8, result);
    for (size_t i = 0; i < sizeof(pubkey); i++) {
        TEST_ASSERT_EQUAL_HEX8(0xAA, pubkey[i]);
    }

    secure_memzero(privkey, sizeof(privkey));
}

/* ========== verify_privkey Tests ========== */

void test_verify_privkey_valid_generated_key(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];

    int gen_result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 1);
    TEST_ASSERT_EQUAL_INT(0, gen_result);

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_verify_privkey(privkey));

    secure_memzero(privkey, sizeof(privkey));
}

void test_verify_privkey_all_zeros(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    memset(privkey, 0x00, sizeof(privkey));
    TEST_ASSERT_EQUAL_INT(-7, secp256k1_wrapper_verify_privkey(privkey));
}

void test_verify_privkey_all_ff(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    memset(privkey, 0xFF, sizeof(privkey));
    TEST_ASSERT_EQUAL_INT(-7, secp256k1_wrapper_verify_privkey(privkey));
}

void test_verify_privkey_null(void) {
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_verify_privkey(NULL));
}

void test_verify_privkey_boundary_n_minus_1(void) {
    /* n - 1: the largest valid private key. */
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
        0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x40
    };
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_verify_privkey(privkey));
}

void test_verify_privkey_boundary_n(void) {
    /* n: the curve order itself - one past the largest valid key. */
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
        0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41
    };
    TEST_ASSERT_EQUAL_INT(-7, secp256k1_wrapper_verify_privkey(privkey));
}

/* ========== Taproot / x-only Tests (experimental) ========== */

/* Helper: fill a 32-byte buffer with a simple deterministic pattern that is
   a valid private key (must stay below curve order n; small values are). */
static void fill_test_tweak(unsigned char* tweak, unsigned char seed) {
    memset(tweak, seed, SECP256K1_WRAPPER_TWEAK_SIZE);
    /* Keep it far below n: zero the top bytes. */
    memset(tweak, 0x00, 16);
    tweak[16] = 0x00;
}

void test_xonly_known_vector_generator(void) {
    /* x(G): x-only key for private key = 1. Same point as the compressed
       known vector in test_known_private_key (G has even Y). */
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];

    unsigned char expected[32] = {
        0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC,
        0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B, 0x07,
        0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9,
        0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98
    };

    memset(privkey, 0x00, sizeof(privkey));
    privkey[31] = 0x01;

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly)));
    TEST_ASSERT_EQUAL_MEMORY(expected, xonly, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);
}

void test_xonly_matches_compressed_serialization(void) {
    for (int i = 0; i < 10; i++) {
        unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
        unsigned char compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
        unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_generate_keys(privkey, compressed, sizeof(compressed), 1));
        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly)));

        /* X coordinate of the compressed key must equal the x-only key. */
        TEST_ASSERT_EQUAL_MEMORY(compressed + 1, xonly, 32);

        secure_memzero(privkey, sizeof(privkey));
    }
}

void test_xonly_invalid_inputs(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];

    memset(privkey, 0x00, sizeof(privkey));
    privkey[31] = 0x01;

    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_derive_xonly_pubkey(NULL, xonly, sizeof(xonly)));
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_derive_xonly_pubkey(privkey, NULL, sizeof(xonly)));

    /* Short buffers, including one byte short and zero. */
    TEST_ASSERT_EQUAL_INT(-8, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, 31));
    TEST_ASSERT_EQUAL_INT(-8, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, 0));

    /* Invalid private keys. */
    memset(privkey, 0x00, sizeof(privkey));
    TEST_ASSERT_EQUAL_INT(-7, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly)));
    memset(privkey, 0xFF, sizeof(privkey));
    TEST_ASSERT_EQUAL_INT(-7, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly)));
}

void test_taproot_tweak_pubkey_zero_tweak_identity(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char internal_xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char output_key[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char zero_tweak[SECP256K1_WRAPPER_TWEAK_SIZE];

    memset(zero_tweak, 0x00, sizeof(zero_tweak));

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_generate_keys(privkey, compressed, sizeof(compressed), 1));
    memcpy(internal_xonly, compressed + 1, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);

    /* A zero tweak must be the identity: Q == P. */
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_taproot_tweak_pubkey(internal_xonly, zero_tweak, output_key, sizeof(output_key)));
    TEST_ASSERT_EQUAL_MEMORY(internal_xonly, output_key, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);

    secure_memzero(privkey, sizeof(privkey));
}

void test_taproot_tweak_privkey_zero_tweak_keeps_output_key(void) {
    /* With tweak = 0 the output key is unchanged, but the tweaked SECRET may
       differ from the input secret: BIP341 normalizes odd-Y internal keys to
       their even-Y representative (tweaked = -d instead of d). The x-only
       key is invariant under that negation. */
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char internal_xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char tweaked_xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char tweaked_privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char zero_tweak[SECP256K1_WRAPPER_TWEAK_SIZE];
    int saw_negation = 0;

    memset(zero_tweak, 0x00, sizeof(zero_tweak));

    for (int i = 0; i < 25; i++) {
        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_generate_keys(privkey, compressed, sizeof(compressed), 1));
        memcpy(internal_xonly, compressed + 1, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_taproot_tweak_privkey(privkey, zero_tweak, tweaked_privkey));
        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(tweaked_privkey, tweaked_xonly, sizeof(tweaked_xonly)));

        TEST_ASSERT_EQUAL_MEMORY(internal_xonly, tweaked_xonly, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);

        if (memcmp(privkey, tweaked_privkey, SECP256K1_WRAPPER_PRIVKEY_SIZE) != 0) {
            saw_negation = 1;
        }

        secure_memzero(privkey, sizeof(privkey));
        secure_memzero(tweaked_privkey, sizeof(tweaked_privkey));
    }

    /* Across 25 random keys we must have hit at least one odd-Y case. */
    TEST_ASSERT_EQUAL_INT(1, saw_negation);
}

void test_taproot_tweak_pub_priv_consistency(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char internal_xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char output_key[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char tweaked_privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char tweaked_xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char tweak[SECP256K1_WRAPPER_TWEAK_SIZE];

    for (int i = 0; i < 25; i++) {
        fill_test_tweak(tweak, (unsigned char)(i + 1));

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_generate_keys(privkey, compressed, sizeof(compressed), 1));
        memcpy(internal_xonly, compressed + 1, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_taproot_tweak_privkey(privkey, tweak, tweaked_privkey));
        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(tweaked_privkey, tweaked_xonly, sizeof(tweaked_xonly)));

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_taproot_tweak_pubkey(internal_xonly, tweak, output_key, sizeof(output_key)));

        /* Independent code paths (keypair API vs pubkey API) must agree. */
        TEST_ASSERT_EQUAL_MEMORY(output_key, tweaked_xonly, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);

        secure_memzero(privkey, sizeof(privkey));
        secure_memzero(tweaked_privkey, sizeof(tweaked_privkey));
    }
}

void test_taproot_tweak_invalid_inputs(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char internal_xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char output_key[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char tweaked_privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char valid_tweak[SECP256K1_WRAPPER_TWEAK_SIZE];
    unsigned char bad_tweak[SECP256K1_WRAPPER_TWEAK_SIZE];

    fill_test_tweak(valid_tweak, 0x01);
    memset(bad_tweak, 0xFF, sizeof(bad_tweak)); /* >= curve order n */

    /* Valid internal key material for the NULL-pointer cases. */
    memset(internal_xonly, 0x00, sizeof(internal_xonly));

    /* NULL pointers: -1 takes precedence over everything else. */
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_taproot_tweak_pubkey(NULL, valid_tweak, output_key, sizeof(output_key)));
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_taproot_tweak_pubkey(internal_xonly, NULL, output_key, sizeof(output_key)));
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_taproot_tweak_pubkey(internal_xonly, valid_tweak, NULL, sizeof(output_key)));
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_taproot_tweak_privkey(NULL, valid_tweak, tweaked_privkey));
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_taproot_tweak_privkey(privkey, NULL, tweaked_privkey));
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_taproot_tweak_privkey(privkey, valid_tweak, NULL));

    /* Short output buffer. */
    TEST_ASSERT_EQUAL_INT(-8, secp256k1_wrapper_taproot_tweak_pubkey(internal_xonly, valid_tweak, output_key, 31));
    TEST_ASSERT_EQUAL_INT(-8, secp256k1_wrapper_taproot_tweak_pubkey(internal_xonly, valid_tweak, output_key, 0));

    /* Unparseable internal key (x = 0 is not a curve point): -5. */
    memset(privkey, 0x00, sizeof(privkey));
    privkey[31] = 0x01;
    TEST_ASSERT_EQUAL_INT(-5, secp256k1_wrapper_taproot_tweak_pubkey(internal_xonly, valid_tweak, output_key, sizeof(output_key)));

    /* Invalid private key: -7. */
    memset(privkey, 0xFF, sizeof(privkey));
    TEST_ASSERT_EQUAL_INT(-7, secp256k1_wrapper_taproot_tweak_privkey(privkey, valid_tweak, tweaked_privkey));

    /* Tweak >= n must fail on both paths: -5. */
    memset(privkey, 0x00, sizeof(privkey));
    privkey[31] = 0x02;
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(privkey, internal_xonly, sizeof(internal_xonly)));
    TEST_ASSERT_EQUAL_INT(-5, secp256k1_wrapper_taproot_tweak_pubkey(internal_xonly, bad_tweak, output_key, sizeof(output_key)));
    TEST_ASSERT_EQUAL_INT(-5, secp256k1_wrapper_taproot_tweak_privkey(privkey, bad_tweak, tweaked_privkey));
}

/* ========== Schnorr Signature Tests (BIP340, experimental) ========== */

void test_schnorr_bip340_vector_0(void) {
    /* Official BIP340 test vector index 0:
       seckey 3, message 0x00^32, aux rand 0x00^32. */
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE] = {0};
    unsigned char msg[SECP256K1_WRAPPER_PRIVKEY_SIZE] = {0};
    unsigned char aux[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE - 32] = {0};
    unsigned char sig[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];
    unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];

    unsigned char expected_pubkey[32] = {
        0xF9, 0x30, 0x8A, 0x01, 0x92, 0x58, 0xC3, 0x10,
        0x49, 0x34, 0x4F, 0x85, 0xF8, 0x9D, 0x52, 0x29,
        0xB5, 0x31, 0xC8, 0x45, 0x83, 0x6F, 0x99, 0xB0,
        0x86, 0x01, 0xF1, 0x13, 0xBC, 0xE0, 0x36, 0xF9
    };

    unsigned char expected_sig[64] = {
        0xE9, 0x07, 0x83, 0x1F, 0x80, 0x84, 0x8D, 0x10,
        0x69, 0xA5, 0x37, 0x1B, 0x40, 0x24, 0x10, 0x36,
        0x4B, 0xDF, 0x1C, 0x5F, 0x83, 0x07, 0xB0, 0x08,
        0x4C, 0x55, 0xF1, 0xCE, 0x2D, 0xCA, 0x82, 0x15,
        0x25, 0xF6, 0x6A, 0x4A, 0x85, 0xEA, 0x8B, 0x71,
        0xE4, 0x82, 0xA7, 0x4F, 0x38, 0x2D, 0x2C, 0xE5,
        0xEB, 0xEE, 0xE8, 0xFD, 0xB2, 0x17, 0x2F, 0x47,
        0x7D, 0xF4, 0x90, 0x0D, 0x31, 0x05, 0x36, 0xC0
    };

    privkey[31] = 0x03;

    /* Sanity-check the vector's public key first: x(3G). */
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly)));
    TEST_ASSERT_EQUAL_MEMORY(expected_pubkey, xonly, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_sign(privkey, msg, aux, sig));
    TEST_ASSERT_EQUAL_MEMORY(expected_sig, sig, SECP256K1_WRAPPER_SCHNORR_SIG_SIZE);
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_verify(msg, sig, xonly));
}

void test_schnorr_sign_verify_roundtrip(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char msg[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char aux[SECP256K1_WRAPPER_TWEAK_SIZE];
    unsigned char sig[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];

    for (int i = 0; i < 10; i++) {
        /* generate_keys needs 33+ bytes for a compressed pubkey; derive the
           x-only key separately. */
        unsigned char compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_generate_keys(privkey, compressed, sizeof(compressed), 1));
        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly)));

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_fill_random(msg, sizeof(msg)));
        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_fill_random(aux, sizeof(aux)));

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_sign(privkey, msg, aux, sig));
        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_verify(msg, sig, xonly));

        /* Tampering with any input must invalidate the signature. */
        msg[0] ^= 0x01;
        TEST_ASSERT_EQUAL_INT(-9, secp256k1_wrapper_schnorr_verify(msg, sig, xonly));
        msg[0] ^= 0x01;

        sig[0] ^= 0x01;
        TEST_ASSERT_EQUAL_INT(-9, secp256k1_wrapper_schnorr_verify(msg, sig, xonly));
        sig[0] ^= 0x01;
        sig[63] ^= 0x80;
        TEST_ASSERT_EQUAL_INT(-9, secp256k1_wrapper_schnorr_verify(msg, sig, xonly));
        sig[63] ^= 0x80;

        xonly[0] ^= 0x01;
        TEST_ASSERT_EQUAL_INT(-9, secp256k1_wrapper_schnorr_verify(msg, sig, xonly));
        xonly[0] ^= 0x01;

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_verify(msg, sig, xonly));

        secure_memzero(privkey, sizeof(privkey));
    }
}

void test_schnorr_deterministic_given_aux(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char msg[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char aux1[SECP256K1_WRAPPER_TWEAK_SIZE];
    unsigned char aux2[SECP256K1_WRAPPER_TWEAK_SIZE];
    unsigned char sig1[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];
    unsigned char sig2[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_generate_keys(privkey, compressed, sizeof(compressed), 1));

    memset(msg, 0xAB, sizeof(msg));
    memset(aux1, 0x11, sizeof(aux1));
    memset(aux2, 0x22, sizeof(aux2));

    /* Same message + same aux rand => identical signature. */
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_sign(privkey, msg, aux1, sig1));
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_sign(privkey, msg, aux1, sig2));
    TEST_ASSERT_EQUAL_MEMORY(sig1, sig2, SECP256K1_WRAPPER_SCHNORR_SIG_SIZE);

    /* Different aux rand => (almost surely) different nonce and signature,
       but both must verify against the same key. */
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_sign(privkey, msg, aux2, sig2));
    TEST_ASSERT_FALSE(memcmp(sig1, sig2, SECP256K1_WRAPPER_SCHNORR_SIG_SIZE) == 0);

    secure_memzero(privkey, sizeof(privkey));
}

void test_schnorr_null_aux_is_allowed(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char msg[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char sig[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_generate_keys(privkey, compressed, sizeof(compressed), 1));
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly)));

    memset(msg, 0xCD, sizeof(msg));

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_sign(privkey, msg, NULL, sig));
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_verify(msg, sig, xonly));

    secure_memzero(privkey, sizeof(privkey));
}

void test_schnorr_official_bip340_vectors(void) {
    TEST_ASSERT_EQUAL_INT(15, SECP256K1_WRAPPER_BIP340_VECTOR_COUNT);

    for (size_t i = 0; i < SECP256K1_WRAPPER_BIP340_VECTOR_COUNT; i++) {
        const secp256k1_wrapper_bip340_vector* v = &secp256k1_wrapper_bip340_vectors[i];
        unsigned char sig[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];
        unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];

        if (v->has_seckey) {
            TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(v->seckey, xonly, sizeof(xonly)));
            TEST_ASSERT_EQUAL_MEMORY(v->pubkey, xonly, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);

            const unsigned char* aux = v->has_aux ? v->aux : NULL;
            TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_sign(v->seckey, v->msg, aux, sig));
            TEST_ASSERT_EQUAL_MEMORY(v->sig, sig, SECP256K1_WRAPPER_SCHNORR_SIG_SIZE);
        }

        const int verified = secp256k1_wrapper_schnorr_verify(v->msg, v->sig, v->pubkey);
        TEST_ASSERT_EQUAL_INT(v->expected_valid ? 0 : -9, verified);
    }
}

void test_schnorr_official_bip341_vectors(void) {
    TEST_ASSERT_TRUE(SECP256K1_WRAPPER_BIP341_PUBKEY_VECTOR_COUNT > 0);
    TEST_ASSERT_TRUE(SECP256K1_WRAPPER_BIP341_KEYPATH_VECTOR_COUNT > 0);

    for (size_t i = 0; i < SECP256K1_WRAPPER_BIP341_PUBKEY_VECTOR_COUNT; i++) {
        const secp256k1_wrapper_bip341_pubkey_vector* v = &secp256k1_wrapper_bip341_pubkey_vectors[i];
        unsigned char output_key[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_taproot_tweak_pubkey(
            v->internal_pubkey, v->tweak, output_key, sizeof(output_key)));
        TEST_ASSERT_EQUAL_MEMORY(v->tweaked_pubkey, output_key, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);
    }

    for (size_t i = 0; i < SECP256K1_WRAPPER_BIP341_KEYPATH_VECTOR_COUNT; i++) {
        const secp256k1_wrapper_bip341_keypath_vector* v = &secp256k1_wrapper_bip341_keypath_vectors[i];
        unsigned char derived_internal[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
        unsigned char derived_tweaked[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
        unsigned char tweaked_priv[SECP256K1_WRAPPER_PRIVKEY_SIZE];
        unsigned char produced_sig[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(
            v->internal_privkey, derived_internal, sizeof(derived_internal)));
        TEST_ASSERT_EQUAL_MEMORY(v->internal_pubkey, derived_internal, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_taproot_tweak_privkey(
            v->internal_privkey, v->tweak, tweaked_priv));
        TEST_ASSERT_EQUAL_MEMORY(v->tweaked_privkey, tweaked_priv, SECP256K1_WRAPPER_PRIVKEY_SIZE);

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(
            tweaked_priv, derived_tweaked, sizeof(derived_tweaked)));
        TEST_ASSERT_EQUAL_MEMORY(v->tweaked_pubkey, derived_tweaked, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_verify(
            v->sighash, v->signature, v->tweaked_pubkey));

        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_sign(
            tweaked_priv, v->sighash, NULL, produced_sig));
        TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_verify(
            v->sighash, produced_sig, v->tweaked_pubkey));

        secure_memzero(tweaked_priv, sizeof(tweaked_priv));
    }
}

void test_schnorr_sign_message_output_overlap(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char aux[SECP256K1_WRAPPER_TWEAK_SIZE];
    unsigned char original_msg[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char overlap[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_generate_keys(privkey, compressed, sizeof(compressed), 1));
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly)));
    memset(original_msg, 0x5A, sizeof(original_msg));
    memcpy(overlap, original_msg, sizeof(original_msg));
    memset(aux, 0x11, sizeof(aux));

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_sign(privkey, overlap, aux, overlap));
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_verify(original_msg, overlap, xonly));

    secure_memzero(privkey, sizeof(privkey));
}

void test_schnorr_invalid_inputs(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char bad_xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char msg[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char aux[SECP256K1_WRAPPER_TWEAK_SIZE];
    unsigned char sig[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_generate_keys(privkey, compressed, sizeof(compressed), 1));
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly)));
    memset(msg, 0x11, sizeof(msg));
    memset(aux, 0x22, sizeof(aux));
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_schnorr_sign(privkey, msg, aux, sig));

    /* NULL pointers: -1 for sign... */
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_schnorr_sign(NULL, msg, aux, sig));
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_schnorr_sign(privkey, NULL, aux, sig));
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_schnorr_sign(privkey, msg, aux, NULL));

    /* ...and -1 for verify. */
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_schnorr_verify(NULL, sig, xonly));
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_schnorr_verify(msg, NULL, xonly));
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_schnorr_verify(msg, sig, NULL));

    /* Invalid signing key: -7. */
    memset(bad_xonly, 0xFF, sizeof(bad_xonly)); /* reuse as invalid key buffer */
    unsigned char invalid_privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    memset(invalid_privkey, 0x00, sizeof(invalid_privkey));
    TEST_ASSERT_EQUAL_INT(-7, secp256k1_wrapper_schnorr_sign(invalid_privkey, msg, aux, sig));

    /* Unparseable verification key is "invalid signature" (0), not misuse. */
    memset(bad_xonly, 0x00, sizeof(bad_xonly));
    TEST_ASSERT_EQUAL_INT(-9, secp256k1_wrapper_schnorr_verify(msg, sig, bad_xonly));

    secure_memzero(privkey, sizeof(privkey));
}




void test_memzero_zeroes_buffer(void) {
    unsigned char buf[64];
    memset(buf, 0xAA, sizeof(buf));

    secp256k1_wrapper_memzero(buf, sizeof(buf));

    TEST_ASSERT_EQUAL_INT(1, is_all_zeros(buf, sizeof(buf)));
}

void test_memzero_zero_length_is_noop(void) {
    unsigned char buf[16];
    memset(buf, 0xAA, sizeof(buf));

    secp256k1_wrapper_memzero(buf, 0);

    for (size_t i = 0; i < sizeof(buf); i++) {
        TEST_ASSERT_EQUAL_HEX8(0xAA, buf[i]);
    }
}

void test_memzero_null_pointer_does_not_crash(void) {
    /* Must not crash regardless of the length argument. */
    secp256k1_wrapper_memzero(NULL, 0);
    secp256k1_wrapper_memzero(NULL, 16);
    TEST_PASS();
}

void test_fill_random_zero_length_succeeds(void) {
    unsigned char canary = 0xAA;

    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_fill_random(NULL, 0));
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_fill_random(&canary, 0));
    TEST_ASSERT_EQUAL_HEX8(0xAA, canary);
}

void test_fill_random_rejects_null_buffer(void) {
    TEST_ASSERT_EQUAL_INT(-1, secp256k1_wrapper_fill_random(NULL, 1));
}

void test_fill_random_large_buffer(void) {
    unsigned char buf[1024];

    memset(buf, 0, sizeof(buf));
    TEST_ASSERT_EQUAL_INT(0, secp256k1_wrapper_fill_random(buf, sizeof(buf)));
    TEST_ASSERT_EQUAL_INT(0, is_all_zeros(buf, sizeof(buf)));
    secure_memzero(buf, sizeof(buf));
}

/* ========== Stress Tests ========== */

void test_stress_compressed_generation(void) {
    const int num_keys = 100;
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];

    for (int i = 0; i < num_keys; i++) {
        memset(privkey, 0, sizeof(privkey));
        memset(pubkey, 0, sizeof(pubkey));

        int result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 1);
        TEST_ASSERT_EQUAL_INT(0, result);
        TEST_ASSERT_EQUAL_INT(1, is_valid_privkey(privkey));
        TEST_ASSERT_EQUAL_INT(0, is_all_zeros(pubkey, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE));

        secure_memzero(privkey, sizeof(privkey));
    }
}

void test_stress_uncompressed_generation(void) {
    const int num_keys = 100;
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];

    for (int i = 0; i < num_keys; i++) {
        memset(privkey, 0, sizeof(privkey));
        memset(pubkey, 0, sizeof(pubkey));

        int result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 0);
        TEST_ASSERT_EQUAL_INT(0, result);
        TEST_ASSERT_EQUAL_INT(1, is_valid_privkey(privkey));
        TEST_ASSERT_EQUAL_INT(0, is_all_zeros(pubkey, SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE));
        TEST_ASSERT_EQUAL_HEX8(0x04, pubkey[0]);

        secure_memzero(privkey, sizeof(privkey));
    }
}

void test_key_uniqueness(void) {
    enum { num_keys = 50 };
    unsigned char keys[num_keys][SECP256K1_WRAPPER_PRIVKEY_SIZE];

    // Generate multiple keys
    for (int i = 0; i < num_keys; i++) {
        unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
        int result = secp256k1_wrapper_generate_keys(keys[i], pubkey, sizeof(pubkey), 1);
        TEST_ASSERT_EQUAL_INT(0, result);
    }

    // Check for uniqueness
    for (int i = 0; i < num_keys; i++) {
        for (int j = i + 1; j < num_keys; j++) {
            TEST_ASSERT_FALSE(memcmp(keys[i], keys[j], SECP256K1_WRAPPER_PRIVKEY_SIZE) == 0);
        }
    }

    // Clean up
    secure_memzero(keys, sizeof(keys));
}

/* ========== Known Test Vectors ========== */

void test_known_private_key(void) {
    // Test with a known private key (all 0x01 bytes, which is valid)
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey_compressed[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char pubkey_uncompressed[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];

    // Set private key to 0x0000...0001 (valid private key)
    memset(privkey, 0x00, sizeof(privkey));
    privkey[31] = 0x01;

    int result = secp256k1_wrapper_derive_pubkey(privkey, pubkey_compressed, sizeof(pubkey_compressed), 1);
    TEST_ASSERT_EQUAL_INT(0, result);

    result = secp256k1_wrapper_derive_pubkey(privkey, pubkey_uncompressed, sizeof(pubkey_uncompressed), 0);
    TEST_ASSERT_EQUAL_INT(0, result);

    // Known public key for private key = 1 (generator point)
    // Compressed: 0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    unsigned char expected_compressed[33] = {
        0x02, 0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB,
        0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B,
        0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28,
        0xD9, 0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98
    };

    TEST_ASSERT_EQUAL_MEMORY(expected_compressed, pubkey_compressed, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE);

    secure_memzero(privkey, sizeof(privkey));
}

/* ========== Version Test ========== */

void test_version_format(void) {
    const char* version = secp256k1_wrapper_get_version();
    TEST_ASSERT_NOT_NULL(version);

    // Check format: should be X.Y.Z
    int major, minor, patch;
    int parsed = sscanf(version, "%d.%d.%d", &major, &minor, &patch);
    TEST_ASSERT_EQUAL_INT(3, parsed);
    TEST_ASSERT_TRUE(major >= 0);
    TEST_ASSERT_TRUE(minor >= 0);
    TEST_ASSERT_TRUE(patch >= 0);
}

/* ========== Main Test Runner ========== */

int main(void) {
    UNITY_BEGIN();

    // Basic functionality
    RUN_TEST(test_generate_compressed_keys);
    RUN_TEST(test_generate_uncompressed_keys);

    // derive_pubkey tests
    RUN_TEST(test_derive_pubkey_compressed);
    RUN_TEST(test_derive_pubkey_uncompressed);
    RUN_TEST(test_same_privkey_different_formats);

    // Error handling
    RUN_TEST(test_generate_keys_null_privkey);
    RUN_TEST(test_generate_keys_null_pubkey);
    RUN_TEST(test_generate_keys_invalid_compressed);
    RUN_TEST(test_generate_keys_short_buffer);
    RUN_TEST(test_derive_pubkey_null_privkey);
    RUN_TEST(test_derive_pubkey_null_pubkey);
    RUN_TEST(test_derive_pubkey_invalid_compressed);
    RUN_TEST(test_derive_pubkey_invalid_privkey);
    RUN_TEST(test_derive_pubkey_short_buffer);
    RUN_TEST(test_derive_pubkey_short_buffer_no_write);

    // verify_privkey tests
    RUN_TEST(test_verify_privkey_valid_generated_key);
    RUN_TEST(test_verify_privkey_all_zeros);
    RUN_TEST(test_verify_privkey_all_ff);
    RUN_TEST(test_verify_privkey_null);
    RUN_TEST(test_verify_privkey_boundary_n_minus_1);
    RUN_TEST(test_verify_privkey_boundary_n);

    // Taproot / x-only tests (experimental)
    RUN_TEST(test_xonly_known_vector_generator);
    RUN_TEST(test_xonly_matches_compressed_serialization);
    RUN_TEST(test_xonly_invalid_inputs);
    RUN_TEST(test_taproot_tweak_pubkey_zero_tweak_identity);
    RUN_TEST(test_taproot_tweak_privkey_zero_tweak_keeps_output_key);
    RUN_TEST(test_taproot_tweak_pub_priv_consistency);
    RUN_TEST(test_taproot_tweak_invalid_inputs);

    // Schnorr tests
    RUN_TEST(test_schnorr_bip340_vector_0);
    RUN_TEST(test_schnorr_official_bip340_vectors);
    RUN_TEST(test_schnorr_official_bip341_vectors);
    RUN_TEST(test_schnorr_sign_message_output_overlap);
    RUN_TEST(test_schnorr_sign_verify_roundtrip);
    RUN_TEST(test_schnorr_deterministic_given_aux);
    RUN_TEST(test_schnorr_null_aux_is_allowed);
    RUN_TEST(test_schnorr_invalid_inputs);

    // memzero tests
    RUN_TEST(test_memzero_zeroes_buffer);
    RUN_TEST(test_memzero_zero_length_is_noop);
    RUN_TEST(test_memzero_null_pointer_does_not_crash);
    RUN_TEST(test_fill_random_zero_length_succeeds);
    RUN_TEST(test_fill_random_rejects_null_buffer);
    RUN_TEST(test_fill_random_large_buffer);

    // Stress tests
    RUN_TEST(test_stress_compressed_generation);
    RUN_TEST(test_stress_uncompressed_generation);
    RUN_TEST(test_key_uniqueness);

    // Known vectors
    RUN_TEST(test_known_private_key);

    // Version test
    RUN_TEST(test_version_format);

    return UNITY_END();
}
