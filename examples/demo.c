#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include <secp256k1_wrapper.h>  // provides SECP256K1_WRAPPER_PRIVKEY_SIZE, SECP256K1_WRAPPER_PUBKEY_*_SIZE and function prototypes

/* Simple hex printer */
static void print_hex(const unsigned char *data, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02X", data[i]);
    printf("\n");
}

/* Portable secure wipe */
static void secure_memzero(void *p, size_t n) {
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;
}

static int parse_compressed_arg(const char *s, int default_val) {
    if (!s) return default_val;
    if (strlen(s) == 1) {
        char c = (char)tolower((unsigned char)s[0]);
        if (c == 'c') return 1;  // compressed
        if (c == 'u') return 0;  // uncompressed
        if (c == '0') return 0;
        if (c == '1') return 1;
    }
    // Accept words too
    if (strcasecmp(s, "compressed") == 0) return 1;
    if (strcasecmp(s, "uncompressed") == 0) return 0;
    return default_val;
}

int main(int argc, char *argv[]) {
    int pairs_qty = 2;
    int compressed = 1; // default: compressed 33-byte pubkeys

    if (argc >= 2) {
        int n = atoi(argv[1]);
        if (n > 0) pairs_qty = n;
    }
    if (argc >= 3) {
        compressed = parse_compressed_arg(argv[2], 1);
    }

    size_t pubkey_len = compressed ? SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE : SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE;

    printf("secp256k1_wrapper v%s\n", secp256k1_wrapper_get_version());
    printf("Generating %d key pair%s (%s pubkeys: %zu bytes)\n",
           pairs_qty, pairs_qty == 1 ? "" : "s",
           compressed ? "compressed" : "uncompressed",
           pubkey_len);

    for (int i = 0; i < pairs_qty; i++) {
        unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
        unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE];         // max size (65)
        unsigned char derived_pubkey[SECP256K1_WRAPPER_PUBKEY_UNCOMPRESSION_SIZE]; // max size (65)

        memset(pubkey, 0, sizeof(pubkey));
        memset(derived_pubkey, 0, sizeof(derived_pubkey));

        int gres = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), compressed);
        if (gres != 0) {
            fprintf(stderr, "secp256k1_wrapper_generate_keys failed (%d) for pair %d\n", gres, i);
            continue;
        }

        int dres = secp256k1_wrapper_derive_pubkey(privkey, derived_pubkey, sizeof(derived_pubkey), compressed);
        if (dres != 0) {
            fprintf(stderr, "secp256k1_wrapper_derive_pubkey failed (%d) for pair %d\n", dres, i);
            secure_memzero(privkey, sizeof(privkey));
            continue;
        }

        printf("Private Key [%d]:\n", i);
        print_hex(privkey, sizeof(privkey));

        printf("Public Key [%d]:\n", i);
        print_hex(pubkey, pubkey_len);

        printf("Derived Public Key [%d]:\n", i);
        print_hex(derived_pubkey, pubkey_len);

        if (memcmp(pubkey, derived_pubkey, pubkey_len) == 0) {
            printf("✅ Match confirmed for key %d\n\n", i);
        } else {
            printf("❌ Mismatch! Key %d\n\n", i);
        }

        /* Clean up sensitive material */
        secure_memzero(privkey, sizeof(privkey));
        secure_memzero(derived_pubkey, pubkey_len);
        secure_memzero(pubkey, pubkey_len);
    }

    /* ---------- Taproot demo (experimental) ----------
     *
     * Walks the BIP341 key path: internal key -> x-only key -> tweaked
     * output key pair -> Schnorr signature over a message.
     *
     * NOTE: in real usage tweak32 is the TapTweak tagged hash
     * tagged_hash("TapTweak", xonly_internal_key || merkle_root), which
     * requires SHA-256 and is left to the caller. The demo uses an
     * arbitrary pattern just to exercise the API.
     */
    printf("=== Taproot (experimental) ===\n");

    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char internal_xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char output_key[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char tweaked_privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char tweak[SECP256K1_WRAPPER_TWEAK_SIZE];
    unsigned char msg[32];
    unsigned char aux[32];
    unsigned char sig[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];

    int gres = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 1);
    if (gres != 0) {
        fprintf(stderr, "generate_keys failed (%d)\n", gres);
        return 1;
    }
    memcpy(internal_xonly, pubkey + 1, sizeof(internal_xonly));

    /* Arbitrary 32-byte tweak for demonstration purposes only. */
    memset(tweak, 0x00, 16);
    memset(tweak + 16, 0xAB, 16);

    int pres = secp256k1_wrapper_taproot_tweak_privkey(privkey, tweak, tweaked_privkey);
    int qres = secp256k1_wrapper_taproot_tweak_pubkey(internal_xonly, tweak, output_key, sizeof(output_key));
    if (pres != 0 || qres != 0) {
        fprintf(stderr, "taproot tweak failed (priv: %d, pub: %d)\n", pres, qres);
        secure_memzero(privkey, sizeof(privkey));
        secure_memzero(tweaked_privkey, sizeof(tweaked_privkey));
        return 1;
    }

    printf("Internal x-only key:\n");
    print_hex(internal_xonly, sizeof(internal_xonly));
    printf("Tweaked output key:\n");
    print_hex(output_key, sizeof(output_key));

    /* Sign a message with the tweaked key; verify with the output key. */
    if (secp256k1_wrapper_fill_random(msg, sizeof(msg)) != 0 ||
        secp256k1_wrapper_fill_random(aux, sizeof(aux)) != 0) {
        fprintf(stderr, "RNG failed\n");
        secure_memzero(privkey, sizeof(privkey));
        secure_memzero(tweaked_privkey, sizeof(tweaked_privkey));
        return 1;
    }

    int sres = secp256k1_wrapper_schnorr_sign(tweaked_privkey, msg, aux, sig);
    if (sres != 0) {
        fprintf(stderr, "schnorr_sign failed (%d)\n", sres);
        secure_memzero(privkey, sizeof(privkey));
        secure_memzero(tweaked_privkey, sizeof(tweaked_privkey));
        return 1;
    }

    printf("Schnorr signature:\n");
    print_hex(sig, sizeof(sig));

    int verified = secp256k1_wrapper_schnorr_verify(msg, sig, output_key);
    printf(verified == 0 ? "\u2705 Signature valid under tweaked output key\n"
                         : "\u274C Signature invalid\n");

    /* Clean up sensitive material */
    secure_memzero(privkey, sizeof(privkey));
    secure_memzero(tweaked_privkey, sizeof(tweaked_privkey));

    return 0;
}
