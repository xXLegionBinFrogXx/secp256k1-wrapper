#include <secp256k1_wrapper.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char derived[SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE];
    unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char tweak[SECP256K1_WRAPPER_TWEAK_SIZE];
    unsigned char tweaked_pub[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char tweaked_priv[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char msg[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char aux[SECP256K1_WRAPPER_TWEAK_SIZE];
    unsigned char sig[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];

    const char* version = secp256k1_wrapper_get_version();
    if (version == NULL || version[0] == '\0') {
        return 1;
    }

    if (secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 1) != 0) {
        return 2;
    }
    if (secp256k1_wrapper_verify_privkey(privkey) != 0) {
        return 3;
    }
    if (secp256k1_wrapper_derive_pubkey(privkey, derived, sizeof(derived), 1) != 0) {
        return 4;
    }
    if (memcmp(pubkey, derived, sizeof(pubkey)) != 0) {
        return 5;
    }
    if (secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly)) != 0) {
        return 6;
    }
    memset(tweak, 0, sizeof(tweak));
    tweak[31] = 0x02;
    if (secp256k1_wrapper_taproot_tweak_privkey(privkey, tweak, tweaked_priv) != 0) {
        return 7;
    }
    if (secp256k1_wrapper_taproot_tweak_pubkey(xonly, tweak, tweaked_pub, sizeof(tweaked_pub)) != 0) {
        return 8;
    }
    if (secp256k1_wrapper_fill_random(msg, sizeof(msg)) != 0 ||
        secp256k1_wrapper_fill_random(aux, sizeof(aux)) != 0) {
        return 9;
    }
    if (secp256k1_wrapper_schnorr_sign(tweaked_priv, msg, aux, sig) != 0) {
        return 10;
    }
    if (secp256k1_wrapper_schnorr_verify(msg, sig, tweaked_pub) != 0) {
        return 11;
    }
    if (secp256k1_wrapper_schnorr_verify(NULL, sig, tweaked_pub) != -1) {
        return 12;
    }

    secp256k1_wrapper_memzero(privkey, sizeof(privkey));
    secp256k1_wrapper_memzero(tweaked_priv, sizeof(tweaked_priv));
    printf("c consumer ok %s\n", version);
    return 0;
}
