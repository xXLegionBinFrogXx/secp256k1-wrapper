#include "secp256k1_wrapper.h"

#include <stdint.h>
#include <string.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    unsigned char privkey[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char tweak[SECP256K1_WRAPPER_TWEAK_SIZE];
    unsigned char xonly[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char tweaked_pub[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];
    unsigned char tweaked_priv[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char derived[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];

    if (size < sizeof(privkey) + sizeof(tweak)) {
        return 0;
    }

    memcpy(privkey, data, sizeof(privkey));
    memcpy(tweak, data + sizeof(privkey), sizeof(tweak));

    const int verify = secp256k1_wrapper_verify_privkey(privkey);
    if (verify != 0 && verify != -1 && verify != -7) {
        abort();
    }

    const int derived_xonly = secp256k1_wrapper_derive_xonly_pubkey(privkey, xonly, sizeof(xonly));
    if (derived_xonly != 0 && derived_xonly != -1 && derived_xonly != -2 &&
        derived_xonly != -5 && derived_xonly != -6 && derived_xonly != -7 && derived_xonly != -8) {
        abort();
    }

    if (derived_xonly == 0) {
        const int pub_tweak = secp256k1_wrapper_taproot_tweak_pubkey(xonly, tweak, tweaked_pub, sizeof(tweaked_pub));
        if (pub_tweak != 0 && pub_tweak != -1 && pub_tweak != -2 &&
            pub_tweak != -5 && pub_tweak != -6 && pub_tweak != -8) {
            abort();
        }

        const int priv_tweak = secp256k1_wrapper_taproot_tweak_privkey(privkey, tweak, tweaked_priv);
        if (priv_tweak != 0 && priv_tweak != -1 && priv_tweak != -2 &&
            priv_tweak != -5 && priv_tweak != -7) {
            abort();
        }

        if (pub_tweak == 0 && priv_tweak == 0) {
            if (secp256k1_wrapper_derive_xonly_pubkey(tweaked_priv, derived, sizeof(derived)) != 0) {
                abort();
            }
            if (memcmp(derived, tweaked_pub, sizeof(derived)) != 0) {
                abort();
            }
        }
        secp256k1_wrapper_memzero(tweaked_priv, sizeof(tweaked_priv));
    }

    secp256k1_wrapper_memzero(privkey, sizeof(privkey));
    return 0;
}
