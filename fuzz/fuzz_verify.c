#include "secp256k1_wrapper.h"

#include <stdint.h>
#include <string.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    unsigned char msg[SECP256K1_WRAPPER_PRIVKEY_SIZE];
    unsigned char sig[SECP256K1_WRAPPER_SCHNORR_SIG_SIZE];
    unsigned char pubkey[SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE];

    if (size < sizeof(msg) + sizeof(sig) + sizeof(pubkey)) {
        return 0;
    }

    memcpy(msg, data, sizeof(msg));
    memcpy(sig, data + sizeof(msg), sizeof(sig));
    memcpy(pubkey, data + sizeof(msg) + sizeof(sig), sizeof(pubkey));

    const int result = secp256k1_wrapper_schnorr_verify(msg, sig, pubkey);
    if (result != 0 && result != -1 && result != -9) {
        abort();
    }
    return 0;
}
