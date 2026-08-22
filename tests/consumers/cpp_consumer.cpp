#include <secp256k1_wrapper.h>

#include <array>
#include <cstdio>
#include <cstring>

int main() {
    std::array<unsigned char, SECP256K1_WRAPPER_PRIVKEY_SIZE> privkey{};
    std::array<unsigned char, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE> pubkey{};
    std::array<unsigned char, SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE> derived{};
    std::array<unsigned char, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE> xonly{};
    std::array<unsigned char, SECP256K1_WRAPPER_TWEAK_SIZE> tweak{};
    std::array<unsigned char, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE> tweaked_pub{};
    std::array<unsigned char, SECP256K1_WRAPPER_PRIVKEY_SIZE> tweaked_priv{};
    std::array<unsigned char, SECP256K1_WRAPPER_PRIVKEY_SIZE> msg{};
    std::array<unsigned char, SECP256K1_WRAPPER_TWEAK_SIZE> aux{};
    std::array<unsigned char, SECP256K1_WRAPPER_SCHNORR_SIG_SIZE> sig{};

    const char* version = secp256k1_wrapper_get_version();
    if (version == nullptr || version[0] == '\0') {
        return 1;
    }
    if (secp256k1_wrapper_generate_keys(privkey.data(), pubkey.data(), pubkey.size(), 1) != 0) {
        return 2;
    }
    if (secp256k1_wrapper_verify_privkey(privkey.data()) != 0) {
        return 3;
    }
    if (secp256k1_wrapper_derive_pubkey(privkey.data(), derived.data(), derived.size(), 1) != 0) {
        return 4;
    }
    if (std::memcmp(pubkey.data(), derived.data(), pubkey.size()) != 0) {
        return 5;
    }
    if (secp256k1_wrapper_derive_xonly_pubkey(privkey.data(), xonly.data(), xonly.size()) != 0) {
        return 6;
    }
    tweak[31] = 0x03;
    if (secp256k1_wrapper_taproot_tweak_privkey(privkey.data(), tweak.data(), tweaked_priv.data()) != 0) {
        return 7;
    }
    if (secp256k1_wrapper_taproot_tweak_pubkey(xonly.data(), tweak.data(), tweaked_pub.data(), tweaked_pub.size()) != 0) {
        return 8;
    }
    if (secp256k1_wrapper_fill_random(msg.data(), msg.size()) != 0 ||
        secp256k1_wrapper_fill_random(aux.data(), aux.size()) != 0) {
        return 9;
    }
    if (secp256k1_wrapper_schnorr_sign(tweaked_priv.data(), msg.data(), aux.data(), sig.data()) != 0) {
        return 10;
    }
    if (secp256k1_wrapper_schnorr_verify(msg.data(), sig.data(), tweaked_pub.data()) != 0) {
        return 11;
    }
    if (secp256k1_wrapper_schnorr_verify(nullptr, sig.data(), tweaked_pub.data()) != -1) {
        return 12;
    }

    secp256k1_wrapper_memzero(privkey.data(), privkey.size());
    secp256k1_wrapper_memzero(tweaked_priv.data(), tweaked_priv.size());
    std::printf("cpp consumer ok %s\n", version);
    return 0;
}
