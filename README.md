**WIP, do not use in production**

# secp256k1-wrapper

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![CMake](https://img.shields.io/badge/CMake-3.24+-blue.svg)](https://cmake.org/)
[![C Standard](https://img.shields.io/badge/C-C99-blue.svg)](https://en.wikipedia.org/wiki/C99)
[![Build](https://github.com/xXLegionBinFrogXx/secp256k1-wrapper/actions/workflows/build.yml/badge.svg)](https://github.com/xXLegionBinFrogXx/secp256k1-wrapper/actions/workflows/build.yml)


A modern, lightweight C wrapper library for [libsecp256k1](https://github.com/bitcoin-core/secp256k1) that simplifies basic elliptic curve cryptography operations for secp256k1 keys.


## Quick Start

### Clone Repository

```bash
git clone https://github.com/xXLegionBinFrogXx/secp256k1-wrapper.git
cd secp256k1-wrapper
```

### Build

```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build .
```

### Run Tests

```bash
mkdir build && cd build
cmake .. -DSECP256K1_WRAPPER_BUILD_TESTS=ON
cmake --build . --target test_wrapper   
ctest                                  
```

### Run Example

```bash
mkdir build && cd build
cmake .. -DSECP256K1_WRAPPER_BUILD_EXAMPLES=ON
cmake --build . --target demo

./demo                 # 2 key pairs, compressed pubkeys (default)
./demo 5               # 5 key pairs, compressed
./demo 3 u             # 3 key pairs, uncompressed
./demo 3 compressed    # explicit compressed format
```

---

## Installation

```bash
# Install to system directories (requires sudo on Unix)
cmake --build . --target install

# Install to custom prefix
cmake .. -DCMAKE_INSTALL_PREFIX=/opt/secp256k1-wrapper
cmake --build . --target install
```

## Build Options

> **Note:** this is a breaking change to the configure interface. `BUILD_TESTS` / `BUILD_EXAMPLES` /
> `BUILD_SHARED` / `BUILD_STATIC` no longer exist. Tests and examples are now
> `SECP256K1_WRAPPER_BUILD_TESTS` / `SECP256K1_WRAPPER_BUILD_EXAMPLES`, and library type is chosen with
> the standard `BUILD_SHARED_LIBS` — one library type is produced per configure directory.

```bash
# Full build: tests, examples, static library (default)
cmake .. -DCMAKE_BUILD_TYPE=Release \
         -DSECP256K1_WRAPPER_BUILD_TESTS=ON \
         -DSECP256K1_WRAPPER_BUILD_EXAMPLES=ON

# Shared library instead of static
cmake .. -DBUILD_SHARED_LIBS=ON

# AddressSanitizer + UndefinedBehaviorSanitizer (GCC/Clang)
cmake .. -DSECP256K1_WRAPPER_ENABLE_SANITIZERS=ON

# libFuzzer harnesses (Clang only; not installed)
cmake .. -DSECP256K1_WRAPPER_BUILD_FUZZERS=ON
# cp -a ../tests/fuzz_corpus/verify /tmp/fuzz-verify
# ./fuzz_verify /tmp/fuzz-verify -max_total_time=60
# cp -a ../tests/fuzz_corpus/tweak /tmp/fuzz-tweak
# ./fuzz_tweak /tmp/fuzz-tweak -max_total_time=60

# Minimal build - static library only, no tests/examples (default)
cmake ..

# Debug build with full logging
cmake .. -DCMAKE_BUILD_TYPE=Debug
```

## Library Outputs

* **`libsecp256k1-wrapper.a`** - Static library (default)
* **`libsecp256k1-wrapper.so`** - Shared library (Linux, with `-DBUILD_SHARED_LIBS=ON`)
* **`libsecp256k1-wrapper.dylib`** - Dynamic library (macOS, with `-DBUILD_SHARED_LIBS=ON`)

## Library Build Layout

One wrapper target is built per configure, chosen by `BUILD_SHARED_LIBS` (`OFF`/static by default).
**Upstream secp256k1** object files are embedded directly into the target either way — there is no
runtime or link-time dependency on a separate `libsecp256k1`. The Linux shared library exports only
`secp256k1_wrapper_*` symbols. A static consumer must not also link a second copy of libsecp256k1
into the same binary. `extrakeys` and `schnorrsig` cannot be disabled.

Link against the target with either name:

* `secp256k1-wrapper` — always resolves to whichever type was built.
* `secp256k1-wrapper::static` or `secp256k1-wrapper::shared` — only the one matching the actual
  build exists, so linking the wrong one is a configure-time error rather than a surprise.

## Platform Support

**Linux is the supported and tested platform.** macOS is expected to work. Windows is not supported —
the build no longer links against `bcrypt`.

| Platform    | Random Source            | Notes                        |
| ----------- | ------------------------ | ----------------------------- |
| **Linux**   | `getrandom()` syscall    | Falls back to `/dev/urandom`  |
| **macOS**   | `CCRandomGenerateBytes`  | Falls back to `getentropy()`  |


## Dependencies

* **CMake 3.24+** - Build system
* **C99 compiler** - GCC or Clang
* **libsecp256k1 v0.8.0+** - Automatically fetched via CMake FetchContent
* **Unity v2.6.1** - Test framework (auto-fetched when SECP256K1\_WRAPPER\_BUILD\_TESTS=ON)

All dependencies are automatically downloaded and built — no git submodules or manual dependency management required.

---

## Usage Examples

### C Usage

```c
#include <secp256k1_wrapper.h>
#include <stdio.h>

int main() {
    unsigned char privkey[32];
    unsigned char pubkey[33];  // 33 bytes compressed

    int result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 1);
    if (result != 0) {
        printf("Key generation failed: %d\n", result);
        return 1;
    }

    // Validate an externally-supplied private key without deriving a pubkey
    if (secp256k1_wrapper_verify_privkey(privkey) != 0) {
        printf("Private key is invalid\n");
    }

    // Securely wipe key material when done with it
    secp256k1_wrapper_memzero(privkey, sizeof(privkey));
    return 0;
}
```

### C++ Usage

```cpp
#include <secp256k1_wrapper.h>
#include <iostream>

int main() {
    unsigned char privkey[32];
    unsigned char pubkey[33];
    int result = secp256k1_wrapper_generate_keys(privkey, pubkey, sizeof(pubkey), 1);
    if (result != 0) {
        std::cerr << "Key generation failed\n";
        return 1;
    }
    std::cout << "Keys generated successfully\n";
}
```

### Go (CGO) Usage

```go
package main

/*
#cgo CFLAGS: -I/usr/local/include
#cgo LDFLAGS: -L/usr/local/lib -lsecp256k1-wrapper
#include <secp256k1_wrapper.h>
*/
import "C"
import "fmt"

func main() {
    var privkey [32]C.uchar
    var pubkey [33]C.uchar
    result := C.secp256k1_wrapper_generate_keys(&privkey[0], &pubkey[0], C.size_t(len(pubkey)), 1)
    if result != 0 {
        fmt.Println("Key generation failed")
        return
    }
    fmt.Println("Keys generated successfully")
}
```

### Taproot Key-Path Usage (EXPERIMENTAL)

The experimental API adds BIP340 x-only keys, BIP341 key tweaking and Schnorr
signatures on top of libsecp256k1's `extrakeys` + `schnorrsig` modules
(enabled automatically). These are low-level key-path primitives: the caller
must compute the TapTweak tagged hash, and the API does not expose the output
key parity needed to construct script-path control blocks.

| Function | Purpose |
| -------- | ------- |
| `secp256k1_wrapper_derive_xonly_pubkey()` | 32-byte BIP340 x-only public key from a private key |
| `secp256k1_wrapper_taproot_tweak_pubkey()` | BIP341 TapTweak applied to an internal x-only key (output key) |
| `secp256k1_wrapper_taproot_tweak_privkey()` | Matching tweaked *secret* key (parity-normalized per BIP341) |
| `secp256k1_wrapper_schnorr_sign()` | 64-byte BIP340 signature over a 32-byte message |
| `secp256k1_wrapper_schnorr_verify()` | Returns 0 valid / `-9` invalid / `-1` on NULL |

```c
unsigned char privkey[32], internal_xonly[32], tweak[32];
unsigned char output_key[32], tweaked_privkey[32], sig[64];

// ... obtain privkey and compute tweak = tagged_hash("TapTweak",
//     xonly_internal || merkle_root) with your own SHA-256; the wrapper
//     intentionally does not hash.

secp256k1_wrapper_taproot_tweak_privkey(privkey, tweak, tweaked_privkey);
secp256k1_wrapper_taproot_tweak_pubkey(internal_xonly, tweak, output_key, sizeof(output_key));

unsigned char msg[32], aux[32];
// ... fill msg and aux (aux = fresh randomness, may be NULL)
secp256k1_wrapper_schnorr_sign(tweaked_privkey, msg, aux, sig);

if (secp256k1_wrapper_schnorr_verify(msg, sig, output_key) == 0) {
    // signature is valid under the taproot output key
}
```

---

## Error Codes

| Code | Description                                                  |
| ---- | -------------------------------------------------------------|
| `0`  | Success                                                       |
| `-1` | Invalid input parameters                                      |
| `-2` | Context creation failed (taproot API: creation *or* randomization) |
| `-3` | Random number generation failed                               |
| `-4` | Context randomization failed                                  |
| `-5` | Public key creation failed (taproot API: also invalid tweak, tweak overflow, signing or post-sign verification failure) |
| `-6` | Public key serialization failed                               |
| `-7` | Private key verification failed                               |
| `-8` | Output buffer too small for the requested key format          |
| `-9` | Signature invalid (verify only; includes unparseable keys)    |

> **Breaking (v3.0):** `secp256k1_wrapper_schnorr_verify()` and
> `secp256k1_wrapper_fill_random()` now follow the same `0` success /
> negative failure convention as the rest of the API. 2.x used `1`/`0`.
> CMake package compatibility is `SameMajorVersion`, so 2.x consumers will
> not pick up 3.x automatically. Rebuild against 3.0 and replace
> `if (!fill_random(...))` / `if (verify(...) == 1)` checks.
>
> **OOM:** functions that create a libsecp256k1 context inherit its fail-fast
> allocator. Out-of-memory during `secp256k1_context_create()` aborts the
> process and does not return `-2`. When `-2` is returned, context setup failed
> in a way that was reported (for example entropy/randomization), not via an
> allocation abort.
>
> Installed packages include `LICENSE` and `LICENSES/libsecp256k1-COPYING` under
> `share/licenses/secp256k1-wrapper`.

## Error Handling Examples

### C Error Handling

```c
const char* get_error_message(int code) {
    switch (code) {
        case 0: return "Success";
        case -1: return "Invalid input parameters";
        case -2: return "Context creation failed";
        case -3: return "Random number generation failed";
        case -4: return "Context randomization failed";
        case -5: return "Public key creation failed";
        case -6: return "Public key serialization failed";
        case -7: return "Private key verification failed";
        case -8: return "Output buffer too small";
        case -9: return "Signature invalid";
        default: return "Unknown error";
    }
}
```

### C++ Error Handling

```cpp
class Secp256k1Error : public std::runtime_error {
public:
    explicit Secp256k1Error(int code) 
        : std::runtime_error(getErrorMessage(code)), error_code_(code) {}
private:
    int error_code_;
    static std::string getErrorMessage(int code) {
        switch (code) {
            case -1: return "Invalid input parameters";
            case -2: return "Context creation failed";
            case -3: return "Random generation failed";
            case -4: return "Context randomization failed";
            case -5: return "Public key creation failed";
            case -6: return "Public key serialization failed";
            case -7: return "Private key verification failed";
            case -8: return "Output buffer too small";
            default: return "Unknown error";
        }
    }
};
```

### Go Error Handling

```go
func getErrorMessage(code int) error {
    switch code {
    case 0: return nil
    case -1: return errors.New("invalid input parameters")
    case -2: return errors.New("context creation failed")
    case -3: return errors.New("random number generation failed")
    case -4: return errors.New("context randomization failed")
    case -5: return errors.New("public key creation failed")
    case -6: return errors.New("public key serialization failed")
    case -7: return errors.New("private key verification failed")
    case -8: return errors.New("output buffer too small")
    default: return fmt.Errorf("unknown error (code: %d)", code)
    }
}
```

---

## Security Features

* **Context randomization** — Defense-in-depth against side-channel leakage in operations involving secret keys
* **Secure memory clearing** — Wrapper-local secret keys and keypairs are explicitly cleared; callers can clear their own buffers with `secp256k1_wrapper_memzero()`
* **Private key validation** — Keys always verified; also exposed standalone as `secp256k1_wrapper_verify_privkey()`
* **No mutable wrapper state** — Operations are safe to call concurrently

---

## Background & Resources

### For Cryptography Beginners

| Term                           | Description                                                                    |
| ------------------------------ | ------------------------------------------------------------------------------ |
| **secp256k1**                  | Elliptic curve used in Bitcoin                                                 |
| **Private Key**                | 32-byte secret used to sign transactions                                       |
| **Public Key**                 | Derived from the private key, 33 bytes (compressed) or 65 bytes (uncompressed) |
| **Key Derivation**             | Process of generating a public key from a private key                          |
| **Compressed vs Uncompressed** | Compressed saves space (33 vs 65 bytes)                                        |

### Learn More

* [Elliptic Curve Cryptography Guide](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm)
* [Practical Cryptography for Developers](https://cryptobook.nakov.com/)
* [Introduction to secp256k1](https://en.bitcoin.it/wiki/Secp256k1)
* [libsecp256k1 GitHub](https://github.com/bitcoin-core/secp256k1)
* [Mastering Bitcoin](https://github.com/bitcoinbook/bitcoinbook)

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
It incorporates code from [libsecp256k1](https://github.com/bitcoin-core/secp256k1), also MIT licensed.

## Acknowledgments

* **Bitcoin Core Developers** — For libsecp256k1
* **ThrowTheSwitch** — For the Unity testing framework
