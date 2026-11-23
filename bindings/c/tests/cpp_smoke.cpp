// The header from C++17: it must compile warning-free as C++ (extern "C" guards, no C-only
// constructs), and one AEAD and one sealed-box round trip must link and work.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "lunecrypto.h"

namespace {

int failures = 0;

void check(bool ok, const char *what) {
    if (!ok) {
        std::fprintf(stderr, "cpp_smoke: %s failed\n", what);
        failures++;
    }
}

void aead_round_trip() {
    lc_aead_key_t key;
    check(lc_aead_generate_key(&key) == LC_OK, "aead generate_key");
    const char text[] = "hello from c++";
    const std::size_t text_len = sizeof text - 1;
    std::vector<std::uint8_t> box(text_len + LC_AEAD_OVERHEAD);
    std::size_t box_len = box.size();
    check(lc_aead_seal(&key, reinterpret_cast<const std::uint8_t *>(text), text_len, nullptr, 0,
                       box.data(), &box_len) == LC_OK,
          "aead seal");
    check(box_len == box.size(), "aead box length");
    std::vector<std::uint8_t> out(text_len);
    std::size_t out_len = out.size();
    check(lc_aead_open(&key, box.data(), box_len, nullptr, 0, out.data(), &out_len) == LC_OK,
          "aead open");
    check(out_len == text_len && std::memcmp(out.data(), text, text_len) == 0, "aead plaintext");
    box.back() ^= 1;
    out_len = out.size();
    check(lc_aead_open(&key, box.data(), box_len, nullptr, 0, out.data(), &out_len) ==
              LC_ERROR_REJECTED,
          "aead flipped tag");
    lc_wipe(&key, sizeof key);
}

void sealed_round_trip() {
    lc_sealed_secret_key_t secret;
    lc_sealed_public_key_t pub;
    check(lc_sealed_generate_key(&secret) == LC_OK, "sealed generate_key");
    check(lc_sealed_public_key(&secret, &pub) == LC_OK, "sealed public_key");
    const char text[] = "sealed from c++";
    const std::size_t text_len = sizeof text - 1;
    std::vector<std::uint8_t> box(text_len + LC_SEALED_OVERHEAD);
    std::size_t box_len = box.size();
    check(lc_sealed_seal(&pub, reinterpret_cast<const std::uint8_t *>(text), text_len, nullptr, 0,
                         box.data(), &box_len) == LC_OK,
          "sealed seal");
    std::vector<std::uint8_t> out(text_len);
    std::size_t out_len = out.size();
    check(lc_sealed_open(&secret, box.data(), box_len, nullptr, 0, out.data(), &out_len) == LC_OK,
          "sealed open");
    check(out_len == text_len && std::memcmp(out.data(), text, text_len) == 0,
          "sealed plaintext");
    lc_wipe(&secret, sizeof secret);
}

}  // namespace

int main() {
    aead_round_trip();
    sealed_round_trip();
    if (failures != 0) {
        return 1;
    }
    std::printf("cpp_smoke: ok\n");
    return 0;
}
