#include "crypto/aes256_gcm.h"
#include "crypto/internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) {
        perror("clock_gettime");
        exit(1);
    }
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    bool cached = argc == 1 || (argc == 2 && strcmp(argv[1], "cached") == 0);
    if (!cached && !(argc == 2 && strcmp(argv[1], "oneshot") == 0)) {
        fputs("usage: aes-gcm-bench [cached|oneshot]\n", stderr);
        return 2;
    }
    const size_t lengths[] = {64, 1200, 16384};
    uint8_t key[32] = {1}, nonce[12] = {0}, aad[13] = {3};
    static uint8_t input[16384], output[16384];
    uint8_t tag[16];
    uint64_t serial = 0;
    AesGcmKey ctx;
    aes256_gcm_key(&ctx, key);
    puts("operation bytes median_MB/s median_us");
    for (size_t size = 0; size < sizeof lengths / sizeof lengths[0]; ++size) {
        size_t n = lengths[size];
        for (unsigned open = 0; open < 2; ++open) {
            double samples[5];
            for (size_t sample = 0; sample < 5; ++sample) {
                store_be64(nonce + 4, ++serial);
                if (!aes256_gcm_seal(input, tag, key, nonce, aad, sizeof aad, output, n)) return 1;
                double start = now(), elapsed;
                size_t iterations = 0;
                do {
                    for (unsigned batch = 0; batch < 32; ++batch) {
                        bool ok;
                        if (open) {
                            ok = cached ?
                                aes_gcm_open(&ctx, output, tag, nonce, aad, sizeof aad, input, n) :
                                aes256_gcm_open(output, tag, key, nonce, aad, sizeof aad, input, n);
                        } else {
                            store_be64(nonce + 4, ++serial);
                            ok = cached ?
                                aes_gcm_seal(&ctx, input, tag, nonce, aad, sizeof aad, output, n) :
                                aes256_gcm_seal(input, tag, key, nonce, aad, sizeof aad, output, n);
                        }
                        if (!ok) {
                            fputs("FAIL: AES-GCM benchmark operation\n", stderr);
                            return 1;
                        }
                    }
                    iterations += 32;
                    elapsed = now() - start;
                } while (elapsed < 0.15);
                samples[sample] = elapsed / (double)iterations;
            }
            for (size_t i = 1; i < 5; ++i)
                for (size_t j = i; j && samples[j] < samples[j - 1]; --j) {
                    double t = samples[j]; samples[j] = samples[j - 1]; samples[j - 1] = t;
                }
            printf("%s %zu %.2f %.3f\n", open ? "open" : "seal", n,
                   (double)n / samples[2] / 1e6, samples[2] * 1e6);
        }
    }
    crypto_wipe(&ctx, sizeof ctx);
    return 0;
}
