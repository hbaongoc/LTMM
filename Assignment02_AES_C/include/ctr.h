
#ifndef CTR_H
#define CTR_H

#include <stdint.h>
#include <stddef.h>

int increment_counter(uint8_t counter[16]);

int aes_ctr_encrypt(
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t key[16],
    const uint8_t initial_counter[16],
    uint8_t *ciphertext,
    size_t ciphertext_capacity,
    size_t *ciphertext_len,
    int trace
);

int aes_ctr_decrypt(
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t key[16],
    const uint8_t initial_counter[16],
    uint8_t *plaintext,
    size_t plaintext_capacity,
    size_t *plaintext_len,
    int trace
);

#endif
