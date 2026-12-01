
#ifndef CBC_H
#define CBC_H

#include <stdint.h>
#include <stddef.h>

int aes_cbc_encrypt(
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t key[16],
    const uint8_t iv[16],
    uint8_t *ciphertext,
    size_t ciphertext_capacity,
    size_t *ciphertext_len,
    int trace
);

int aes_cbc_decrypt(
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t key[16],
    const uint8_t iv[16],
    uint8_t *plaintext,
    size_t plaintext_capacity,
    size_t *plaintext_len,
    int trace
);

#endif
