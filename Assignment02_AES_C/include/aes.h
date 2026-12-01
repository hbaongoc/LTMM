
#ifndef AES_H
#define AES_H

#include <stdint.h>
#include "transformations.h"
#include "key_expansion.h"

void aes_encrypt_block(
    const uint8_t plaintext[16],
    const uint8_t key[16],
    uint8_t ciphertext[16],
    int trace
);
void aes_decrypt_block(
    const uint8_t ciphertext[16],
    const uint8_t key[16],
    uint8_t plaintext[16],
    int trace
);
#endif
