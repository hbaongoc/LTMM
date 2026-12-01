
#ifndef KEY_EXPANSION_H
#define KEY_EXPANSION_H

#include <stdint.h>
#include "transformations.h"

#define AES_KEY_SIZE 16
#define AES_ROUNDS 10
#define AES_ROUND_KEYS 11
#define AES_EXPANDED_KEY_SIZE 176

void rot_word(uint8_t word[4]);

void sub_word(uint8_t word[4]);

uint8_t get_rcon(unsigned int round);

void key_expansion(
    const uint8_t key[16],
    uint8_t expanded_key[176]
);

void get_round_key(
    const uint8_t expanded_key[176],
    unsigned int round,
    State round_key
);

void print_round_keys(
    const uint8_t expanded_key[176]
);

#endif
