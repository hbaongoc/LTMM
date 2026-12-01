
#ifndef TRANSFORMATIONS_H
#define TRANSFORMATIONS_H

#include <stdint.h>

#define AES_BLOCK_SIZE 16

typedef uint8_t State[4][4];

void bytes_to_state(
    const uint8_t input[16],
    State state
);

void state_to_bytes(
    State state,
    uint8_t output[16]
);

void print_state(
    State state,
    const char *title
);

void sub_bytes(State state);

void inv_sub_bytes(State state);
void shift_rows(State state);

void inv_shift_rows(State state);
void mix_columns(State state);

void inv_mix_columns(State state);
void add_round_key(State state, State round_key);
#endif
