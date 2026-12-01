#include "gf.h"
#include <stdio.h>
#include "transformations.h"
#include "sbox.h"

/* Convert 16 bytes to AES state matrix */
void bytes_to_state(
    const uint8_t input[16],
    State state
)
{
    for (int col = 0; col < 4; col++)
    {
        for (int row = 0; row < 4; row++)
        {
            state[row][col] = input[4 * col + row];
        }
    }
}

/* Convert AES state matrix to 16 bytes */
void state_to_bytes(
    State state,
    uint8_t output[16]
)
{
    for (int col = 0; col < 4; col++)
    {
        for (int row = 0; row < 4; row++)
        {
            output[4 * col + row] = state[row][col];
        }
    }
}

/* Print AES state matrix */
void print_state(
    State state,
    const char *title
)
{
    printf("\n%s:\n", title);

    for (int row = 0; row < 4; row++)
    {
        for (int col = 0; col < 4; col++)
        {
            printf("%02X ",
                   (unsigned int)state[row][col]);
        }

        printf("\n");
    }
}

/* SubBytes transformation */
void sub_bytes(State state)
{
    for (int row = 0; row < 4; row++)
    {
        for (int col = 0; col < 4; col++)
        {
            state[row][col] = S_BOX[state[row][col]];
        }
    }
}

/* Inverse SubBytes transformation */
void inv_sub_bytes(State state)
{
    for (int row = 0; row < 4; row++)
    {
        for (int col = 0; col < 4; col++)
        {
            state[row][col] =
                INV_S_BOX[state[row][col]];
        }
    }
}

/* ShiftRows transformation */
void shift_rows(State state)
{
    uint8_t temp[4];

    for (int row = 1; row < 4; row++)
    {
        /* Rotate row to the left */
        for (int col = 0; col < 4; col++)
        {
            temp[col] = state[row][(col + row) % 4];
        }

        /* Update state */
        for (int col = 0; col < 4; col++)
        {
            state[row][col] = temp[col];
        }
    }
}

/* Inverse ShiftRows transformation */
void inv_shift_rows(State state)
{
    uint8_t temp[4];

    for (int row = 1; row < 4; row++)
    {
        /* Rotate row to the right */
        for (int col = 0; col < 4; col++)
        {
            temp[col] =
                state[row][(col - row + 4) % 4];
        }

        /* Update state */
        for (int col = 0; col < 4; col++)
        {
            state[row][col] = temp[col];
        }
    }
}

/* MixColumns transformation */
void mix_columns(State state)
{
    for (int col = 0; col < 4; col++)
    {
        uint8_t s0 = state[0][col];
        uint8_t s1 = state[1][col];
        uint8_t s2 = state[2][col];
        uint8_t s3 = state[3][col];

        state[0][col] =
            gf_mul(0x02, s0) ^
            gf_mul(0x03, s1) ^
            s2 ^ s3;

        state[1][col] =
            s0 ^
            gf_mul(0x02, s1) ^
            gf_mul(0x03, s2) ^
            s3;

        state[2][col] =
            s0 ^ s1 ^
            gf_mul(0x02, s2) ^
            gf_mul(0x03, s3);

        state[3][col] =
            gf_mul(0x03, s0) ^
            s1 ^ s2 ^
            gf_mul(0x02, s3);
    }
}

/* Inverse MixColumns transformation */
void inv_mix_columns(State state)
{
    for (int col = 0; col < 4; col++)
    {
        uint8_t s0 = state[0][col];
        uint8_t s1 = state[1][col];
        uint8_t s2 = state[2][col];
        uint8_t s3 = state[3][col];

        state[0][col] =
            gf_mul(0x0E, s0) ^
            gf_mul(0x0B, s1) ^
            gf_mul(0x0D, s2) ^
            gf_mul(0x09, s3);

        state[1][col] =
            gf_mul(0x09, s0) ^
            gf_mul(0x0E, s1) ^
            gf_mul(0x0B, s2) ^
            gf_mul(0x0D, s3);

        state[2][col] =
            gf_mul(0x0D, s0) ^
            gf_mul(0x09, s1) ^
            gf_mul(0x0E, s2) ^
            gf_mul(0x0B, s3);

        state[3][col] =
            gf_mul(0x0B, s0) ^
            gf_mul(0x0D, s1) ^
            gf_mul(0x09, s2) ^
            gf_mul(0x0E, s3);
    }
}

/* AddRoundKey transformation */
void add_round_key(State state, State round_key)
{
    for (int row = 0; row < 4; row++)
    {
        for (int col = 0; col < 4; col++)
        {
            state[row][col] ^=
                round_key[row][col];
        }
    }
}
