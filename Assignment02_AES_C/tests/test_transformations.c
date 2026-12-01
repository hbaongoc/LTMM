
#include <stdio.h>
#include <assert.h>
#include "transformations.h"
#include "sbox.h"

int main(void)
{
    init_sbox();

    printf("================================\n");
    printf("AES TRANSFORMATIONS TEST\n");
    printf("================================\n");

    State state;

    /* Test 1: State conversion */
    uint8_t input[16] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F
    };

    bytes_to_state(input, state);

    print_state(state, "State Conversion");

    for (int row = 0; row < 4; row++)
    {
        for (int col = 0; col < 4; col++)
        {
            assert(state[row][col] == 4 * col + row);
        }
    }

    uint8_t output[16];

    state_to_bytes(state, output);

    for (int i = 0; i < 16; i++)
    {
        assert(output[i] == input[i]);
    }

    printf("State conversion: PASS\n");

    /* Test 2: Classroom example */
    uint8_t plaintext[16] = {
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x11, 0x11
    };

    State expected = {
        {0x63, 0x63, 0x63, 0x63},
        {0x63, 0x63, 0x63, 0x63},
        {0x63, 0x63, 0x63, 0x82},
        {0x63, 0x63, 0x63, 0x82}
    };

    bytes_to_state(plaintext, state);

    print_state(state, "Before SubBytes");

    sub_bytes(state);

    print_state(state, "After SubBytes");

    for (int row = 0; row < 4; row++)
    {
        for (int col = 0; col < 4; col++)
        {
            assert(
                state[row][col] == expected[row][col]
            );
        }
    }

    printf("SubBytes: PASS\n");

    /* Test 3: Inverse SubBytes */
    inv_sub_bytes(state);

    print_state(state, "After InvSubBytes");

    state_to_bytes(state, output);

    for (int i = 0; i < 16; i++)
    {
        assert(output[i] == plaintext[i]);
    }

    printf("InvSubBytes: PASS\n");

    /* Test 4: ShiftRows with standard state */
    bytes_to_state(input, state);

    State expected_shift = {
        {0x00, 0x04, 0x08, 0x0C},
        {0x05, 0x09, 0x0D, 0x01},
        {0x0A, 0x0E, 0x02, 0x06},
        {0x0F, 0x03, 0x07, 0x0B}
    };

    print_state(state, "Before ShiftRows");

    shift_rows(state);

    print_state(state, "After ShiftRows");

    for (int row = 0; row < 4; row++)
    {
        for (int col = 0; col < 4; col++)
        {
            assert(
                state[row][col] ==
                expected_shift[row][col]
            );
        }
    }

    printf("ShiftRows: PASS\n");

    /* Test 5: Inverse ShiftRows */
    inv_shift_rows(state);

    print_state(state, "After InvShiftRows");

    state_to_bytes(state, output);

    for (int i = 0; i < 16; i++)
    {
        assert(output[i] == input[i]);
    }

    printf("InvShiftRows: PASS\n");

    /* Test 6: Classroom example */
    bytes_to_state(plaintext, state);

    sub_bytes(state);

    print_state(state, "Class Example - After SubBytes");

    shift_rows(state);

    print_state(state, "Class Example - After ShiftRows");

    State expected_class_shift = {
        {0x63, 0x63, 0x63, 0x63},
        {0x63, 0x63, 0x63, 0x63},
        {0x63, 0x82, 0x63, 0x63},
        {0x82, 0x63, 0x63, 0x63}
    };

    for (int row = 0; row < 4; row++)
    {
        for (int col = 0; col < 4; col++)
        {
            assert(
                state[row][col] ==
                expected_class_shift[row][col]
            );
        }
    }

    printf("Class Example ShiftRows: PASS\n");

    /* Test 7: Standard MixColumns example */
    uint8_t mix_input[16] = {
        0xDB, 0x13, 0x53, 0x45,
        0xF2, 0x0A, 0x22, 0x5C,
        0x01, 0x01, 0x01, 0x01,
        0xC6, 0xC6, 0xC6, 0xC6
    };

    uint8_t mix_expected[16] = {
        0x8E, 0x4D, 0xA1, 0xBC,
        0x9F, 0xDC, 0x58, 0x9D,
        0x01, 0x01, 0x01, 0x01,
        0xC6, 0xC6, 0xC6, 0xC6
    };

    bytes_to_state(mix_input, state);

    print_state(state, "Before MixColumns");

    mix_columns(state);

    print_state(state, "After MixColumns");

    state_to_bytes(state, output);

    for (int i = 0; i < 16; i++)
    {
        assert(output[i] == mix_expected[i]);
    }

    printf("MixColumns: PASS\n");

    /* Test 8: Inverse MixColumns */
    inv_mix_columns(state);

    print_state(state, "After InvMixColumns");

    state_to_bytes(state, output);

    for (int i = 0; i < 16; i++)
    {
        assert(output[i] == mix_input[i]);
    }

    printf("InvMixColumns: PASS\n");

    /* Test 9: Classroom example */
    bytes_to_state(plaintext, state);

    sub_bytes(state);

    shift_rows(state);

    print_state(
        state,
        "Class Example - Before MixColumns"
    );

    mix_columns(state);

    print_state(
        state,
        "Class Example - After MixColumns"
    );

    State expected_class_mix = {
        {0x82, 0x82, 0x63, 0x63},
        {0x82, 0x5B, 0x63, 0x63},
        {0x5B, 0xBA, 0x63, 0x63},
        {0xBA, 0x82, 0x63, 0x63}
    };

    for (int row = 0; row < 4; row++)
    {
        for (int col = 0; col < 4; col++)
        {
            assert(
                state[row][col] ==
                expected_class_mix[row][col]
            );
        }
    }

    printf("Class Example MixColumns: PASS\n");

    /* Test 10: Reverse all transformations */
    inv_mix_columns(state);

    inv_shift_rows(state);

    inv_sub_bytes(state);

    print_state(state, "Recovered Initial State");

    state_to_bytes(state, output);

    for (int i = 0; i < 16; i++)
    {
        assert(output[i] == plaintext[i]);
    }

    printf("Combined Inverse Transformations: PASS\n");

    /* Test 11: Standard AddRoundKey */
    uint8_t ark_input[16] = {
        0x00, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB,
        0xCC, 0xDD, 0xEE, 0xFF
    };

    uint8_t ark_key[16] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F
    };

    uint8_t ark_expected[16] = {
        0x00, 0x10, 0x20, 0x30,
        0x40, 0x50, 0x60, 0x70,
        0x80, 0x90, 0xA0, 0xB0,
        0xC0, 0xD0, 0xE0, 0xF0
    };

    State round_key;

    bytes_to_state(ark_input, state);
    bytes_to_state(ark_key, round_key);

    print_state(state, "Before AddRoundKey");
    print_state(round_key, "Round Key");

    add_round_key(state, round_key);

    print_state(state, "After AddRoundKey");

    state_to_bytes(state, output);

    for (int i = 0; i < 16; i++)
    {
        assert(output[i] == ark_expected[i]);
    }

    printf("AddRoundKey: PASS\n");

    /* Test 12: Reverse AddRoundKey */
    add_round_key(state, round_key);

    print_state(state, "Recovered State");

    state_to_bytes(state, output);

    for (int i = 0; i < 16; i++)
    {
        assert(output[i] == ark_input[i]);
    }

    printf("Inverse AddRoundKey: PASS\n");

    /* Test 13: Classroom example - Round 0 */
    uint8_t zero_key[16] = {0};

    bytes_to_state(plaintext, state);
    bytes_to_state(zero_key, round_key);

    print_state(state, "Class Example - Initial State");
    print_state(round_key, "Class Example - Round Key 0");

    add_round_key(state, round_key);

    print_state(
        state,
        "Class Example - After AddRoundKey"
    );

    state_to_bytes(state, output);

    for (int i = 0; i < 16; i++)
    {
        assert(output[i] == plaintext[i]);
    }

    printf("Class Example AddRoundKey: PASS\n");

    printf("\nALL TRANSFORMATION TESTS PASSED\n");

    return 0;
}
