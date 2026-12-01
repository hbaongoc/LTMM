
#include <stdio.h>
#include <assert.h>
#include "gf.h"
#include "sbox.h"
#include "key_expansion.h"

int main(void)
{
    init_sbox();

    printf("================================\n");
    printf("AES-128 KEY EXPANSION TEST\n");
    printf("================================\n");

    /* Test 1: RotWord */
    uint8_t word[4] = {
        0x09, 0xCF, 0x4F, 0x3C
    };

    rot_word(word);

    assert(word[0] == 0xCF);
    assert(word[1] == 0x4F);
    assert(word[2] == 0x3C);
    assert(word[3] == 0x09);

    printf("RotWord: PASS\n");

    /* Test 2: SubWord */
    sub_word(word);

    assert(word[0] == 0x8A);
    assert(word[1] == 0x84);
    assert(word[2] == 0xEB);
    assert(word[3] == 0x01);

    printf("SubWord: PASS\n");

    /* Test 3: Rcon */
    uint8_t expected_rcon[10] = {
        0x01, 0x02, 0x04, 0x08,
        0x10, 0x20, 0x40, 0x80,
        0x1B, 0x36
    };

    printf("\nRound Constants:\n");

    for (unsigned int i = 1; i <= 10; i++)
    {
        uint8_t rcon = get_rcon(i);

        printf("Rcon[%2u] = %02X000000\n",
               i, (unsigned int)rcon);

        assert(rcon == expected_rcon[i - 1]);
    }

    printf("Rcon: PASS\n");

    /* Test 4: Classroom zero key */
    uint8_t zero_key[16] = {0};

    uint8_t expanded_key[176];

    uint8_t expected_class_round1[16] = {
        0x62, 0x63, 0x63, 0x63,
        0x62, 0x63, 0x63, 0x63,
        0x62, 0x63, 0x63, 0x63,
        0x62, 0x63, 0x63, 0x63
    };

    key_expansion(zero_key, expanded_key);

    printf("\nCLASSROOM KEY EXPANSION\n");

    print_round_keys(expanded_key);

    for (int i = 0; i < 16; i++)
    {
        assert(expanded_key[i] == zero_key[i]);

        assert(
            expanded_key[16 + i] ==
            expected_class_round1[i]
        );
    }

    printf("Classroom Round Key 0 and 1: PASS\n");

    /* Test 5: Standard AES-128 key */
    uint8_t standard_key[16] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F
    };

    uint8_t expected_round1[16] = {
        0xD6, 0xAA, 0x74, 0xFD,
        0xD2, 0xAF, 0x72, 0xFA,
        0xDA, 0xA6, 0x78, 0xF1,
        0xD6, 0xAB, 0x76, 0xFE
    };

    uint8_t expected_round10[16] = {
        0x13, 0x11, 0x1D, 0x7F,
        0xE3, 0x94, 0x4A, 0x17,
        0xF3, 0x07, 0xA7, 0x8B,
        0x4D, 0x2B, 0x30, 0xC5
    };

    key_expansion(standard_key, expanded_key);

    printf("\nSTANDARD AES-128 KEY EXPANSION\n");

    print_round_keys(expanded_key);

    for (int i = 0; i < 16; i++)
    {
        assert(expanded_key[i] == standard_key[i]);

        assert(
            expanded_key[16 + i] ==
            expected_round1[i]
        );

        assert(
            expanded_key[160 + i] ==
            expected_round10[i]
        );
    }

    printf("Standard Round Key 0, 1 and 10: PASS\n");

    /* Test 6: Round key extraction */
    State round_key;

    get_round_key(expanded_key, 10, round_key);

    print_state(round_key, "Round Key 10 Matrix");

    for (int row = 0; row < 4; row++)
    {
        for (int col = 0; col < 4; col++)
        {
            assert(
                round_key[row][col] ==
                expected_round10[4 * col + row]
            );
        }
    }

    printf("Round Key Extraction: PASS\n");

    printf("\nALL KEY EXPANSION TESTS PASSED\n");

    return 0;
}
