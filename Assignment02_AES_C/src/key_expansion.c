
#include <stdio.h>
#include "gf.h"
#include "sbox.h"
#include "key_expansion.h"

/* Rotate a 4-byte word */
void rot_word(uint8_t word[4])
{
    uint8_t temp = word[0];

    word[0] = word[1];
    word[1] = word[2];
    word[2] = word[3];
    word[3] = temp;
}

/* Substitute each byte using AES S-box */
void sub_word(uint8_t word[4])
{
    for (int i = 0; i < 4; i++)
    {
        word[i] = S_BOX[word[i]];
    }
}

/* Generate round constant */
uint8_t get_rcon(unsigned int round)
{
    if (round == 0 || round > AES_ROUNDS)
    {
        return 0;
    }

    uint8_t rcon = 0x01;

    for (unsigned int i = 1; i < round; i++)
    {
        rcon = gf_xtime(rcon);
    }

    return rcon;
}

/* AES-128 Key Expansion */
void key_expansion(
    const uint8_t key[16],
    uint8_t expanded_key[176]
)
{
    uint8_t temp[4];

    /* Copy original key */
    for (int i = 0; i < 16; i++)
    {
        expanded_key[i] = key[i];
    }

    /* Generate W4 to W43 */
    for (int word = 4; word < 44; word++)
    {
        /* Copy previous word */
        for (int i = 0; i < 4; i++)
        {
            temp[i] =
                expanded_key[4 * (word - 1) + i];
        }

        /* Key schedule core */
        if (word % 4 == 0)
        {
            rot_word(temp);

            sub_word(temp);

            temp[0] ^= get_rcon(word / 4);
        }

        /* Generate new word */
        for (int i = 0; i < 4; i++)
        {
            expanded_key[4 * word + i] =
                expanded_key[4 * (word - 4) + i]
                ^ temp[i];
        }
    }
}

/* Extract a round key as a state matrix */
/* Valid round index: 0 to 10 */
void get_round_key(
    const uint8_t expanded_key[176],
    unsigned int round,
    State round_key
)
{
    bytes_to_state(
        &expanded_key[16 * round],
        round_key
    );
}

/* Print all AES-128 round keys */
void print_round_keys(
    const uint8_t expanded_key[176]
)
{
    for (int round = 0; round <= AES_ROUNDS; round++)
    {
        printf("Round Key %2d: ", round);

        for (int i = 0; i < 16; i++)
        {
            printf(
                "%02X",
                (unsigned int)
                expanded_key[16 * round + i]
            );
        }

        printf("\n");
    }
}
