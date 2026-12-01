
#include <stdio.h>
#include "aes.h"
#include "sbox.h"

/* AES-128 block encryption */
void aes_encrypt_block(
    const uint8_t plaintext[16],
    const uint8_t key[16],
    uint8_t ciphertext[16],
    int trace
)
{
    State state;
    State round_key;

    uint8_t expanded_key[176];

    /* Initialize S-box and inverse S-box */
    init_sbox();

    /* Generate all 11 round keys */
    key_expansion(key, expanded_key);

    /* Convert plaintext into state matrix */
    bytes_to_state(plaintext, state);

    if (trace)
    {
        printf("\n================================\n");
        printf("AES-128 ENCRYPTION\n");
        printf("================================\n");

        print_state(state, "Initial State");

        printf("\nKEY EXPANSION\n");
        print_round_keys(expanded_key);
    }

    /* Round 0 */
    get_round_key(expanded_key, 0, round_key);

    add_round_key(state, round_key);

    if (trace)
    {
        printf("\n========== ROUND 0 ==========\n");

        print_state(round_key, "Round Key");

        print_state(state, "After AddRoundKey");
    }

    /* Round 1 to Round 9 */
    for (int round = 1; round < AES_ROUNDS; round++)
    {
        if (trace)
        {
            printf(
                "\n========== ROUND %d ==========\n",
                round
            );
        }

        /* SubBytes */
        sub_bytes(state);

        if (trace)
        {
            print_state(state, "After SubBytes");
        }

        /* ShiftRows */
        shift_rows(state);

        if (trace)
        {
            print_state(state, "After ShiftRows");
        }

        /* MixColumns */
        mix_columns(state);

        if (trace)
        {
            print_state(state, "After MixColumns");
        }

        /* AddRoundKey */
        get_round_key(
            expanded_key,
            round,
            round_key
        );

        add_round_key(state, round_key);

        if (trace)
        {
            print_state(round_key, "Round Key");

            print_state(state, "After AddRoundKey");
        }
    }

    /* Final round: Round 10 */
    if (trace)
    {
        printf("\n========== ROUND 10 ==========\n");
    }

    sub_bytes(state);

    if (trace)
    {
        print_state(state, "After SubBytes");
    }

    shift_rows(state);

    if (trace)
    {
        print_state(state, "After ShiftRows");
    }

    /* No MixColumns in the final round */

    get_round_key(
        expanded_key,
        AES_ROUNDS,
        round_key
    );

    add_round_key(state, round_key);

    if (trace)
    {
        print_state(round_key, "Round Key");

        print_state(state, "After AddRoundKey");

        print_state(state, "Final Ciphertext State");
    }

    /* Convert final state into ciphertext */
    state_to_bytes(state, ciphertext);

    if (trace)
    {
        printf("\nCiphertext: ");

        for (int i = 0; i < 16; i++)
        {
            printf(
                "%02X",
                (unsigned int)ciphertext[i]
            );
        }

        printf("\n");
    }
}

/* AES-128 block decryption */
void aes_decrypt_block(
    const uint8_t ciphertext[16],
    const uint8_t key[16],
    uint8_t plaintext[16],
    int trace
)
{
    State state;
    State round_key;

    uint8_t expanded_key[176];

    /* Initialize S-box and inverse S-box */
    init_sbox();

    /* Generate all 11 round keys */
    key_expansion(key, expanded_key);

    /* Convert ciphertext into state matrix */
    bytes_to_state(ciphertext, state);

    if (trace)
    {
        printf("\n================================\n");
        printf("AES-128 DECRYPTION\n");
        printf("================================\n");

        print_state(state, "Initial Ciphertext State");

        printf("\nKEY EXPANSION\n");
        print_round_keys(expanded_key);
    }

    /* Initial round: Round Key 10 */
    get_round_key(
        expanded_key,
        AES_ROUNDS,
        round_key
    );

    add_round_key(state, round_key);

    if (trace)
    {
        printf("\n========== ROUND 10 ==========\n");

        print_state(round_key, "Round Key");

        print_state(state, "After AddRoundKey");
    }

    /* Round 9 down to Round 1 */
    for (int round = AES_ROUNDS - 1;
         round >= 1;
         round--)
    {
        if (trace)
        {
            printf(
                "\n========== ROUND %d ==========\n",
                round
            );
        }

        /* Inverse ShiftRows */
        inv_shift_rows(state);

        if (trace)
        {
            print_state(state, "After InvShiftRows");
        }

        /* Inverse SubBytes */
        inv_sub_bytes(state);

        if (trace)
        {
            print_state(state, "After InvSubBytes");
        }

        /* AddRoundKey */
        get_round_key(
            expanded_key,
            round,
            round_key
        );

        add_round_key(state, round_key);

        if (trace)
        {
            print_state(round_key, "Round Key");

            print_state(state, "After AddRoundKey");
        }

        /* Inverse MixColumns */
        inv_mix_columns(state);

        if (trace)
        {
            print_state(state, "After InvMixColumns");
        }
    }

    /* Final round: Round 0 */
    if (trace)
    {
        printf("\n========== ROUND 0 ==========\n");
    }

    inv_shift_rows(state);

    if (trace)
    {
        print_state(state, "After InvShiftRows");
    }

    inv_sub_bytes(state);

    if (trace)
    {
        print_state(state, "After InvSubBytes");
    }

    get_round_key(expanded_key, 0, round_key);

    add_round_key(state, round_key);

    if (trace)
    {
        print_state(round_key, "Round Key");

        print_state(state, "After AddRoundKey");

        print_state(state, "Recovered Plaintext State");
    }

    /* Convert final state into plaintext */
    state_to_bytes(state, plaintext);

    if (trace)
    {
        printf("\nRecovered Plaintext: ");

        for (int i = 0; i < 16; i++)
        {
            printf(
                "%02X",
                (unsigned int)plaintext[i]
            );
        }

        printf("\n");
    }
}
