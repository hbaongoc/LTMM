#include "sbox.h"
#include "key_expansion.h"
#include <stdio.h>
#include <assert.h>
#include "aes.h"

void print_hex(
    const char *label,
    const uint8_t data[16]
)
{
    printf("%-12s: ", label);

    for (int i = 0; i < 16; i++)
    {
        printf("%02X", (unsigned int)data[i]);
    }

    printf("\n");
}

/* Check encryption and decryption against a known vector */
static void check_aes_vector(
    const char *name,
    const uint8_t plaintext[16],
    const uint8_t key[16],
    const uint8_t expected[16]
)
{
    uint8_t encrypted[16];
    uint8_t decrypted[16];

    printf("\n================================\n");
    printf("%s\n", name);
    printf("================================\n");

    aes_encrypt_block(
        plaintext, key, encrypted, 0
    );

    aes_decrypt_block(
        expected, key, decrypted, 0
    );

    print_hex("Plaintext", plaintext);
    print_hex("Key", key);
    print_hex("Expected", expected);
    print_hex("Encrypted", encrypted);
    print_hex("Decrypted", decrypted);

    for (int i = 0; i < 16; i++)
    {
        assert(encrypted[i] == expected[i]);
        assert(decrypted[i] == plaintext[i]);
    }

    printf("%s: PASS\n", name);
}
int main(void)
{
    uint8_t ciphertext[16];

    /* Test 1: Classroom test vector */
    uint8_t class_plaintext[16] = {
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x11, 0x11
    };

    uint8_t class_key[16] = {0};

    uint8_t class_expected[16] = {
        0x44, 0x27, 0x58, 0xDF,
        0x6D, 0xDA, 0x9E, 0xDB,
        0x6B, 0xF1, 0x46, 0x8A,
        0x17, 0xB9, 0x3F, 0xE5
    };

    printf("================================\n");
    printf("TEST 1: CLASSROOM TEST VECTOR\n");
    printf("================================\n");

    print_hex("Plaintext", class_plaintext);
    print_hex("Key", class_key);
    print_hex("Expected", class_expected);

    aes_encrypt_block(
        class_plaintext,
        class_key,
        ciphertext,
        1
    );

    printf("\nCLASSROOM TEST RESULT\n");

    print_hex("Expected", class_expected);
    print_hex("Actual", ciphertext);

    for (int i = 0; i < 16; i++)
    {
        assert(ciphertext[i] == class_expected[i]);
    }

    printf("Classroom Encryption: PASS\n");

    /* Test 2: Standard AES-128 test vector */
    uint8_t standard_plaintext[16] = {
        0x00, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB,
        0xCC, 0xDD, 0xEE, 0xFF
    };

    uint8_t standard_key[16] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F
    };

    uint8_t standard_expected[16] = {
        0x69, 0xC4, 0xE0, 0xD8,
        0x6A, 0x7B, 0x04, 0x30,
        0xD8, 0xCD, 0xB7, 0x80,
        0x70, 0xB4, 0xC5, 0x5A
    };

    printf("\n================================\n");
    printf("TEST 2: STANDARD AES-128 VECTOR\n");
    printf("================================\n");

    print_hex("Plaintext", standard_plaintext);
    print_hex("Key", standard_key);
    print_hex("Expected", standard_expected);

    aes_encrypt_block(
        standard_plaintext,
        standard_key,
        ciphertext,
        1
    );

    printf("\nSTANDARD TEST RESULT\n");

    print_hex("Expected", standard_expected);
    print_hex("Actual", ciphertext);

    for (int i = 0; i < 16; i++)
    {
        assert(
            ciphertext[i] == standard_expected[i]
        );
    }

    printf("Standard Encryption: PASS\n");


    printf("\nALL AES ENCRYPTION TESTS PASSED\n");

    uint8_t recovered[16];

    /* Test 3: Classroom decryption */
    printf("\n================================\n");
    printf("TEST 3: CLASSROOM DECRYPTION\n");
    printf("================================\n");

    print_hex("Ciphertext", class_expected);
    print_hex("Key", class_key);

    aes_decrypt_block(
        class_expected,
        class_key,
        recovered,
        1
    );

    printf("\nCLASSROOM DECRYPTION RESULT\n");

    print_hex("Expected", class_plaintext);
    print_hex("Actual", recovered);

    for (int i = 0; i < 16; i++)
    {
        assert(
            recovered[i] == class_plaintext[i]
        );
    }

    printf("Classroom Decryption: PASS\n");

    /* Test 4: Standard AES decryption */
    printf("\n================================\n");
    printf("TEST 4: STANDARD AES DECRYPTION\n");
    printf("================================\n");

    print_hex("Ciphertext", standard_expected);
    print_hex("Key", standard_key);

    aes_decrypt_block(
        standard_expected,
        standard_key,
        recovered,
        1
    );

    printf("\nSTANDARD DECRYPTION RESULT\n");

    print_hex("Expected", standard_plaintext);
    print_hex("Actual", recovered);

    for (int i = 0; i < 16; i++)
    {
        assert(
            recovered[i] == standard_plaintext[i]
        );
    }

    printf("Standard Decryption: PASS\n");

    /* Test 5: Encryption-decryption round trip */
    printf("\n================================\n");
    printf("TEST 5: ROUND TRIP TEST\n");
    printf("================================\n");

    uint8_t custom_plaintext[16] = {
        'H', 'e', 'l', 'l',
        'o', ' ', 'A', 'E',
        'S', '-', '1', '2',
        '8', '!', '!', '!'
    };

    aes_encrypt_block(
        custom_plaintext,
        standard_key,
        ciphertext,
        0
    );

    aes_decrypt_block(
        ciphertext,
        standard_key,
        recovered,
        0
    );

    print_hex("Original", custom_plaintext);
    print_hex("Ciphertext", ciphertext);
    print_hex("Recovered", recovered);

    for (int i = 0; i < 16; i++)
    {
        assert(
            recovered[i] == custom_plaintext[i]
        );
    }

    printf("\nOriginal Text:  ");

    for (int i = 0; i < 16; i++)
    {
        printf("%c", custom_plaintext[i]);
    }

    printf("\nRecovered Text: ");

    for (int i = 0; i < 16; i++)
    {
        printf("%c", recovered[i]);
    }

    printf("\nRound Trip Test: PASS\n");

    printf("\nALL AES DECRYPTION TESTS PASSED\n");

    printf("ALL AES BLOCK TESTS PASSED\n");

    /* Test 6: All-zero plaintext and key */
    uint8_t zero_plaintext[16] = {0};
    uint8_t zero_key[16] = {0};

    uint8_t zero_expected[16] = {
        0x66, 0xE9, 0x4B, 0xD4,
        0xEF, 0x8A, 0x2C, 0x3B,
        0x88, 0x4C, 0xFA, 0x59,
        0xCA, 0x34, 0x2B, 0x2E
    };

    check_aes_vector(
        "TEST 6: ALL ZERO VECTOR",
        zero_plaintext,
        zero_key,
        zero_expected
    );

    /* Test 7: All-FF plaintext and key */
    uint8_t ff_plaintext[16];
    uint8_t ff_key[16];

    for (int i = 0; i < 16; i++)
    {
        ff_plaintext[i] = 0xFF;
        ff_key[i] = 0xFF;
    }

    uint8_t ff_expected[16] = {
        0xBC, 0xBF, 0x21, 0x7C,
        0xB2, 0x80, 0xCF, 0x30,
        0xB2, 0x51, 0x70, 0x52,
        0x19, 0x3A, 0xB9, 0x79
    };

    check_aes_vector(
        "TEST 7: ALL FF VECTOR",
        ff_plaintext,
        ff_key,
        ff_expected
    );

    /* Test 8: NIST SP 800-38A */
    uint8_t nist_plaintext[16] = {
        0x6B, 0xC1, 0xBE, 0xE2,
        0x2E, 0x40, 0x9F, 0x96,
        0xE9, 0x3D, 0x7E, 0x11,
        0x73, 0x93, 0x17, 0x2A
    };

    uint8_t nist_key[16] = {
        0x2B, 0x7E, 0x15, 0x16,
        0x28, 0xAE, 0xD2, 0xA6,
        0xAB, 0xF7, 0x15, 0x88,
        0x09, 0xCF, 0x4F, 0x3C
    };

    uint8_t nist_expected[16] = {
        0x3A, 0xD7, 0x7B, 0xB4,
        0x0D, 0x7A, 0x36, 0x60,
        0xA8, 0x9E, 0xCA, 0xF3,
        0x24, 0x66, 0xEF, 0x97
    };

    check_aes_vector(
        "TEST 8: NIST SP 800-38A",
        nist_plaintext,
        nist_key,
        nist_expected
    );

    /* Test 9: Intermediate state verification */
    printf("\n================================\n");
    printf("TEST 9: INTERMEDIATE STATE TEST\n");
    printf("================================\n");

    uint8_t verify_expanded_key[176];
    uint8_t verify_output[16];

    State verify_state;
    State verify_round_key;

    const uint8_t expected_states[5][16] = {
        /* Round 0: AddRoundKey */
        {
            0x00, 0x10, 0x20, 0x30,
            0x40, 0x50, 0x60, 0x70,
            0x80, 0x90, 0xA0, 0xB0,
            0xC0, 0xD0, 0xE0, 0xF0
        },

        /* Round 1: SubBytes */
        {
            0x63, 0xCA, 0xB7, 0x04,
            0x09, 0x53, 0xD0, 0x51,
            0xCD, 0x60, 0xE0, 0xE7,
            0xBA, 0x70, 0xE1, 0x8C
        },

        /* Round 1: ShiftRows */
        {
            0x63, 0x53, 0xE0, 0x8C,
            0x09, 0x60, 0xE1, 0x04,
            0xCD, 0x70, 0xB7, 0x51,
            0xBA, 0xCA, 0xD0, 0xE7
        },

        /* Round 1: MixColumns */
        {
            0x5F, 0x72, 0x64, 0x15,
            0x57, 0xF5, 0xBC, 0x92,
            0xF7, 0xBE, 0x3B, 0x29,
            0x1D, 0xB9, 0xF9, 0x1A
        },

        /* Round 1: AddRoundKey */
        {
            0x89, 0xD8, 0x10, 0xE8,
            0x85, 0x5A, 0xCE, 0x68,
            0x2D, 0x18, 0x43, 0xD8,
            0xCB, 0x12, 0x8F, 0xE4
        }
    };

    const char *stage_names[5] = {
        "Round 0 - AddRoundKey",
        "Round 1 - SubBytes",
        "Round 1 - ShiftRows",
        "Round 1 - MixColumns",
        "Round 1 - AddRoundKey"
    };

    init_sbox();

    key_expansion(
        standard_key,
        verify_expanded_key
    );

    bytes_to_state(
        standard_plaintext,
        verify_state
    );

    for (int stage = 0; stage < 5; stage++)
    {
        switch (stage)
        {
            case 0:
                get_round_key(
                    verify_expanded_key,
                    0,
                    verify_round_key
                );

                add_round_key(
                    verify_state,
                    verify_round_key
                );
                break;

            case 1:
                sub_bytes(verify_state);
                break;

            case 2:
                shift_rows(verify_state);
                break;

            case 3:
                mix_columns(verify_state);
                break;

            case 4:
                get_round_key(
                    verify_expanded_key,
                    1,
                    verify_round_key
                );

                add_round_key(
                    verify_state,
                    verify_round_key
                );
                break;
        }

        print_state(
            verify_state,
            stage_names[stage]
        );

        state_to_bytes(
            verify_state,
            verify_output
        );

        print_hex(
            "Expected",
            expected_states[stage]
        );

        print_hex(
            "Actual",
            verify_output
        );

        for (int i = 0; i < 16; i++)
        {
            assert(
                verify_output[i] ==
                expected_states[stage][i]
            );
        }

        printf("%s: PASS\n\n", stage_names[stage]);
    }

    printf("Intermediate State Test: PASS\n");

    /* Test 10: Multiple round-trip tests */
    printf("\n================================\n");
    printf("TEST 10: 256 ROUND TRIP TESTS\n");
    printf("================================\n");

    uint8_t test_plaintext[16];
    uint8_t test_key[16];
    uint8_t test_ciphertext[16];
    uint8_t test_recovered[16];

    int passed = 0;

    for (int test = 0; test < 256; test++)
    {
        /* Generate different plaintexts and keys */
        for (int i = 0; i < 16; i++)
        {
            test_plaintext[i] =
                (uint8_t)(test + i * 17);

            test_key[i] =
                (uint8_t)(test * 7 + i * 13);
        }

        aes_encrypt_block(
            test_plaintext,
            test_key,
            test_ciphertext,
            0
        );

        aes_decrypt_block(
            test_ciphertext,
            test_key,
            test_recovered,
            0
        );

        for (int i = 0; i < 16; i++)
        {
            assert(
                test_recovered[i] ==
                test_plaintext[i]
            );
        }

        passed++;
    }

    printf("Total test cases: 256\n");
    printf("Passed: %d\n", passed);
    printf("Failed: %d\n", 256 - passed);

    printf("Multiple Round Trip Test: PASS\n");

    printf("\n================================\n");
    printf("ALL AES-128 TESTS PASSED\n");
    printf("================================\n");
    return 0;
}
