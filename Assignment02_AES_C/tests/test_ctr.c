
#include <stdio.h>
#include <assert.h>
#include "aes.h"
#include "ctr.h"

static void print_hex(
    const char *label,
    const uint8_t *data,
    size_t len
)
{
    printf("%s: ", label);

    for (size_t i = 0; i < len; i++)
    {
        printf("%02X", (unsigned int)data[i]);
    }

    printf("\n");
}

int main(void)
{
    uint8_t key[16] = {
        0x2B, 0x7E, 0x15, 0x16,
        0x28, 0xAE, 0xD2, 0xA6,
        0xAB, 0xF7, 0x15, 0x88,
        0x09, 0xCF, 0x4F, 0x3C
    };

    uint8_t initial_counter[16] = {
        0xF0, 0xF1, 0xF2, 0xF3,
        0xF4, 0xF5, 0xF6, 0xF7,
        0xF8, 0xF9, 0xFA, 0xFB,
        0xFC, 0xFD, 0xFE, 0xFF
    };

    uint8_t nist_plaintext[64] = {
        0x6B, 0xC1, 0xBE, 0xE2,
        0x2E, 0x40, 0x9F, 0x96,
        0xE9, 0x3D, 0x7E, 0x11,
        0x73, 0x93, 0x17, 0x2A,

        0xAE, 0x2D, 0x8A, 0x57,
        0x1E, 0x03, 0xAC, 0x9C,
        0x9E, 0xB7, 0x6F, 0xAC,
        0x45, 0xAF, 0x8E, 0x51,

        0x30, 0xC8, 0x1C, 0x46,
        0xA3, 0x5C, 0xE4, 0x11,
        0xE5, 0xFB, 0xC1, 0x19,
        0x1A, 0x0A, 0x52, 0xEF,

        0xF6, 0x9F, 0x24, 0x45,
        0xDF, 0x4F, 0x9B, 0x17,
        0xAD, 0x2B, 0x41, 0x7B,
        0xE6, 0x6C, 0x37, 0x10
    };

    uint8_t nist_expected[64] = {
        0x87, 0x4D, 0x61, 0x91,
        0xB6, 0x20, 0xE3, 0x26,
        0x1B, 0xEF, 0x68, 0x64,
        0x99, 0x0D, 0xB6, 0xCE,

        0x98, 0x06, 0xF6, 0x6B,
        0x79, 0x70, 0xFD, 0xFF,
        0x86, 0x17, 0x18, 0x7B,
        0xB9, 0xFF, 0xFD, 0xFF,

        0x5A, 0xE4, 0xDF, 0x3E,
        0xDB, 0xD5, 0xD3, 0x5E,
        0x5B, 0x4F, 0x09, 0x02,
        0x0D, 0xB0, 0x3E, 0xAB,

        0x1E, 0x03, 0x1D, 0xDA,
        0x2F, 0xBE, 0x03, 0xD1,
        0x79, 0x21, 0x70, 0xA0,
        0xF3, 0x00, 0x9C, 0xEE
    };

    uint8_t ciphertext[256];
    uint8_t recovered[256];

    size_t ciphertext_len = 0;
    size_t recovered_len = 0;

    /* TEST 1: Counter increment */
    printf("================================\n");
    printf("TEST 1: COUNTER INCREMENT\n");
    printf("================================\n");

    uint8_t counter[16];

    for (int i = 0; i < 16; i++)
    {
        counter[i] = initial_counter[i];
    }

    print_hex("Before", counter, 16);

    assert(increment_counter(counter) == 1);

    print_hex("After", counter, 16);

    assert(counter[14] == 0xFF);
    assert(counter[15] == 0x00);

    for (int i = 0; i < 14; i++)
    {
        assert(counter[i] == initial_counter[i]);
    }

    printf("Counter Increment: PASS\n");

    /* TEST 2: Keystream verification */
    printf("\n================================\n");
    printf("TEST 2: KEYSTREAM VERIFICATION\n");
    printf("================================\n");

    uint8_t expected_keystream[16] = {
        0xEC, 0x8C, 0xDF, 0x73,
        0x98, 0x60, 0x7C, 0xB0,
        0xF2, 0xD2, 0x16, 0x75,
        0xEA, 0x9E, 0xA1, 0xE4
    };

    uint8_t keystream[16];

    aes_encrypt_block(
        initial_counter,
        key,
        keystream,
        0
    );

    print_hex(
        "Expected",
        expected_keystream,
        16
    );

    print_hex("Actual", keystream, 16);

    for (int i = 0; i < 16; i++)
    {
        assert(
            keystream[i] == expected_keystream[i]
        );
    }

    printf("Keystream Verification: PASS\n");

    /* TEST 3: NIST CTR encryption */
    printf("\n================================\n");
    printf("TEST 3: NIST CTR ENCRYPTION\n");
    printf("================================\n");

    assert(aes_ctr_encrypt(
        nist_plaintext,
        sizeof(nist_plaintext),
        key,
        initial_counter,
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_len,
        1
    ) == 1);

    assert(ciphertext_len == 64);

    for (int i = 0; i < 64; i++)
    {
        assert(
            ciphertext[i] == nist_expected[i]
        );
    }

    print_hex("Expected", nist_expected, 64);
    print_hex("Actual", ciphertext, 64);

    printf("NIST CTR Encryption: PASS\n");

    /* TEST 4: Independent CTR decryption */
    printf("\n================================\n");
    printf("TEST 4: NIST CTR DECRYPTION\n");
    printf("================================\n");

    assert(aes_ctr_decrypt(
        nist_expected,
        sizeof(nist_expected),
        key,
        initial_counter,
        recovered,
        sizeof(recovered),
        &recovered_len,
        1
    ) == 1);

    assert(recovered_len == 64);

    for (int i = 0; i < 64; i++)
    {
        assert(
            recovered[i] == nist_plaintext[i]
        );
    }

    printf("NIST CTR Decryption: PASS\n");

    /* TEST 5: Arbitrary-length text */
    printf("\n================================\n");
    printf("TEST 5: ARBITRARY TEXT\n");
    printf("================================\n");

    const uint8_t message[] =
        "Hello AES-128 CTR Mode! "
        "Ly thuyet mat ma.";

    size_t message_len = sizeof(message) - 1;

    assert(aes_ctr_encrypt(
        message,
        message_len,
        key,
        initial_counter,
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_len,
        0
    ) == 1);

    assert(ciphertext_len == message_len);

    assert(aes_ctr_decrypt(
        ciphertext,
        ciphertext_len,
        key,
        initial_counter,
        recovered,
        sizeof(recovered),
        &recovered_len,
        0
    ) == 1);

    assert(recovered_len == message_len);

    for (size_t i = 0; i < message_len; i++)
    {
        assert(recovered[i] == message[i]);
    }

    printf("Original text: %s\n",
           (const char *)message);

    printf("Original length: %zu\n",
           message_len);

    printf("Ciphertext length: %zu\n",
           ciphertext_len);

    print_hex(
        "Ciphertext",
        ciphertext,
        ciphertext_len
    );

    printf("Recovered text: ");

    for (size_t i = 0; i < recovered_len; i++)
    {
        printf("%c", recovered[i]);
    }

    printf("\nArbitrary Text Test: PASS\n");

    /* TEST 6: Different input lengths */
    printf("\n================================\n");
    printf("TEST 6: DIFFERENT INPUT LENGTHS\n");
    printf("================================\n");

    size_t lengths[] = {
        0, 1, 5, 15, 16, 17,
        31, 32, 33, 64, 100, 200
    };

    uint8_t input[200];

    for (int i = 0; i < 200; i++)
    {
        input[i] = (uint8_t)i;
    }

    size_t count =
        sizeof(lengths) / sizeof(lengths[0]);

    for (size_t test = 0; test < count; test++)
    {
        size_t len = lengths[test];

        assert(aes_ctr_encrypt(
            input,
            len,
            key,
            initial_counter,
            ciphertext,
            sizeof(ciphertext),
            &ciphertext_len,
            0
        ) == 1);

        assert(ciphertext_len == len);

        assert(aes_ctr_decrypt(
            ciphertext,
            ciphertext_len,
            key,
            initial_counter,
            recovered,
            sizeof(recovered),
            &recovered_len,
            0
        ) == 1);

        assert(recovered_len == len);

        for (size_t i = 0; i < len; i++)
        {
            assert(recovered[i] == input[i]);
        }

        printf(
            "Input: %3zu | Ciphertext: %3zu "
            "| Recovered: %3zu | PASS\n",
            len,
            ciphertext_len,
            recovered_len
        );
    }

    /* TEST 7: Partial-block known vector */
    printf("\n================================\n");
    printf("TEST 7: PARTIAL BLOCK\n");
    printf("================================\n");

    assert(aes_ctr_encrypt(
        nist_plaintext,
        21,
        key,
        initial_counter,
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_len,
        0
    ) == 1);

    assert(ciphertext_len == 21);

    for (int i = 0; i < 21; i++)
    {
        assert(
            ciphertext[i] == nist_expected[i]
        );
    }

    printf("Partial Block Test: PASS\n");

    /* TEST 8: Invalid output capacity */
    printf("\n================================\n");
    printf("TEST 8: INVALID CAPACITY\n");
    printf("================================\n");

    assert(aes_ctr_encrypt(
        input,
        16,
        key,
        initial_counter,
        ciphertext,
        8,
        &ciphertext_len,
        0
    ) == 0);

    assert(ciphertext_len == 0);

    printf("Insufficient Capacity: PASS\n");

    /* TEST 9: Counter overflow */
    printf("\n================================\n");
    printf("TEST 9: COUNTER OVERFLOW\n");
    printf("================================\n");

    uint8_t max_counter[16];

    for (int i = 0; i < 16; i++)
    {
        max_counter[i] = 0xFF;
    }

    /* One block is still valid */
    assert(aes_ctr_encrypt(
        input,
        16,
        key,
        max_counter,
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_len,
        0
    ) == 1);

    printf("Last Valid Counter: PASS\n");

    /* Two blocks would cause overflow */
    assert(aes_ctr_encrypt(
        input,
        17,
        key,
        max_counter,
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_len,
        0
    ) == 0);

    assert(ciphertext_len == 0);

    printf("Counter Overflow Detection: PASS\n");

    assert(increment_counter(max_counter) == 0);

    for (int i = 0; i < 16; i++)
    {
        assert(max_counter[i] == 0);
    }

    printf("Counter Wrap Detection: PASS\n");

    printf("\n================================\n");
    printf("ALL AES-CTR TESTS PASSED\n");
    printf("================================\n");

    return 0;
}
