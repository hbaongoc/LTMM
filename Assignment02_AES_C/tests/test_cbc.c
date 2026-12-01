
#include <stdio.h>
#include <assert.h>
#include "cbc.h"
#include "padding.h"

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

    uint8_t iv[16] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F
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
        0x76, 0x49, 0xAB, 0xAC,
        0x81, 0x19, 0xB2, 0x46,
        0xCE, 0xE9, 0x8E, 0x9B,
        0x12, 0xE9, 0x19, 0x7D,

        0x50, 0x86, 0xCB, 0x9B,
        0x50, 0x72, 0x19, 0xEE,
        0x95, 0xDB, 0x11, 0x3A,
        0x91, 0x76, 0x78, 0xB2,

        0x73, 0xBE, 0xD6, 0xB8,
        0xE3, 0xC1, 0x74, 0x3B,
        0x71, 0x16, 0xE6, 0x9E,
        0x22, 0x22, 0x95, 0x16,

        0x3F, 0xF1, 0xCA, 0xA1,
        0x68, 0x1F, 0xAC, 0x09,
        0x12, 0x0E, 0xCA, 0x30,
        0x75, 0x86, 0xE1, 0xA7
    };

    uint8_t ciphertext[256];
    uint8_t recovered[256];

    size_t ciphertext_len = 0;
    size_t recovered_len = 0;

    /* TEST 1: NIST CBC encryption */
    printf("================================\n");
    printf("TEST 1: NIST CBC ENCRYPTION\n");
    printf("================================\n");

    assert(aes_cbc_encrypt(
        nist_plaintext,
        sizeof(nist_plaintext),
        key,
        iv,
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_len,
        1
    ) == 1);

    assert(ciphertext_len == 80);

    /* Compare the first four blocks */
    for (int i = 0; i < 64; i++)
    {
        assert(
            ciphertext[i] == nist_expected[i]
        );
    }

    print_hex(
        "Expected first 64 bytes",
        nist_expected,
        64
    );

    print_hex(
        "Actual first 64 bytes",
        ciphertext,
        64
    );

    printf("NIST CBC Encryption: PASS\n");

    /* TEST 2: CBC decryption */
    printf("\n================================\n");
    printf("TEST 2: CBC DECRYPTION\n");
    printf("================================\n");

    assert(aes_cbc_decrypt(
        ciphertext,
        ciphertext_len,
        key,
        iv,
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

    printf("CBC Decryption: PASS\n");

    /* TEST 3: Arbitrary-length text */
    printf("\n================================\n");
    printf("TEST 3: ARBITRARY TEXT\n");
    printf("================================\n");

    const uint8_t message[] =
        "Hello AES-128 CBC Mode! "
        "Ly thuyet mat ma.";

    size_t message_len = sizeof(message) - 1;

    assert(aes_cbc_encrypt(
        message,
        message_len,
        key,
        iv,
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_len,
        0
    ) == 1);

    assert(aes_cbc_decrypt(
        ciphertext,
        ciphertext_len,
        key,
        iv,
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

    printf("Original text: %s\n", message);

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

    /* TEST 4: Different input lengths */
    printf("\n================================\n");
    printf("TEST 4: DIFFERENT INPUT LENGTHS\n");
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

        assert(aes_cbc_encrypt(
            input,
            len,
            key,
            iv,
            ciphertext,
            sizeof(ciphertext),
            &ciphertext_len,
            0
        ) == 1);

        assert(
            ciphertext_len ==
            pkcs7_padded_length(len)
        );

        assert(aes_cbc_decrypt(
            ciphertext,
            ciphertext_len,
            key,
            iv,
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

    /* TEST 5: Invalid input */
    printf("\n================================\n");
    printf("TEST 5: INVALID INPUT\n");
    printf("================================\n");

    assert(aes_cbc_decrypt(
        ciphertext,
        15,
        key,
        iv,
        recovered,
        sizeof(recovered),
        &recovered_len,
        0
    ) == 0);

    printf("Invalid ciphertext length: PASS\n");

    assert(aes_cbc_encrypt(
        input,
        16,
        key,
        iv,
        ciphertext,
        16,
        &ciphertext_len,
        0
    ) == 0);

    printf("Insufficient capacity: PASS\n");

    /* TEST 6: Invalid padding */
    printf("\n================================\n");
    printf("TEST 6: INVALID PADDING\n");
    printf("================================\n");

    assert(aes_cbc_encrypt(
        input,
        16,
        key,
        iv,
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_len,
        0
    ) == 1);

    /* Change final padding byte from 10 to 00
       by modifying the previous ciphertext block */
    ciphertext[15] ^= 0x10;

    assert(aes_cbc_decrypt(
        ciphertext,
        ciphertext_len,
        key,
        iv,
        recovered,
        sizeof(recovered),
        &recovered_len,
        0
    ) == 0);

    assert(recovered_len == 0);

    printf("Invalid Padding Detection: PASS\n");

    printf("\n================================\n");
    printf("ALL AES-CBC TESTS PASSED\n");
    printf("================================\n");

    return 0;
}
