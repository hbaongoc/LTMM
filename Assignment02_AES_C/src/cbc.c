
#include <stdio.h>
#include "aes.h"
#include "padding.h"
#include "cbc.h"

/* Print data in hexadecimal */
static void print_hex(
    const char *label,
    const uint8_t *data,
    size_t len
)
{
    printf("%-20s: ", label);

    for (size_t i = 0; i < len; i++)
    {
        printf("%02X", (unsigned int)data[i]);
    }

    printf("\n");
}

/* AES-128 CBC Encryption */
int aes_cbc_encrypt(
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t key[16],
    const uint8_t iv[16],
    uint8_t *ciphertext,
    size_t ciphertext_capacity,
    size_t *ciphertext_len,
    int trace
)
{
    if (key == NULL ||
        iv == NULL ||
        ciphertext == NULL ||
        ciphertext_len == NULL)
    {
        return 0;
    }

    *ciphertext_len = 0;

    size_t padded_len = 0;

    uint8_t previous[16];
    uint8_t xor_block[16];

    /* Initialize chaining value */
    for (int i = 0; i < 16; i++)
    {
        previous[i] = iv[i];
    }

    /* Apply PKCS#7 padding */
    if (!pkcs7_pad(
        plaintext,
        plaintext_len,
        ciphertext,
        ciphertext_capacity,
        &padded_len))
    {
        return 0;
    }

    if (trace)
    {
        printf("\n================================\n");
        printf("AES-128 CBC ENCRYPTION\n");
        printf("================================\n");

        print_hex("Key", key, 16);
        print_hex("IV", iv, 16);

        printf("Original length: %zu\n",
               plaintext_len);

        printf("Padded length: %zu\n",
               padded_len);

        print_hex(
            "Padded plaintext",
            ciphertext,
            padded_len
        );
    }

    /* Process each 16-byte block */
    for (size_t offset = 0;
         offset < padded_len;
         offset += 16)
    {
        if (trace)
        {
            printf(
                "\n========== BLOCK %zu ==========\n",
                offset / 16 + 1
            );

            print_hex(
                "Plaintext block",
                ciphertext + offset,
                16
            );

            print_hex(
                "Chaining value",
                previous,
                16
            );
        }

        /* XOR plaintext with previous ciphertext */
        for (int i = 0; i < 16; i++)
        {
            xor_block[i] =
                ciphertext[offset + i]
                ^ previous[i];
        }

        if (trace)
        {
            print_hex(
                "After XOR",
                xor_block,
                16
            );
        }

        /* Encrypt the current block */
        aes_encrypt_block(
            xor_block,
            key,
            ciphertext + offset,
            trace
        );

        /* Update chaining value */
        for (int i = 0; i < 16; i++)
        {
            previous[i] =
                ciphertext[offset + i];
        }

        if (trace)
        {
            print_hex(
                "Ciphertext block",
                ciphertext + offset,
                16
            );
        }
    }

    *ciphertext_len = padded_len;

    if (trace)
    {
        printf("\nCBC ENCRYPTION RESULT\n");

        print_hex(
            "Final ciphertext",
            ciphertext,
            *ciphertext_len
        );

        printf("Ciphertext length: %zu\n",
               *ciphertext_len);
    }

    return 1;
}

/* AES-128 CBC Decryption */
int aes_cbc_decrypt(
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t key[16],
    const uint8_t iv[16],
    uint8_t *plaintext,
    size_t plaintext_capacity,
    size_t *plaintext_len,
    int trace
)
{
    if (ciphertext == NULL ||
        key == NULL ||
        iv == NULL ||
        plaintext == NULL ||
        plaintext_len == NULL)
    {
        return 0;
    }

    *plaintext_len = 0;

    /* Validate ciphertext length */
    if (ciphertext_len == 0 ||
        ciphertext_len % 16 != 0 ||
        plaintext_capacity < ciphertext_len)
    {
        return 0;
    }

    uint8_t previous[16];
    uint8_t current[16];
    uint8_t decrypted_block[16];

    /* Initialize chaining value */
    for (int i = 0; i < 16; i++)
    {
        previous[i] = iv[i];
    }

    if (trace)
    {
        printf("\n================================\n");
        printf("AES-128 CBC DECRYPTION\n");
        printf("================================\n");

        print_hex("Key", key, 16);
        print_hex("IV", iv, 16);

        print_hex(
            "Input ciphertext",
            ciphertext,
            ciphertext_len
        );
    }

    /* Process each ciphertext block */
    for (size_t offset = 0;
         offset < ciphertext_len;
         offset += 16)
    {
        /* Save current ciphertext block */
        for (int i = 0; i < 16; i++)
        {
            current[i] =
                ciphertext[offset + i];
        }

        if (trace)
        {
            printf(
                "\n========== BLOCK %zu ==========\n",
                offset / 16 + 1
            );

            print_hex(
                "Ciphertext block",
                current,
                16
            );

            print_hex(
                "Chaining value",
                previous,
                16
            );
        }

        /* AES block decryption */
        aes_decrypt_block(
            current,
            key,
            decrypted_block,
            trace
        );

        if (trace)
        {
            print_hex(
                "After AES decrypt",
                decrypted_block,
                16
            );
        }

        /* XOR with previous ciphertext */
        for (int i = 0; i < 16; i++)
        {
            plaintext[offset + i] =
                decrypted_block[i]
                ^ previous[i];
        }

        if (trace)
        {
            print_hex(
                "Plaintext block",
                plaintext + offset,
                16
            );
        }

        /* Update chaining value */
        for (int i = 0; i < 16; i++)
        {
            previous[i] = current[i];
        }
    }

    /* Validate and remove PKCS#7 padding */
    if (!pkcs7_unpad(
        plaintext,
        ciphertext_len,
        plaintext_len))
    {
        /* Clear invalid output */
        for (size_t i = 0;
             i < ciphertext_len;
             i++)
        {
            plaintext[i] = 0;
        }

        *plaintext_len = 0;

        return 0;
    }

    if (trace)
    {
        printf("\nCBC DECRYPTION RESULT\n");

        print_hex(
            "Recovered plaintext",
            plaintext,
            *plaintext_len
        );

        printf("Recovered length: %zu\n",
               *plaintext_len);
    }

    return 1;
}
