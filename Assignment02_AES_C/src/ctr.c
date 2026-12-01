
#include <stdio.h>
#include "aes.h"
#include "ctr.h"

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

/* Increment a 128-bit big-endian counter */
int increment_counter(uint8_t counter[16])
{
    if (counter == NULL)
    {
        return 0;
    }

    for (int i = 15; i >= 0; i--)
    {
        counter[i]++;

        if (counter[i] != 0)
        {
            return 1;
        }
    }

    /* Counter overflow */
    return 0;
}

/* Check whether all required counters are available */
static int counter_range_valid(
    const uint8_t counter[16],
    size_t input_len
)
{
    if (input_len == 0)
    {
        return 1;
    }

    size_t carry = (input_len - 1) / 16;

    for (int i = 15; i >= 0; i--)
    {
        unsigned int sum =
            counter[i] +
            (unsigned int)(carry % 256);

        carry = carry / 256 + sum / 256;
    }

    return carry == 0;
}

/* Shared CTR processing */
static int ctr_process(
    const uint8_t *input,
    size_t input_len,
    const uint8_t key[16],
    const uint8_t initial_counter[16],
    uint8_t *output,
    size_t output_capacity,
    size_t *output_len,
    int trace,
    int decrypt
)
{
    if (output_len == NULL)
    {
        return 0;
    }

    *output_len = 0;

    if (key == NULL ||
        initial_counter == NULL)
    {
        return 0;
    }

    if (input_len != 0 &&
        (input == NULL || output == NULL))
    {
        return 0;
    }

    if (output_capacity < input_len)
    {
        return 0;
    }

    /* Prevent counter wraparound */
    if (!counter_range_valid(
        initial_counter,
        input_len))
    {
        return 0;
    }

    uint8_t counter[16];
    uint8_t keystream[16];

    /* Copy initial counter */
    for (int i = 0; i < 16; i++)
    {
        counter[i] = initial_counter[i];
    }

    if (trace)
    {
        printf("\n================================\n");

        if (decrypt)
        {
            printf("AES-128 CTR DECRYPTION\n");
        }
        else
        {
            printf("AES-128 CTR ENCRYPTION\n");
        }

        printf("================================\n");

        print_hex("Key", key, 16);

        print_hex(
            "Initial Counter",
            initial_counter,
            16
        );

        printf("Input length: %zu\n",
               input_len);
    }

    size_t offset = 0;

    while (offset < input_len)
    {
        /* Determine current block length */
        size_t block_len = input_len - offset;

        if (block_len > 16)
        {
            block_len = 16;
        }

        if (trace)
        {
            printf(
                "\n========== BLOCK %zu ==========\n",
                offset / 16 + 1
            );

            print_hex("Counter", counter, 16);

            print_hex(
                decrypt ? "Ciphertext block"
                        : "Plaintext block",
                input + offset,
                block_len
            );

            printf("Block length: %zu\n",
                   block_len);
        }

        /* Generate keystream using AES encryption */
        aes_encrypt_block(
            counter,
            key,
            keystream,
            trace
        );

        if (trace)
        {
            print_hex(
                "Keystream",
                keystream,
                16
            );
        }

        /* XOR input with keystream */
        for (size_t i = 0; i < block_len; i++)
        {
            output[offset + i] =
                input[offset + i]
                ^ keystream[i];
        }

        if (trace)
        {
            print_hex(
                decrypt ? "Plaintext block"
                        : "Ciphertext block",
                output + offset,
                block_len
            );
        }

        offset += block_len;

        /* Increment counter for the next block */
        if (offset < input_len)
        {
            if (!increment_counter(counter))
            {
                return 0;
            }
        }
    }

    *output_len = input_len;

    if (trace)
    {
        printf("\nCTR PROCESSING RESULT\n");

        print_hex(
            decrypt ? "Recovered plaintext"
                    : "Final ciphertext",
            output,
            *output_len
        );

        printf("Output length: %zu\n",
               *output_len);
    }

    return 1;
}

/* AES-128 CTR Encryption */
int aes_ctr_encrypt(
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t key[16],
    const uint8_t initial_counter[16],
    uint8_t *ciphertext,
    size_t ciphertext_capacity,
    size_t *ciphertext_len,
    int trace
)
{
    return ctr_process(
        plaintext,
        plaintext_len,
        key,
        initial_counter,
        ciphertext,
        ciphertext_capacity,
        ciphertext_len,
        trace,
        0
    );
}

/* AES-128 CTR Decryption */
int aes_ctr_decrypt(
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t key[16],
    const uint8_t initial_counter[16],
    uint8_t *plaintext,
    size_t plaintext_capacity,
    size_t *plaintext_len,
    int trace
)
{
    return ctr_process(
        ciphertext,
        ciphertext_len,
        key,
        initial_counter,
        plaintext,
        plaintext_capacity,
        plaintext_len,
        trace,
        1
    );
}
