
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#include "aes.h"
#include "cbc.h"
#include "ctr.h"
#include "padding.h"

/* Read a line with dynamic memory allocation */
static char *read_line(void)
{
    size_t capacity = 64;
    size_t length = 0;

    char *buffer = malloc(capacity);

    if (buffer == NULL)
    {
        return NULL;
    }

    int ch;

    while ((ch = getchar()) != '\n' &&
           ch != EOF)
    {
        if (length == capacity - 1)
        {
            if (capacity > SIZE_MAX / 2)
            {
                free(buffer);
                return NULL;
            }

            capacity *= 2;

            char *temp = realloc(
                buffer, capacity
            );

            if (temp == NULL)
            {
                free(buffer);
                return NULL;
            }

            buffer = temp;
        }

        buffer[length++] = (char)ch;
    }

    if (ch == EOF && length == 0)
    {
        free(buffer);
        return NULL;
    }

    buffer[length] = '\0';

    return buffer;
}

/* Calculate string length */
static size_t text_length(const char *text)
{
    size_t length = 0;

    while (text[length] != '\0')
    {
        length++;
    }

    return length;
}

/* Convert one hexadecimal character */
static int hex_value(char ch)
{
    if (ch >= '0' && ch <= '9')
    {
        return ch - '0';
    }

    if (ch >= 'A' && ch <= 'F')
    {
        return ch - 'A' + 10;
    }

    if (ch >= 'a' && ch <= 'f')
    {
        return ch - 'a' + 10;
    }

    return -1;
}

/* Convert hexadecimal string into bytes */
static int hex_to_bytes(
    const char *hex,
    uint8_t *output,
    size_t output_capacity,
    size_t *output_len
)
{
    size_t length = text_length(hex);

    if (length % 2 != 0 ||
        length / 2 > output_capacity)
    {
        return 0;
    }

    for (size_t i = 0; i < length / 2; i++)
    {
        int high = hex_value(hex[2 * i]);
        int low = hex_value(hex[2 * i + 1]);

        if (high < 0 || low < 0)
        {
            return 0;
        }

        output[i] =
            (uint8_t)((high << 4) | low);
    }

    *output_len = length / 2;

    return 1;
}

/* Print data in hexadecimal */
static void print_hex(
    const char *label,
    const uint8_t *data,
    size_t length
)
{
    printf("%s: ", label);

    for (size_t i = 0; i < length; i++)
    {
        printf("%02X", (unsigned int)data[i]);
    }

    printf("\n");
}

/* Print plaintext using its actual length */
static void print_text(
    const char *label,
    const uint8_t *data,
    size_t length
)
{
    printf("%s: ", label);

    for (size_t i = 0; i < length; i++)
    {
        putchar(data[i]);
    }

    printf("\n");
}

/* Read a 128-bit hexadecimal value */
static int read_hex_128(
    const char *label,
    uint8_t output[16]
)
{
    printf("%s (32 hex characters): ", label);

    char *line = read_line();

    if (line == NULL)
    {
        return 0;
    }

    size_t length = 0;

    int valid = hex_to_bytes(
        line,
        output,
        16,
        &length
    );

    free(line);

    if (!valid || length != 16)
    {
        printf("Error: Invalid 128-bit value.\n");
        return 0;
    }

    return 1;
}

/* Read trace option */
static int read_trace(void)
{
    printf("Enable detailed trace? (1/0): ");

    char *line = read_line();

    if (line == NULL)
    {
        return -1;
    }

    int trace = -1;

    if (text_length(line) == 1)
    {
        if (line[0] == '0')
        {
            trace = 0;
        }
        else if (line[0] == '1')
        {
            trace = 1;
        }
    }

    free(line);

    return trace;
}

/* Display main menu */
static void print_menu(void)
{
    printf("\n========================================\n");
    printf("       AES-128 CRYPTOGRAPHY SYSTEM\n");
    printf("========================================\n");

    printf("1. AES-128 CBC Encryption\n");
    printf("2. AES-128 CBC Decryption\n");
    printf("3. AES-128 CTR Encryption\n");
    printf("4. AES-128 CTR Decryption\n");
    printf("5. CBC Encryption-Decryption Demo\n");
    printf("6. CTR Encryption-Decryption Demo\n");
    printf("0. Exit\n");

    printf("========================================\n");
    printf("Enter your choice: ");
}

/* Read menu choice */
static int read_choice(void)
{
    char *line = read_line();

    if (line == NULL)
    {
        return 0;
    }

    int choice = -1;

    if (text_length(line) == 1 &&
        line[0] >= '0' &&
        line[0] <= '6')
    {
        choice = line[0] - '0';
    }

    free(line);

    return choice;
}

/* Compare two byte arrays */
static int compare_data(
    const uint8_t *a,
    const uint8_t *b,
    size_t length
)
{
    for (size_t i = 0; i < length; i++)
    {
        if (a[i] != b[i])
        {
            return 0;
        }
    }

    return 1;
}

/* Encryption and round-trip demonstration */
static void run_encrypt(
    int use_cbc,
    int demo
)
{
    uint8_t key[16];
    uint8_t initial_value[16];

    printf("\nEnter plaintext: ");

    char *message = read_line();

    if (message == NULL)
    {
        printf("Error: Cannot read plaintext.\n");
        return;
    }

    size_t message_len = text_length(message);

    if (!read_hex_128("Enter Key", key))
    {
        free(message);
        return;
    }

    if (!read_hex_128(
        use_cbc ? "Enter IV"
                : "Enter Initial Counter",
        initial_value))
    {
        free(message);
        return;
    }

    int trace = read_trace();

    if (trace < 0)
    {
        printf("Error: Invalid trace option.\n");
        free(message);
        return;
    }

    /* Determine required output capacity */
    size_t capacity = use_cbc
        ? pkcs7_padded_length(message_len)
        : message_len;

    if (use_cbc && capacity == 0)
    {
        printf("Error: Invalid input length.\n");
        free(message);
        return;
    }

    /* Allocate at least one byte for empty CTR input */
    size_t allocation_size =
        capacity == 0 ? 1 : capacity;

    uint8_t *ciphertext =
        malloc(allocation_size);

    if (ciphertext == NULL)
    {
        printf("Error: Memory allocation failed.\n");
        free(message);
        return;
    }

    size_t ciphertext_len = 0;

    int result;

    if (use_cbc)
    {
        result = aes_cbc_encrypt(
            (const uint8_t *)message,
            message_len,
            key,
            initial_value,
            ciphertext,
            capacity,
            &ciphertext_len,
            trace
        );
    }
    else
    {
        result = aes_ctr_encrypt(
            (const uint8_t *)message,
            message_len,
            key,
            initial_value,
            ciphertext,
            capacity,
            &ciphertext_len,
            trace
        );
    }

    if (!result)
    {
        printf("Encryption failed.\n");

        free(ciphertext);
        free(message);

        return;
    }

    printf("\n========================================\n");
    printf("ENCRYPTION RESULT\n");
    printf("========================================\n");

    printf("Mode: %s\n",
           use_cbc ? "CBC" : "CTR");

    print_text(
        "Original plaintext",
        (const uint8_t *)message,
        message_len
    );

    print_hex(
        "Plaintext HEX",
        (const uint8_t *)message,
        message_len
    );

    print_hex("Key", key, 16);

    print_hex(
        use_cbc ? "IV" : "Initial Counter",
        initial_value,
        16
    );

    print_hex(
        "Ciphertext",
        ciphertext,
        ciphertext_len
    );

    printf("Plaintext length: %zu bytes\n",
           message_len);

    printf("Ciphertext length: %zu bytes\n",
           ciphertext_len);

    printf("Encryption: SUCCESS\n");

    /* Optional round-trip demonstration */
    if (demo)
    {
        uint8_t *recovered =
            malloc(allocation_size);

        if (recovered == NULL)
        {
            printf("Error: Memory allocation failed.\n");

            free(ciphertext);
            free(message);

            return;
        }

        size_t recovered_len = 0;

        if (use_cbc)
        {
            result = aes_cbc_decrypt(
                ciphertext,
                ciphertext_len,
                key,
                initial_value,
                recovered,
                capacity,
                &recovered_len,
                trace
            );
        }
        else
        {
            result = aes_ctr_decrypt(
                ciphertext,
                ciphertext_len,
                key,
                initial_value,
                recovered,
                capacity,
                &recovered_len,
                trace
            );
        }

        printf("\n========================================\n");
        printf("DECRYPTION RESULT\n");
        printf("========================================\n");

        if (result)
        {
            print_text(
                "Recovered plaintext",
                recovered,
                recovered_len
            );

            print_hex(
                "Recovered HEX",
                recovered,
                recovered_len
            );

            printf("Recovered length: %zu bytes\n",
                   recovered_len);

            if (recovered_len == message_len &&
                compare_data(
                    recovered,
                    (const uint8_t *)message,
                    message_len))
            {
                printf("Round Trip Verification: PASS\n");
            }
            else
            {
                printf("Round Trip Verification: FAIL\n");
            }
        }
        else
        {
            printf("Decryption failed.\n");
        }

        free(recovered);
    }

    free(ciphertext);
    free(message);
}

/* Independent decryption */
static void run_decrypt(int use_cbc)
{
    uint8_t key[16];
    uint8_t initial_value[16];

    printf("\nEnter ciphertext (HEX): ");

    char *hex = read_line();

    if (hex == NULL)
    {
        return;
    }

    size_t hex_len = text_length(hex);

    if (hex_len % 2 != 0)
    {
        printf("Error: Invalid HEX length.\n");
        free(hex);
        return;
    }

    size_t capacity = hex_len / 2;

    size_t allocation_size =
        capacity == 0 ? 1 : capacity;

    uint8_t *ciphertext =
        malloc(allocation_size);

    uint8_t *plaintext =
        malloc(allocation_size);

    if (ciphertext == NULL ||
        plaintext == NULL)
    {
        printf("Error: Memory allocation failed.\n");
        goto cleanup;
    }

    size_t ciphertext_len = 0;

    if (!hex_to_bytes(
        hex,
        ciphertext,
        capacity,
        &ciphertext_len))
    {
        printf("Error: Invalid ciphertext HEX.\n");
        goto cleanup;
    }

    if (!read_hex_128("Enter Key", key))
    {
        goto cleanup;
    }

    if (!read_hex_128(
        use_cbc ? "Enter IV"
                : "Enter Initial Counter",
        initial_value))
    {
        goto cleanup;
    }

    int trace = read_trace();

    if (trace < 0)
    {
        printf("Error: Invalid trace option.\n");
        goto cleanup;
    }

    size_t plaintext_len = 0;

    int result;

    if (use_cbc)
    {
        result = aes_cbc_decrypt(
            ciphertext,
            ciphertext_len,
            key,
            initial_value,
            plaintext,
            capacity,
            &plaintext_len,
            trace
        );
    }
    else
    {
        result = aes_ctr_decrypt(
            ciphertext,
            ciphertext_len,
            key,
            initial_value,
            plaintext,
            capacity,
            &plaintext_len,
            trace
        );
    }

    if (result)
    {
        printf("\n========================================\n");
        printf("DECRYPTION RESULT\n");
        printf("========================================\n");

        printf("Mode: %s\n",
               use_cbc ? "CBC" : "CTR");

        print_hex(
            "Input ciphertext",
            ciphertext,
            ciphertext_len
        );

        print_text(
            "Recovered plaintext",
            plaintext,
            plaintext_len
        );

        print_hex(
            "Recovered HEX",
            plaintext,
            plaintext_len
        );

        printf("Recovered length: %zu bytes\n",
               plaintext_len);

        printf("Decryption: SUCCESS\n");
    }
    else
    {
        printf("Decryption failed.\n");
    }

cleanup:

    free(hex);
    free(ciphertext);
    free(plaintext);
}

/* Main program */
int main(void)
{
    while (1)
    {
        print_menu();

        int choice = read_choice();

        switch (choice)
        {
            case 1:
                run_encrypt(1, 0);
                break;

            case 2:
                run_decrypt(1);
                break;

            case 3:
                run_encrypt(0, 0);
                break;

            case 4:
                run_decrypt(0);
                break;

            case 5:
                run_encrypt(1, 1);
                break;

            case 6:
                run_encrypt(0, 1);
                break;

            case 0:
                printf("\nProgram terminated.\n");
                return 0;

            default:
                printf("\nInvalid choice.\n");
                break;
        }
    }
}
