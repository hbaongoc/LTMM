
#include <stdio.h>
#include <assert.h>
#include "padding.h"

/* Print byte array in hexadecimal */
static void print_hex(
    const char *label,
    const uint8_t *data,
    size_t len
)
{
    printf("%s: ", label);

    for (size_t i = 0; i < len; i++)
    {
        printf("%02X ", (unsigned int)data[i]);
    }

    printf("\n");
}

/* Test padding and unpadding */
static void test_padding_case(size_t input_len)
{
    uint8_t input[64];
    uint8_t padded[80];

    size_t padded_len = 0;
    size_t recovered_len = 0;

    for (size_t i = 0; i < input_len; i++)
    {
        input[i] = (uint8_t)('A' + i % 26);
    }

    size_t expected_pad =
        16 - input_len % 16;

    size_t expected_len =
        input_len + expected_pad;

    printf("\n================================\n");
    printf("INPUT LENGTH: %zu bytes\n", input_len);
    printf("================================\n");

    print_hex("Original", input, input_len);

    int result = pkcs7_pad(
        input,
        input_len,
        padded,
        sizeof(padded),
        &padded_len
    );

    assert(result == 1);
    assert(padded_len == expected_len);

    for (size_t i = 0; i < input_len; i++)
    {
        assert(padded[i] == input[i]);
    }

    for (size_t i = input_len;
         i < padded_len;
         i++)
    {
        assert(padded[i] == expected_pad);
    }

    printf("Padding length: %zu\n", expected_pad);
    printf("Padded length: %zu\n", padded_len);

    print_hex("Padded data", padded, padded_len);

    printf("Padding: PASS\n");

    result = pkcs7_unpad(
        padded,
        padded_len,
        &recovered_len
    );

    assert(result == 1);
    assert(recovered_len == input_len);

    print_hex(
        "Recovered",
        padded,
        recovered_len
    );

    printf("Unpadding: PASS\n");
}

int main(void)
{
    printf("================================\n");
    printf("PKCS#7 PADDING TEST\n");
    printf("================================\n");

    /* Test different input lengths */
    size_t test_lengths[] = {
        0, 1, 5, 10, 15,
        16, 17, 20, 31, 32,
        33, 48, 63, 64
    };

    size_t test_count =
        sizeof(test_lengths) /
        sizeof(test_lengths[0]);

    for (size_t i = 0; i < test_count; i++)
    {
        test_padding_case(test_lengths[i]);
    }

    /* Test invalid padding */
    printf("\n================================\n");
    printf("INVALID PADDING TESTS\n");
    printf("================================\n");

    uint8_t invalid[16] = {0};

    size_t output_len = 0;

    /* Test invalid padding value 00 */
    assert(
        pkcs7_unpad(
            invalid, 16, &output_len
        ) == 0
    );

    printf("Padding value 00: PASS\n");

    /* Test padding greater than 16 */
    invalid[15] = 0x11;

    assert(
        pkcs7_unpad(
            invalid, 16, &output_len
        ) == 0
    );

    printf("Padding value greater than 16: PASS\n");

    /* Test inconsistent padding bytes */
    invalid[12] = 0x04;
    invalid[13] = 0x02;
    invalid[14] = 0x04;
    invalid[15] = 0x04;

    assert(
        pkcs7_unpad(
            invalid, 16, &output_len
        ) == 0
    );

    printf("Inconsistent padding bytes: PASS\n");

    /* Test invalid block length */
    assert(
        pkcs7_unpad(
            invalid, 15, &output_len
        ) == 0
    );

    printf("Invalid block length: PASS\n");

    /* Test empty padded input */
    assert(
        pkcs7_unpad(
            invalid, 0, &output_len
        ) == 0
    );

    printf("Empty padded input: PASS\n");

    /* Test insufficient output capacity */
    uint8_t small_output[8];

    assert(
        pkcs7_pad(
            invalid,
            5,
            small_output,
            sizeof(small_output),
            &output_len
        ) == 0
    );

    printf("Insufficient output capacity: PASS\n");

    /* Test integer overflow */
    assert(pkcs7_padded_length(SIZE_MAX) == 0);

    printf("Length overflow: PASS\n");

    printf("\n================================\n");
    printf("ALL PKCS#7 PADDING TESTS PASSED\n");
    printf("================================\n");

    return 0;
}
