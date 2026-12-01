
#include "padding.h"

/* Calculate the required padded length */
size_t pkcs7_padded_length(size_t input_len)
{
    size_t pad_len =
        PKCS7_BLOCK_SIZE -
        (input_len % PKCS7_BLOCK_SIZE);

    /* Prevent integer overflow */
    if (input_len > SIZE_MAX - pad_len)
    {
        return 0;
    }

    return input_len + pad_len;
}

/* Add PKCS#7 padding */
int pkcs7_pad(
    const uint8_t *input,
    size_t input_len,
    uint8_t *output,
    size_t output_capacity,
    size_t *output_len
)
{
    if (output == NULL || output_len == NULL)
    {
        return 0;
    }

    if (input == NULL && input_len != 0)
    {
        return 0;
    }

    size_t padded_len =
        pkcs7_padded_length(input_len);

    if (padded_len == 0 ||
        output_capacity < padded_len)
    {
        return 0;
    }

    size_t pad_len = padded_len - input_len;

    /* Copy original data */
    for (size_t i = 0; i < input_len; i++)
    {
        output[i] = input[i];
    }

    /* Append padding bytes */
    for (size_t i = input_len;
         i < padded_len;
         i++)
    {
        output[i] = (uint8_t)pad_len;
    }

    *output_len = padded_len;

    return 1;
}

/* Validate and remove PKCS#7 padding */
int pkcs7_unpad(
    const uint8_t *input,
    size_t input_len,
    size_t *output_len
)
{
    if (input == NULL || output_len == NULL)
    {
        return 0;
    }

    /* Validate input length */
    if (input_len == 0 ||
        input_len % PKCS7_BLOCK_SIZE != 0)
    {
        return 0;
    }

    /* Read the last padding byte */
    uint8_t pad_len = input[input_len - 1];

    /* Validate padding value */
    if (pad_len == 0 ||
        pad_len > PKCS7_BLOCK_SIZE ||
        pad_len > input_len)
    {
        return 0;
    }

    /* Validate all padding bytes */
    for (size_t i = 0; i < pad_len; i++)
    {
        if (input[input_len - 1 - i] != pad_len)
        {
            return 0;
        }
    }

    /* Return original data length */
    *output_len = input_len - pad_len;

    return 1;
}
