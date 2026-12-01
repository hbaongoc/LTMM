
#include <stdio.h>
#include "gf.h"
#include "sbox.h"

uint8_t S_BOX[256];
uint8_t INV_S_BOX[256];

/* Rotate left an 8-bit value */
uint8_t rotl8(uint8_t value, unsigned int n)
{
    n %= 8;

    return (uint8_t)(
        (value << n) | (value >> (8 - n))
    );
}

/* AES affine transformation */
uint8_t affine_transform(uint8_t value)
{
    return value
        ^ rotl8(value, 1)
        ^ rotl8(value, 2)
        ^ rotl8(value, 3)
        ^ rotl8(value, 4)
        ^ 0x63;
}

/* Generate AES S-box */
void generate_sbox(void)
{
    for (int i = 0; i < 256; i++)
    {
        uint8_t inverse = gf_inv((uint8_t)i);

        S_BOX[i] = affine_transform(inverse);
    }
}

/* Generate inverse AES S-box */
void generate_inv_sbox(void)
{
    for (int i = 0; i < 256; i++)
    {
        INV_S_BOX[S_BOX[i]] = (uint8_t)i;
    }
}

/* Initialize both lookup tables */
void init_sbox(void)
{
    generate_sbox();
    generate_inv_sbox();
}

/* Print a 16 x 16 lookup table */
void print_sbox(const uint8_t table[256])
{
    printf("    ");

    for (int col = 0; col < 16; col++)
    {
        printf("%02X ", (unsigned int)col);
    }

    printf("\n");

    for (int row = 0; row < 16; row++)
    {
        printf("%02X: ", (unsigned int)row);

        for (int col = 0; col < 16; col++)
        {
            printf("%02X ",
                (unsigned int)table[row * 16 + col]);
        }

        printf("\n");
    }
}
