
#include "gf.h"

/* Addition in GF(2^8) */
uint8_t gf_add(uint8_t a, uint8_t b)
{
    return a ^ b;
}

/* Multiplication by 0x02 */
uint8_t gf_xtime(uint8_t a)
{
    if (a & 0x80)
    {
        return (uint8_t)((a << 1) ^ 0x1B);
    }

    return (uint8_t)(a << 1);
}

/* Multiplication in GF(2^8) */
uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t result = 0;

    for (int i = 0; i < 8; i++)
    {
        if (b & 0x01)
        {
            result ^= a;
        }

        a = gf_xtime(a);
        b >>= 1;
    }

    return result;
}

/* Exponentiation in GF(2^8) */
uint8_t gf_pow(uint8_t a, unsigned int n)
{
    uint8_t result = 1;

    while (n > 0)
    {
        if (n & 1)
        {
            result = gf_mul(result, a);
        }

        a = gf_mul(a, a);
        n >>= 1;
    }

    return result;
}

/* Multiplicative inverse for AES S-box */
uint8_t gf_inv(uint8_t a)
{
    if (a == 0)
    {
        return 0;
    }

    return gf_pow(a, 254);
}
