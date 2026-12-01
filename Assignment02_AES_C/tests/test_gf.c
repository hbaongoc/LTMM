
#include <stdio.h>
#include <assert.h>
#include "gf.h"

int main(void)
{
    printf("================================\n");
    printf("GF(2^8) TEST\n");
    printf("================================\n");

    /* Test addition */
    printf("57 XOR 83 = %02X\n",
           (unsigned int)gf_add(0x57, 0x83));

    assert(gf_add(0x57, 0x83) == 0xD4);

    /* Test xtime */
    printf("xtime(57) = %02X\n",
           (unsigned int)gf_xtime(0x57));

    assert(gf_xtime(0x57) == 0xAE);
    assert(gf_xtime(0x83) == 0x1D);

    /* Test multiplication */
    printf("57 * 83 = %02X\n",
           (unsigned int)gf_mul(0x57, 0x83));

    assert(gf_mul(0x57, 0x83) == 0xC1);

    /* Test inverse */
    printf("Inverse(11) = %02X\n",
           (unsigned int)gf_inv(0x11));

    assert(gf_inv(0x11) == 0xB4);

    printf("11 * B4 = %02X\n",
           (unsigned int)gf_mul(0x11, 0xB4));

    assert(gf_mul(0x11, 0xB4) == 0x01);

    /* Verify all 255 nonzero elements */
    for (int i = 1; i < 256; i++)
    {
        uint8_t a = (uint8_t)i;

        assert(gf_mul(a, gf_inv(a)) == 1);
    }

    printf("All 255 nonzero inverses: PASS\n");
    printf("ALL GF TESTS PASSED\n");

    return 0;
}
