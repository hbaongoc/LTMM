
#include <stdio.h>
#include <assert.h>
#include "gf.h"
#include "sbox.h"

int main(void)
{
    init_sbox();

    printf("================================\n");
    printf("AES S-BOX TEST\n");
    printf("================================\n");

    /* Classroom example */
    uint8_t input = 0x11;
    uint8_t inverse = gf_inv(input);

    printf("Input:        %02X\n",
           (unsigned int)input);

    printf("GF Inverse:   %02X\n",
           (unsigned int)inverse);

    for (unsigned int i = 1; i <= 4; i++)
    {
        printf("ROTL(%u):      %02X\n",
               i, (unsigned int)rotl8(inverse, i));
    }

    printf("Constant:     63\n");

    printf("Affine:       %02X\n",
           (unsigned int)affine_transform(inverse));

    printf("S_BOX[11]:    %02X\n",
           (unsigned int)S_BOX[0x11]);

    printf("INV_S_BOX[82]: %02X\n",
           (unsigned int)INV_S_BOX[0x82]);

    assert(inverse == 0xB4);
    assert(S_BOX[0x11] == 0x82);
    assert(INV_S_BOX[0x82] == 0x11);

    /* Standard S-box values */
    assert(S_BOX[0x00] == 0x63);
    assert(S_BOX[0x53] == 0xED);
    assert(S_BOX[0xFF] == 0x16);

    /* Verify all 256 values */
    for (int i = 0; i < 256; i++)
    {
        assert(INV_S_BOX[S_BOX[i]] == i);
        assert(S_BOX[INV_S_BOX[i]] == i);
    }

    printf("\nAll 256 inverse mappings: PASS\n");

    printf("\nAES S-BOX\n");
    print_sbox(S_BOX);

    printf("\nAES INVERSE S-BOX\n");
    print_sbox(INV_S_BOX);

    printf("\nALL S-BOX TESTS PASSED\n");

    return 0;
}
