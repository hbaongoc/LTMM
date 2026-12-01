
#ifndef GF_H
#define GF_H

#include <stdint.h>

uint8_t gf_add(uint8_t a, uint8_t b);

uint8_t gf_xtime(uint8_t a);

uint8_t gf_mul(uint8_t a, uint8_t b);

uint8_t gf_pow(uint8_t a, unsigned int n);

uint8_t gf_inv(uint8_t a);

#endif
