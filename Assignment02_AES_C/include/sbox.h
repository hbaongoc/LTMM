
#ifndef SBOX_H
#define SBOX_H

#include <stdint.h>

extern uint8_t S_BOX[256];
extern uint8_t INV_S_BOX[256];

uint8_t rotl8(uint8_t value, unsigned int n);

uint8_t affine_transform(uint8_t value);

void generate_sbox(void);

void generate_inv_sbox(void);

void init_sbox(void);

void print_sbox(const uint8_t table[256]);

#endif
