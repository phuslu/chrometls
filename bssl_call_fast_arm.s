//go:build linux && arm && arm.7

#include "textflag.h"
#include "go_asm.h"

#define STACK_SIZE 16

GLOBL ·bsslCall5XABI0(SB), NOPTR|RODATA, $4
DATA ·bsslCall5XABI0(SB)/4, $bsslCall5X(SB)

TEXT bsslCall5X(SB), NOSPLIT|NOFRAME, $0
	MOVW.W R14, -4(R13)
	MOVM.DB.W [R4, R5, R6, R7, R8, R9, R11], (R13)

	MOVW R0, R8
	SUB  $STACK_SIZE, R13
	MOVW R8, 12(R13)
	MOVW bsslCall5Args_fn(R8), R11
	MOVW bsslCall5Args_a1(R8), R0
	MOVW bsslCall5Args_a2(R8), R1
	MOVW bsslCall5Args_a3(R8), R2
	MOVW bsslCall5Args_a4(R8), R3
	MOVW bsslCall5Args_a5(R8), R4
	MOVW R4, 0(R13)

	// BLX R11. The Go assembler does not accept BLX with a register.
	WORD $0xE12FFF3B

	MOVW 12(R13), R8
	ADD  $STACK_SIZE, R13
	MOVW R0, bsslCall5Args_r1(R8)
	MOVW R1, bsslCall5Args_r2(R8)
	MOVM.IA.W (R13), [R4, R5, R6, R7, R8, R9, R11]
	ADD  $4, R13
	RET
