//go:build (linux || darwin) && arm64

#include "textflag.h"
#include "go_asm.h"

#define STACK_SIZE 32

GLOBL ·bsslCall5XABI0(SB), NOPTR|RODATA, $8
DATA ·bsslCall5XABI0(SB)/8, $bsslCall5X(SB)

TEXT bsslCall5X(SB), NOSPLIT|NOFRAME, $0
	SUB  $STACK_SIZE, RSP
	STP  (R29, R30), 0(RSP)
	MOVD RSP, R29
	MOVD R0, 16(RSP)
	MOVD R0, R9

	MOVD bsslCall5Args_fn(R9), R10
	MOVD bsslCall5Args_a1(R9), R0
	MOVD bsslCall5Args_a2(R9), R1
	MOVD bsslCall5Args_a3(R9), R2
	MOVD bsslCall5Args_a4(R9), R3
	MOVD bsslCall5Args_a5(R9), R4

	BL   (R10)

	MOVD 16(RSP), R2
	MOVD R0, bsslCall5Args_r1(R2)
	MOVD R1, bsslCall5Args_r2(R2)
	LDP  0(RSP), (R29, R30)
	ADD  $STACK_SIZE, RSP
	RET
