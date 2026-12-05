//go:build (linux || darwin) && amd64

#include "textflag.h"
#include "go_asm.h"

#define STACK_SIZE 16

GLOBL ·bsslCall5XABI0(SB), NOPTR|RODATA, $8
DATA ·bsslCall5XABI0(SB)/8, $bsslCall5X(SB)

TEXT bsslCall5X(SB), NOSPLIT, $STACK_SIZE
	MOVQ DI, 8(SP)
	MOVQ DI, R11

	MOVQ bsslCall5Args_fn(R11), R10
	MOVQ bsslCall5Args_a1(R11), DI
	MOVQ bsslCall5Args_a2(R11), SI
	MOVQ bsslCall5Args_a3(R11), DX
	MOVQ bsslCall5Args_a4(R11), CX
	MOVQ bsslCall5Args_a5(R11), R8

	CALL R10

	MOVQ 8(SP), DI
	MOVQ AX, bsslCall5Args_r1(DI)
	MOVQ DX, bsslCall5Args_r2(DI)
	RET
