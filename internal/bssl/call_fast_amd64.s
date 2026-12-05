//go:build (linux || darwin) && amd64

#include "textflag.h"
#include "go_asm.h"

#define STACK_SIZE 16

GLOBL ·call5XABI0(SB), NOPTR|RODATA, $8
DATA ·call5XABI0(SB)/8, $call5X(SB)

TEXT call5X(SB), NOSPLIT, $STACK_SIZE
	MOVQ DI, 8(SP)
	MOVQ DI, R11

	MOVQ call5Args_fn(R11), R10
	MOVQ call5Args_a1(R11), DI
	MOVQ call5Args_a2(R11), SI
	MOVQ call5Args_a3(R11), DX
	MOVQ call5Args_a4(R11), CX
	MOVQ call5Args_a5(R11), R8

	CALL R10

	MOVQ 8(SP), DI
	MOVQ AX, call5Args_r1(DI)
	MOVQ DX, call5Args_r2(DI)
	RET
