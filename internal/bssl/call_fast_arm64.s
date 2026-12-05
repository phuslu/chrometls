//go:build (linux || darwin) && arm64

#include "textflag.h"
#include "go_asm.h"

#define STACK_SIZE 32

GLOBL ·call5XABI0(SB), NOPTR|RODATA, $8
DATA ·call5XABI0(SB)/8, $call5X(SB)

TEXT call5X(SB), NOSPLIT, $0
	SUB  $STACK_SIZE, RSP
	MOVD R0, 24(RSP)
	MOVD R0, R9

	MOVD call5Args_fn(R9), R10
	MOVD call5Args_a1(R9), R0
	MOVD call5Args_a2(R9), R1
	MOVD call5Args_a3(R9), R2
	MOVD call5Args_a4(R9), R3
	MOVD call5Args_a5(R9), R4

	BL   (R10)

	MOVD 24(RSP), R2
	ADD  $STACK_SIZE, RSP
	MOVD R0, call5Args_r1(R2)
	MOVD R1, call5Args_r2(R2)
	RET
