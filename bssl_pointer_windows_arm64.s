//go:build windows && arm64

#include "textflag.h"

TEXT ·bsslPointerFromUintptr(SB), NOSPLIT, $0-16
	MOVD value+0(FP), R0
	MOVD R0, ret+8(FP)
	RET
