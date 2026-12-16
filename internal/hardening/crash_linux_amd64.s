#include "textflag.h"

// func int80()
TEXT ·int80(SB), NOSPLIT, $0-0
	MOVL $20, AX // getpid in the 32-bit table: harmless if the entry exists
	INT $0x80
	RET
