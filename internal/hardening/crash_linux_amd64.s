#include "textflag.h"

// func int80()
TEXT ·int80(SB), NOSPLIT, $0-0
	MOVL $20, AX // getpid in the 32-bit table: harmless if the entry exists
	INT $0x80
	RET

// func callVsyscall()
TEXT ·callVsyscall(SB), NOSPLIT, $0-0
	MOVQ $0xffffffffff600400, AX // time in the vsyscall page
	XORL DI, DI                  // time(NULL) writes nothing
	CALL AX
	RET
