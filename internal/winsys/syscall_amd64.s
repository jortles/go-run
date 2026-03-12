#include "textflag.h"

// func DoSyscall(ssn, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11 uintptr) uintptr
//
// Windows x64 syscall ABI:
//   RAX = service number
//   R10 = arg1  (kernel reads from R10, not RCX)
//   RDX = arg2, R8 = arg3, R9 = arg4
//   [RSP+0x28] = arg5, [RSP+0x30] = arg6, ... [RSP+0x58] = arg11
//
// Frame: $96 bytes of local space (6×16, 16-byte aligned).
// Shadow space at RSP+0x00..RSP+0x18 is owned by the callee (kernel).
// Our stack args begin at RSP+0x28 = 40(SP).
// Args/ret: 12 × 8 + 1 × 8 = 104 bytes.
TEXT ·DoSyscall(SB),NOSPLIT,$96-104
    MOVQ ssn+0(FP),  AX
    MOVQ a1+8(FP),   R10
    MOVQ a2+16(FP),  DX
    MOVQ a3+24(FP),  R8
    MOVQ a4+32(FP),  R9
    MOVQ a5+40(FP),  R11
    MOVQ R11, 40(SP)
    MOVQ a6+48(FP),  R11
    MOVQ R11, 48(SP)
    MOVQ a7+56(FP),  R11
    MOVQ R11, 56(SP)
    MOVQ a8+64(FP),  R11
    MOVQ R11, 64(SP)
    MOVQ a9+72(FP),  R11
    MOVQ R11, 72(SP)
    MOVQ a10+80(FP), R11
    MOVQ R11, 80(SP)
    MOVQ a11+88(FP), R11
    MOVQ R11, 88(SP)
    SYSCALL
    MOVQ AX, ret+96(FP)
    RET
