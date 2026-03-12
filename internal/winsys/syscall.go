//go:build windows

package winsys

// SSN table — one variable per NT function used by go-run.
// Populated by InitSSNs() at process startup before any direct syscall.
var (
	SSNNtAllocateVirtualMemory  uintptr
	SSNNtFreeVirtualMemory      uintptr
	SSNNtProtectVirtualMemory   uintptr
	SSNNtCreateThreadEx         uintptr
	SSNNtWaitForSingleObject    uintptr
	SSNNtClose                  uintptr
	SSNNtOpenSection            uintptr
	SSNNtMapViewOfSection       uintptr
	SSNNtUnmapViewOfSection     uintptr
	SSNNtQueryInformationProcess uintptr
)

// InitSSNs resolves all NT syscall numbers used by go-run.
// Must be called before any DoSyscall invocation.
// Uses Hell's Gate with Halo's Gate fallback — works even when ntdll is hooked.
func InitSSNs() {
	SSNNtAllocateVirtualMemory   = ResolveSSN("NtAllocateVirtualMemory")
	SSNNtFreeVirtualMemory       = ResolveSSN("NtFreeVirtualMemory")
	SSNNtProtectVirtualMemory    = ResolveSSN("NtProtectVirtualMemory")
	SSNNtCreateThreadEx          = ResolveSSN("NtCreateThreadEx")
	SSNNtWaitForSingleObject     = ResolveSSN("NtWaitForSingleObject")
	SSNNtClose                   = ResolveSSN("NtClose")
	SSNNtOpenSection             = ResolveSSN("NtOpenSection")
	SSNNtMapViewOfSection        = ResolveSSN("NtMapViewOfSection")
	SSNNtUnmapViewOfSection      = ResolveSSN("NtUnmapViewOfSection")
	SSNNtQueryInformationProcess = ResolveSSN("NtQueryInformationProcess")
}

// DoSyscall issues a direct Windows kernel syscall, bypassing ntdll entirely.
// Implemented in syscall_amd64.s (plan9 assembly).
// ssn = NT service number; a1..a11 = NT function arguments (unused = 0).
// Returns NTSTATUS in the low 32 bits.
func DoSyscall(ssn, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11 uintptr) uintptr
