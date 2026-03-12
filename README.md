# go-run

In-process shellcode runner for authorized red team use. Executes raw shellcode in the current process using four execution techniques, with a full evasion stack applied before execution.

> **For authorized use only.** Only run against systems you own or have explicit written permission to test.

## Build

Cross-compile from Linux (requires Go 1.22+):

```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  garble -seed=random -literals build -ldflags="-s -w -H windowsgui" \
  -o go-run.exe ./cmd/go-run/
```

## Usage

```
go-run.exe -f <shellcode.bin> [flags]
cat shellcode.bin | go-run.exe [flags]
```

## Execution Techniques

| Flag | Technique | Notes |
|------|-----------|-------|
| `thread` | `NtCreateThreadEx` | Default. New thread in current process. |
| `fiber` | Windows Fibers | No new thread. Runs on current thread via `ConvertThreadToFiber` → `CreateFiber` → `SwitchToFiber`. |
| `callback` | `EnumSystemLocalesA` | Shellcode invoked as a Windows locale enum callback. Call originates from kernel32. |
| `stomp` | Module Stomp | Overwrites the `.text` section of a loaded DLL (`cryptbase.dll`, `sspicli.dll`, or `profapi.dll`). Executes from an existing code region. |

## Evasion Stack

Applied before execution (all on by default):

- **ntdll unhook** — Maps a clean copy of `ntdll.dll` from `\KnownDlls` and byte-copies its `.text` section over the in-memory copy, removing EDR userland detour hooks.
- **Sandbox/debugger checks** — Timing check (500 ms sleep), `IsDebuggerPresent`, `ProcessDebugPort`, `PEB.NtGlobalFlag`, and process count threshold.
- **AMSI/ETW/WLDP patching** — Patches `AmsiScanBuffer`, `EtwEventWrite`, and `WldpQueryDynamicCodeTrust` in-process to neutralise runtime scanning.

All memory operations use direct NT syscalls (Hell's Gate / Halo's Gate SSN resolution) to bypass hooked `ntdll` stubs.

## Memory Obfuscation

The `thread` technique supports pre-execution sleep obfuscation via `-sleep-enc <seconds>`:

1. XOR-encrypt the shellcode region in-place with a random single-byte key.
2. Set the region to `PAGE_NOACCESS` — memory scanners cannot read it.
3. Sleep for the specified duration.
4. Restore to `PAGE_READWRITE` and XOR-decrypt.
5. Flip to `PAGE_EXECUTE_READ` and execute.

## Flags

```
-f <path>       Shellcode file (raw binary). Omit to read from stdin.
-t <name>       Execution technique: thread | fiber | callback | stomp  (default: thread)
-sleep-enc <n>  Pre-execution obfuscation sleep in seconds (thread only, default: 0)
-no-unhook      Disable ntdll unhooking
-no-patch       Disable AMSI/ETW/WLDP patches
-no-check       Disable sandbox/debugger checks
-h              Show usage
```

## Examples

```sh
# Default (thread, all evasion on)
go-run.exe -f meterpreter.bin

# Thread with 10-second sleep obfuscation
go-run.exe -f shell.bin -t thread -sleep-enc 10

# Fiber execution (no new thread created)
go-run.exe -f shell.bin -t fiber

# Callback execution via EnumSystemLocalesA
go-run.exe -f shell.bin -t callback

# Module stomp into cryptbase.dll .text
go-run.exe -f shell.bin -t stomp

# Pipe shellcode from stdin
cat shell.bin | go-run.exe -t thread -sleep-enc 5
```

## Project Layout

```
go-run/
├── cmd/go-run/
│   └── main.go               Entry point, flag parsing, evasion stack orchestration
└── internal/
    ├── evasion/
    │   ├── patch.go          AMSI / ETW / WLDP in-process patching
    │   ├── antidbg.go        Sandbox and debugger detection
    │   └── unhook.go         ntdll .text restore from \KnownDlls
    ├── runner/
    │   ├── runner.go         Shared helpers: allocRW, makeRX, sleepObfuscate, execThread
    │   ├── thread.go         NtCreateThreadEx technique
    │   ├── fiber.go          Windows Fiber technique
    │   ├── callback.go       EnumSystemLocalesA callback technique
    │   └── stomp.go          Module stomp technique
    └── winsys/
        ├── hellsgate.go      Hell's Gate / Halo's Gate SSN resolution
        ├── syscall.go        SSN variable table + InitSSNs()
        └── syscall_amd64.s   Direct syscall stub (Plan 9 assembly)
```
