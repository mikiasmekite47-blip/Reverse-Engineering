# Reverse Engineering & Patching

A reverse-engineering exercise: recover a hardcoded password from a Windows
PE32+ binary, then patch the binary so it accepts **any** password.

## Recovered Password

```
youG0Tme
```

## Screen Recording

The full screen recording (~300 MB) is hosted externally due to size limits:

**[https://drive.google.com/file/d/1sN-5f8MgYTwEx_LJ2zyd0UGtrSz7mnhx/view?usp=sharing]**

## Files

| File | Description |
|---|---|
| `01-original.exe` | Untouched original binary — only accepts `youG0Tme` |
| `01-patched.exe` | Patched binary — accepts any input as a valid password |
| `password.txt` | Recovered password, plain text |
| `REPORT.md` | Full process write-up (architecture ID, password-check location, recovery method, exact patched bytes) |
| `screenshots/` | 11 numbered screenshots covering the full process |

## Summary

- **Format**: PE32+ (64-bit), Windows console app, compiled with Clang
- **Tools used**: Ghidra, objdump, CFF Explorer
- **Password check**: first 8 bytes of input packed into a 64-bit integer
  and compared against a hardcoded constant (`0x656d543047756f79`), plus a
  check that the 9th byte is `\r` (Enter)
- **Patch**: two `jne` instructions (the branches to "Access denied") were
  overwritten with `nop`, so the program always falls through to the
  "Access granted" path regardless of input

See [`REPORT.md`](./REPORT.md) for the full step-by-step explanation.
