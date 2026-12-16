# Reverse Engineering: Task 1 CRACKME 01

## Recovered Password

```
youG0Tme
```

(8 characters, case-sensitive: lowercase y, o, u — capital G — digit 0 (zero) —
capital T — lowercase m, e)

---

## 1. Identifying the Architecture and File Format

Ran `file` on the binary in Kali:

```
$ file 1797106872814-04b83c77-c832-4984-88d3-47422cb9a10b-01.exe
PE32+ executable (console) x86-64, for MS Windows, 3 sections
```

This was independently confirmed two more ways:

- **CFF Explorer** (see `screenshots/04_cff_explorer_pe_header.png`) reports
  `File Type: Portable Executable 64`.
- **Ghidra's Import Results Summary** on load (see
  `screenshots/08_ghidra_import_results_summary.png`) reports
  `Executable Format: Portable Executable (PE)`, `Processor: x86`,
  `Address Size: 64`, `Compiler ID: clangwindows` — telling us it's a 64-bit
  PE compiled with Clang, not MSVC.

CFF Explorer's **Import Directory** (see
`screenshots/05_cff_explorer_import_table.png`) also shows the complete list
of Windows API functions the binary imports from `KERNEL32.dll`:

```
ExitProcess
GetStdHandle
ReadFile
WriteFile
```

Only 4 imports total this immediately tells us the program does nothing
more than basic console I/O: no file writes, no network, no registry. This
was later confirmed again from inside Ghidra's own disassembly.

---

## 2. Locating the Password Comparison

The binary has exactly **one function** (`entry`), which Ghidra fully
decompiles (see `screenshots/09_ghidra_codebrowser_entry_function.png` and
`screenshots/10_ghidra_decompiled_password_check.png`). Reading through it
top to bottom:

```c
hFile    = GetStdHandle(0xfffffff5);   // STD_OUTPUT_HANDLE
hFile_00 = GetStdHandle(0xfffffff6);   // STD_INPUT_HANDLE

builtin_strncpy(local_38, "CRACKME 01 - Ent", 0x10);
builtin_strncpy(local_38 + 0x10, "er password: ", 0xe);
// -> builds the prompt string "CRACKME 01 - Enter password: "

builtin_strncpy(local_98, "[+] Access granted!\r\n", 0x16);
builtin_strncpy(local_b8, "[-] Access denie", 0x10);
builtin_strncpy(local_b8 + 0x10, "d.\r\n", 5);
// -> builds the two possible output messages

WriteFile(hFile, local_38, 0x1d, &local_c0, ...);     // prints the prompt
ReadFile(hFile_00, &local_78, 0x3f, &local_bc, ...);  // reads the password

if (((local_bc == 0) ||
     (local_78 != 0x656d543047756f79)) ||
     ((char)uStack_70 != '\r')) {
    lpBuffer = local_b8;           // "Access denied"
    nNumberOfBytesToWrite = 0x14;
} else {
    lpBuffer = local_98;           // "Access granted!"
    nNumberOfBytesToWrite = 0x15;
}

WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, &local_c0, ...);
```

The password check is the single `if` statement. Three conditions, ORed
together, decide whether access is denied:

1. `local_bc == 0` — did `ReadFile` read zero bytes (empty input)?
2. `local_78 != 0x656d543047756f79` — do the **first 8 bytes** typed not
   match a hardcoded 64-bit constant?
3. `uStack_70 != '\r'` — is the **9th byte** typed not a carriage return
   (Enter)?

If any condition is true, the program denies access. This is confirmed at
the raw disassembly level too (`objdump -d -M intel`):

```asm
140001170: 48 b8 79 6f 75 47 30 54 6d 65   movabs rax, 0x656d543047756f79
14000117a: 48 39 44 24 70                  cmp    QWORD PTR [rsp+0x70], rax
14000117f: 0f 85 a5 ff ff ff               jne    0x14000112a   ; -> denied
140001185: 80 7c 24 78 0d                  cmp    BYTE PTR [rsp+0x78], 0xd
14000118a: 0f 85 9a ff ff ff               jne    0x14000112a   ; -> denied
140001190: e9 6f ff ff ff                  jmp    0x140001104   ; -> granted
```

---

## 3. Recovering the Original Password

The variable holding the first 8 bytes of input (`local_78`) is declared as
a **64-bit integer** (`longlong`), not a character array — so instead of a
typical `strcmp("password", input)`, the program packs the first 8 typed
characters into one 64-bit register and compares that number directly
against a hardcoded constant: `0x656d543047756f79`.

x86 is little-endian, meaning the least-significant byte of a multi-byte
value is stored first in memory. Unpacking the constant into its 8
individual bytes, in the order they sit in memory (and therefore the order
they were typed):

| Byte index | Hex    | ASCII |
|------------|--------|-------|
| 0          | `0x79` | `y`   |
| 1          | `0x6f` | `o`   |
| 2          | `0x75` | `u`   |
| 3          | `0x47` | `G`   |
| 4          | `0x30` | `0`   |
| 5          | `0x54` | `T`   |
| 6          | `0x6d` | `m`   |
| 7          | `0x65` | `e`   |

Concatenated: **`youG0Tme`**

The second check (9th byte must equal `0x0d`, the carriage return sent by
pressing Enter) confirms the password is exactly 8 characters long with
nothing else before Enter.

This was done with a one-line Python conversion, not guessing or brute
force:

```python
>>> (0x656d543047756f79).to_bytes(8, 'little')
b'youG0Tme'
```

**Verification**: running the original binary and entering `youG0Tme`
prints `[+] Access granted!`; entering any other string (e.g. `test123`)
prints `[-] Access denied.` — demonstrated in the recording.

---

## 4. Which Instructions Were Modified to Bypass the Check

Two `jne` ("jump if not equal") instructions are responsible for sending
execution to the "Access denied" branch whenever a comparison fails:

| File offset | Original bytes          | Instruction            |
|-------------|--------------------------|-------------------------|
| `0x57f`     | `0f 85 a5 ff ff ff`       | `jne 0x14000112a`       |
| `0x58a`     | `0f 85 9a ff ff ff`       | `jne 0x14000112a`       |

Both were overwritten with 6 `0x90` (`nop` — "do nothing") bytes each:

| File offset | Patched bytes            | Instruction |
|-------------|---------------------------|-------------|
| `0x57f`     | `90 90 90 90 90 90`       | `nop` × 6   |
| `0x58a`     | `90 90 90 90 90 90`       | `nop` × 6   |

The `cmp` instructions immediately before each `jne` are left untouched —
they still execute and set CPU flags, but since nothing reads those flags
anymore (the jump that would have used them is gone), they have no effect
on control flow.

---

## 5. What Changed in the Patched Executable

With both `jne` instructions disabled, execution can no longer branch to
the "Access denied" path based on a failed comparison. After the (now
inert) comparisons, the code falls straight through to:

```asm
140001190: jmp 0x140001104   ; unconditional jump to the "granted" setup
```

which always prepares the `"[+] Access granted!\r\n"` message and writes it
to the console — **regardless of what was typed**, as long as at least one
byte was read (the `local_bc == 0` check for completely empty input is the
only one left intact, and was left as-is since "a password" implies typing
*something*).

Only these 12 bytes differ between `01-original.exe` and `01-patched.exe`;
every other byte in the file — headers, strings, all other code — is
identical.

**Verification**: demonstrated in the recording running `01-patched.exe`
multiple times with different arbitrary strings (`test123`, `hello`,
`1234`, etc.) — all result in `[+] Access granted!`.

---

## Tools Used

- **Kali Linux VM**: `file`, `objdump` (binutils), Ghidra 12.2
- **Windows VM**: CFF Explorer (PE header/import inspection), PowerShell
  (running and testing both executables)
- **Python 3**: decoding the little-endian password constant, writing the
  binary patch

## Files in this submission

- `01-original.exe` — untouched original binary (only accepts `youG0Tme`)
- `01-patched.exe` — patched binary (accepts any input)
- `password.txt` — recovered password, plain text
- `REPORT.md` — this document
- `screenshots/` — 11 annotated screenshots covering the full process
- `Reverse_enginnering.mp4` — full screen recording demonstrating the
  process and both executables' behavior

---

## Screen Recording

Due to file size limits, the full screen recording (`Reverse_enginnering.mp4`,
~300 MB) is hosted separately on Google Drive rather than included in this
zip:

**[https://drive.google.com/file/d/1sN-5f8MgYTwEx_LJ2zyd0UGtrSz7mnhx/view?usp=sharing]**
