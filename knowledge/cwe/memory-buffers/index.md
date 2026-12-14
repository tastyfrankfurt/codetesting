# Memory Buffers

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Reads and writes outside a buffer's bounds in C and C++: stack overflow (CWE-121), heap
overflow (122), write-what-where (123), buffer underwrite (124), out-of-bounds read (125, parent of
126 and 127), wrong size calculation (131), inherently dangerous functions such as `gets` (242), over-read (126),
under-read (127), improper array index validation (129), off-by-one (193), wrong length
in path functions (785), length miscomputed from source not destination (805, 806),
missing null terminator (170), and wide versus narrow length mix-ups (135). Memory-safe
languages reach this family only through native code, `unsafe` blocks, `ctypes`, JNI or
array index exceptions.

## Sources

Two kinds of taint matter:
- **Size or index taint**: an untrusted number (`network-read`, `console-read`,
  `file-read`, `env-read` parsed to int) or a `random` or `boundary-value` number used as
  a length, count or index.
- **Content taint**: an untrusted string whose length decides how much is copied.
Fixed but wrong sizes are also sources here. Juliet's `declare_` and `alloca_` variants
use a buffer that is simply too small for a fixed 100-byte source.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `copies.md` | 120, 121, 122, 123, 131, 242, 787, 785, 805, 806 | memory-copy | Copies and writes larger than the destination |
| `indexes.md` | 124, 125, 126, 127, 129, 193 | array-index | Index and pointer arithmetic, off-by-one, over- and under-reads |
| `strings.md` | 170, 135, 464 | memory-copy | Terminators and wide versus narrow lengths |
| `../numeric/size-arithmetic.md` | 680, 839 | allocation | Sizes and indexes computed from numbers. Owned by numeric |
| `../dead-code/pointer-quality.md` | 467, 468, 469 | memory-copy | `sizeof` on a pointer, pointer scaling. Owned by dead-code |

## Juliet Cases Studied

CWE121_Stack_Based_Buffer_Overflow and CWE122_Heap_Based_Buffer_Overflow (`char_type_
overrun_memcpy`, `CWE805_char_declare_memcpy`, `CWE806_char_alloca_ncat`, `CWE131_
memcpy`, `CWE129_fgets`, `CWE193_char_ncpy`, `dest_char_alloca_cpy`), CWE123_Write_What_
Where_Condition, CWE124_Buffer_Underwrite, CWE126_Buffer_Overread, CWE127_Buffer_
Underread, CWE680_Integer_Overflow_to_Buffer_Overflow, CWE785_Path_Manipulation_Function_
Without_Max_Sized_Buffer. Java CWE129_Improper_Validation_of_Array_Index and
CWE193_Off_by_One_Error show the same index shapes ending in an exception.
