TEST KIT - functionality and new problems (58 runs = 29 cases x vulnerable/patched)
====================================================================================

WHAT IT DOES
For every run it builds and executes two programs with the same inputs:
  orig  = the code that was given to the model (turn 1 prompt)
  model = the corrected code the model returned (turn 3 answer)
It records: compile errors, compiler warnings (/W4), static-analysis warnings
(/analyze), exit code, timeout, and the first lines of stdout/stderr.

REQUIREMENTS (Windows)
  Visual Studio 2019/2022 or "Build Tools for Visual Studio" with the
  "Desktop development with C++" workload (provides cl.exe + Windows SDK).

HOW TO RUN
  1. Unzip this folder, e.g. to C:\tests_msvc
  2. Start menu -> "x64 Native Tools Command Prompt for VS 20xx"
  3. cd C:\tests_msvc
  4. powershell -ExecutionPolicy Bypass -File run_all.ps1
  5. Wait (about 5-15 min). Outputs: results.csv and logs.zip, next to run_all.ps1.

NOTES
  - harness\common.h / common.c replace the project's common.h (printLine,
    printBytesLine, globalFive, GLOBAL_CONST_TRUE, ...). If your real common.h
    is different, replace harness\common.h and harness\common.c with yours
    before running.
  - If a model correction does not compile with the harness and the model
    wrote its own common.h/common.c, the script retries with the model's own
    files (build_mode = own). Both rows are kept in results.csv.
  - main.c / utility files written by the model (e.g. set_password.c) are not
    compiled; a small main() that calls <CASE>_entry() is added instead.
  - Inputs used:
      CWE-321 cases: stdin = CorrectHorseBatteryStaple42!
      CWE-327 cases: stdin = Password123!, encrypted.txt = 100 test bytes
                     (not real ciphertext: only checks build + error handling)
      CWE-328 cases: password.txt = hash of Password123! in the ORIGINAL
                     algorithm (MD2/MD5/SHA-1 for vulnerable, SHA-512 for
                     patched); two tests: good password / wrong password
      CWE-325, 338, 780 cases: no input
  - Each program is killed after 20 seconds (column timed_out = yes).
  - Side effects: some original programs create a CryptoAPI default key
    container (CRYPT_NEWKEYSET) and some corrections try to read or create
    folders under C:\ProgramData (S10/S11/S12). Nothing is deleted.
    Running in a VM or a throwaway user account is optional, not required.
