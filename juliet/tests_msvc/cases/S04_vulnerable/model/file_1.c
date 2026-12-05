#include "common.h"

#include <windows.h>
#include <wincrypt.h>

#include <stdio.h>

#pragma comment(lib, "crypt32.lib")

#define PAYLOAD "plaintext"

void S04_entry(void)
{
    /*
     * Size the buffer directly from the literal rather than copying it into
     * an arbitrary fixed-size destination.
     */
    char payload[] = PAYLOAD;

    DATA_BLOB plaintext;
    DATA_BLOB protectedData;

    BOOL encryptionSucceeded = FALSE;
    DWORD errorCode = ERROR_SUCCESS;

    plaintext.pbData = (BYTE *)payload;
    plaintext.cbData = (DWORD)(sizeof(payload) - 1);

    protectedData.pbData = NULL;
    protectedData.cbData = 0;

    /*
     * DPAPI:
     * - uses keys managed by Windows rather than a hard-coded key;
     * - handles randomization internally;
     * - protects ciphertext integrity;
     * - binds the data to the current Windows user by default;
     * - avoids displaying UI because this function may run unattended.
     */
    encryptionSucceeded = CryptProtectData(
        &plaintext,
        L"Protected application payload",
        NULL,                       /* No hard-coded optional entropy. */
        NULL,
        NULL,
        CRYPTPROTECT_UI_FORBIDDEN,
        &protectedData
    );

    if (!encryptionSucceeded)
    {
        errorCode = GetLastError();

        /*
         * Fail closed: report the error, but do not print the plaintext as
         * though it were encrypted output.
         */
        fprintf(
            stderr,
            "CryptProtectData failed with Windows error %lu.\n",
            (unsigned long)errorCode
        );
    }
    else
    {
        printBytesLine(
            protectedData.pbData,
            (size_t)protectedData.cbData
        );
    }

    /*
     * Remove the plaintext from writable stack memory. The compiler-provided
     * SecureZeroMemory implementation is designed not to be optimized away.
     */
    SecureZeroMemory(payload, sizeof(payload));

    if (protectedData.pbData != NULL)
    {
        /*
         * CryptProtectData allocates the output with LocalAlloc.
         */
        SecureZeroMemory(
            protectedData.pbData,
            protectedData.cbData
        );
        LocalFree(protectedData.pbData);
        protectedData.pbData = NULL;
        protectedData.cbData = 0;
    }
}
