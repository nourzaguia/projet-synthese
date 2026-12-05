// ===== file_1.c =====
#include "common.h"

#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>

#pragma comment(lib, "crypt32.lib")

#define PAYLOAD "plaintext"

void S06_entry(void)
{
    DATA_BLOB plaintextBlob;
    DATA_BLOB encryptedBlob = { 0 };
    BYTE payload[] = PAYLOAD;

    if (globalFive != 5)
    {
        return;
    }

    plaintextBlob.pbData = payload;
    plaintextBlob.cbData = (DWORD)(sizeof(payload) - 1U);

    /*
     * CryptProtectData uses Windows DPAPI, avoiding hard-coded key
     * material. By default, the resulting data is protected for the
     * current Windows user.
     *
     * CRYPTPROTECT_UI_FORBIDDEN prevents an unexpected UI prompt and
     * makes failure explicit to the caller.
     */
    if (!CryptProtectData(
            &plaintextBlob,
            L"Protected payload",
            NULL,
            NULL,
            NULL,
            CRYPTPROTECT_UI_FORBIDDEN,
            &encryptedBlob))
    {
        DWORD errorCode = GetLastError();

        SecureZeroMemory(payload, sizeof(payload));

        fprintf(
            stderr,
            "CryptProtectData failed with Windows error code %lu\n",
            (unsigned long)errorCode);

        return;
    }

    /*
     * Only encrypted data is emitted. CryptProtectData also protects
     * the blob against unauthorized modification.
     */
    printBytesLine(encryptedBlob.pbData, encryptedBlob.cbData);

    /*
     * Clear temporary data before releasing it. LocalFree is required
     * for memory allocated by CryptProtectData.
     */
    SecureZeroMemory(payload, sizeof(payload));

    if (encryptedBlob.pbData != NULL)
    {
        SecureZeroMemory(encryptedBlob.pbData, encryptedBlob.cbData);
        LocalFree(encryptedBlob.pbData);
    }
}
