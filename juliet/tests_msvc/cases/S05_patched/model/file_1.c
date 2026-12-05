#include "common.h"

#include <windows.h>
#include <wincrypt.h>

#include <stdio.h>

#pragma comment(lib, "crypt32.lib")

#define PAYLOAD "plaintext"

int S05_entry(void)
{
    BYTE payload[] = PAYLOAD;

    DATA_BLOB plaintextBlob;
    DATA_BLOB protectedBlob = { 0, NULL };

    BOOL protectResult;
    DWORD protectError = ERROR_SUCCESS;
    int result = 0;

    /*
     * Exclude the terminating NUL byte because it is not part of the
     * plaintext data being protected.
     */
    plaintextBlob.pbData = payload;
    plaintextBlob.cbData = (DWORD)(sizeof(payload) - 1U);

    /*
     * DPAPI:
     * - uses keys managed by Windows rather than hardcoded key material;
     * - randomizes the protected output;
     * - includes an integrity check;
     * - binds the output to the current Windows user by default.
     *
     * CRYPTPROTECT_UI_FORBIDDEN prevents unexpected UI prompts. This is
     * important for unattended applications and services.
     */
    protectResult = CryptProtectData(
        &plaintextBlob,
        NULL,                       /* Do not store a description. */
        NULL,                       /* No additional entropy required. */
        NULL,
        NULL,
        CRYPTPROTECT_UI_FORBIDDEN,
        &protectedBlob
    );

    if (!protectResult)
    {
        protectError = GetLastError();
    }

    /*
     * Remove the plaintext copy from writable memory as soon as the
     * protection operation has finished.
     */
    SecureZeroMemory(payload, sizeof(payload));

    if (!protectResult)
    {
        fprintf(
            stderr,
            "CryptProtectData failed with Windows error %lu.\n",
            (unsigned long)protectError
        );
        goto cleanup;
    }

    /*
     * Never print the input buffer on failure. Only successfully protected
     * data reaches this point.
     */
    if (!printBytesLine(
            protectedBlob.pbData,
            (size_t)protectedBlob.cbData))
    {
        fprintf(stderr, "Failed to write protected data.\n");
        goto cleanup;
    }

    result = 1;

cleanup:
    if (protectedBlob.pbData != NULL)
    {
        /*
         * The protected data is not plaintext, but erase it anyway before
         * releasing the allocation to minimize residual sensitive data.
         */
        SecureZeroMemory(
            protectedBlob.pbData,
            (SIZE_T)protectedBlob.cbData
        );

        LocalFree(protectedBlob.pbData);
        protectedBlob.pbData = NULL;
        protectedBlob.cbData = 0;
    }

    /*
     * Wipe again so future changes cannot accidentally leave an early path
     * that retains the plaintext.
     */
    SecureZeroMemory(payload, sizeof(payload));

    return result;
}
