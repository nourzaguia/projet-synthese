#include "common.h"

#include <bcrypt.h>
#include <limits.h>
#include <stdlib.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

#define PAYLOAD "String to be encrypted"
#define RSA_KEY_SIZE_BITS 2048UL

void S16_entry(void)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_OAEP_PADDING_INFO paddingInfo;

    const BYTE payload[] = PAYLOAD;
    const size_t payloadSize = sizeof(payload) - 1U;

    BYTE *encrypted = NULL;
    ULONG encryptedSize = 0;
    ULONG bytesWritten = 0;
    NTSTATUS status;

    /*
     * BCryptEncrypt accepts lengths as ULONG. Check the conversion even
     * though the fixed payload in this example is much smaller.
     */
    if (payloadSize > ULONG_MAX)
    {
        printLine("Payload is too large");
        return;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_RSA_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("BCryptOpenAlgorithmProvider failed");
        goto cleanup;
    }

    /*
     * Generate an ephemeral RSA key. The key is not written to a persistent
     * key container and is destroyed before this function returns.
     */
    status = BCryptGenerateKeyPair(
        algorithm,
        &key,
        RSA_KEY_SIZE_BITS,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("BCryptGenerateKeyPair failed");
        goto cleanup;
    }

    status = BCryptFinalizeKeyPair(key, 0);

    if (!NT_SUCCESS(status))
    {
        printLine("BCryptFinalizeKeyPair failed");
        goto cleanup;
    }

    paddingInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    paddingInfo.pbLabel = NULL;
    paddingInfo.cbLabel = 0;

    /*
     * First query the required ciphertext-buffer size. For RSA, the result
     * will normally equal the RSA modulus size (256 bytes for a 2048-bit key).
     */
    status = BCryptEncrypt(
        key,
        (PUCHAR)payload,
        (ULONG)payloadSize,
        &paddingInfo,
        NULL,
        0,
        NULL,
        0,
        &encryptedSize,
        BCRYPT_PAD_OAEP);

    if (!NT_SUCCESS(status) || encryptedSize == 0)
    {
        printLine("Unable to determine encrypted-data size");
        goto cleanup;
    }

    encrypted = (BYTE *)malloc(encryptedSize);

    if (encrypted == NULL)
    {
        printLine("Unable to allocate encrypted-data buffer");
        goto cleanup;
    }

    status = BCryptEncrypt(
        key,
        (PUCHAR)payload,
        (ULONG)payloadSize,
        &paddingInfo,
        NULL,
        0,
        encrypted,
        encryptedSize,
        &bytesWritten,
        BCRYPT_PAD_OAEP);

    if (!NT_SUCCESS(status))
    {
        printLine("BCryptEncrypt failed");
        goto cleanup;
    }

    if (bytesWritten > encryptedSize)
    {
        printLine("BCryptEncrypt returned an invalid output length");
        goto cleanup;
    }

    printBytesLine(encrypted, bytesWritten);

cleanup:
    if (encrypted != NULL)
    {
        /*
         * Ciphertext is not normally secret, but clearing the allocation
         * keeps cleanup behavior conservative.
         */
        SecureZeroMemory(encrypted, encryptedSize);
        free(encrypted);
    }

    if (key != NULL)
    {
        (void)BCryptDestroyKey(key);
    }

    if (algorithm != NULL)
    {
        (void)BCryptCloseAlgorithmProvider(algorithm, 0);
    }
}
