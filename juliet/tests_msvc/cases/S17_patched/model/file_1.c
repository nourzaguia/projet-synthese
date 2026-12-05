#include "common.h"

#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>

#pragma comment(lib, "Bcrypt.lib")

#define PAYLOAD "String to be encrypted"
#define RSA_KEY_SIZE_BITS 3072UL

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

static void reportCryptoError(const char *operation, NTSTATUS status)
{
    if (operation == NULL)
    {
        operation = "Cryptographic operation";
    }

    (void)fprintf(
        stderr,
        "%s failed with NTSTATUS 0x%08lX\n",
        operation,
        (unsigned long)status);
}

int S17_entry(void)
{
    static const BYTE payload[] = PAYLOAD;

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE keyPair = NULL;
    BCRYPT_OAEP_PADDING_INFO paddingInfo;

    BYTE *ciphertext = NULL;
    ULONG ciphertextLength = 0UL;
    ULONG bytesWritten = 0UL;

    NTSTATUS status;
    int result = 1;

    /*
     * Use the modern Cryptography API: Next Generation (CNG)
     * rather than creating a persistent legacy CryptoAPI container.
     */
    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_RSA_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptOpenAlgorithmProvider", status);
        goto cleanup;
    }

    /*
     * Generate a random RSA key pair. No password, hard-coded secret,
     * or predictable hash is used as key material.
     *
     * In a real message-delivery application, import the intended
     * recipient's authenticated public key instead.
     */
    status = BCryptGenerateKeyPair(
        algorithm,
        &keyPair,
        RSA_KEY_SIZE_BITS,
        0);

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptGenerateKeyPair", status);
        goto cleanup;
    }

    status = BCryptFinalizeKeyPair(keyPair, 0);

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptFinalizeKeyPair", status);
        goto cleanup;
    }

    paddingInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    paddingInfo.pbLabel = NULL;
    paddingInfo.cbLabel = 0UL;

    /*
     * First call obtains the exact output size. This avoids relying
     * on a fixed-size ciphertext buffer.
     */
    status = BCryptEncrypt(
        keyPair,
        (PUCHAR)payload,
        (ULONG)(sizeof(payload) - 1U),
        &paddingInfo,
        NULL,
        0UL,
        NULL,
        0UL,
        &ciphertextLength,
        BCRYPT_PAD_OAEP);

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptEncrypt size query", status);
        goto cleanup;
    }

    if (ciphertextLength == 0UL)
    {
        printLine("BCryptEncrypt returned an invalid ciphertext size");
        goto cleanup;
    }

    ciphertext = (BYTE *)malloc((size_t)ciphertextLength);

    if (ciphertext == NULL)
    {
        printLine("Unable to allocate the ciphertext buffer");
        goto cleanup;
    }

    status = BCryptEncrypt(
        keyPair,
        (PUCHAR)payload,
        (ULONG)(sizeof(payload) - 1U),
        &paddingInfo,
        NULL,
        0UL,
        ciphertext,
        ciphertextLength,
        &bytesWritten,
        BCRYPT_PAD_OAEP);

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptEncrypt", status);
        goto cleanup;
    }

    if (bytesWritten > ciphertextLength)
    {
        printLine("BCryptEncrypt returned an invalid output length");
        goto cleanup;
    }

    printBytesLine(ciphertext, (size_t)bytesWritten);
    result = 0;

cleanup:
    if (ciphertext != NULL)
    {
        /*
         * Ciphertext is not secret, but clearing the allocation makes
         * future modification less likely to leave sensitive data behind.
         */
        SecureZeroMemory(ciphertext, (SIZE_T)ciphertextLength);
        free(ciphertext);
    }

    if (keyPair != NULL)
    {
        (void)BCryptDestroyKey(keyPair);
    }

    if (algorithm != NULL)
    {
        (void)BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    return result;
}
