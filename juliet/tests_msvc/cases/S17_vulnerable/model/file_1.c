#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>

#pragma comment(lib, "Bcrypt.lib")

#define PAYLOAD "String to be encrypted"
#define RSA_KEY_SIZE_BITS 3072

static void printBytesLine(const BYTE *data, ULONG dataLength)
{
    ULONG i;

    if (data == NULL)
    {
        return;
    }

    for (i = 0; i < dataLength; ++i)
    {
        printf("%02X", (unsigned int)data[i]);
    }

    putchar('\n');
}

static void printCryptoError(const char *operation, NTSTATUS status)
{
    fprintf(
        stderr,
        "%s failed with NTSTATUS 0x%08lX\n",
        operation,
        (unsigned long)status);
}

void S17_entry(void)
{
    static const BYTE payload[] = PAYLOAD;

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;

    BCRYPT_OAEP_PADDING_INFO paddingInfo;

    BYTE *ciphertext = NULL;
    ULONG ciphertextLength = 0;
    ULONG bytesWritten = 0;

    NTSTATUS status;
    BOOL success = FALSE;

    /*
     * Open the modern Windows CNG RSA provider.
     *
     * No persistent key container is created.
     */
    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_RSA_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printCryptoError("BCryptOpenAlgorithmProvider", status);
        goto cleanup;
    }

    /*
     * Generate a fresh RSA key pair using the operating system's
     * cryptographically secure random-number generator.
     *
     * In a real messaging or storage application, the recipient's public
     * key would normally be imported instead. The corresponding private
     * key must be retained by the recipient if the ciphertext needs to be
     * decrypted later.
     */
    status = BCryptGenerateKeyPair(
        algorithm,
        &key,
        RSA_KEY_SIZE_BITS,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printCryptoError("BCryptGenerateKeyPair", status);
        goto cleanup;
    }

    status = BCryptFinalizeKeyPair(key, 0);

    if (!BCRYPT_SUCCESS(status))
    {
        printCryptoError("BCryptFinalizeKeyPair", status);
        goto cleanup;
    }

    /*
     * Always use RSA-OAEP with SHA-256. There is no runtime branch that can
     * select legacy PKCS#1 v1.5 encryption padding.
     */
    paddingInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    paddingInfo.pbLabel = NULL;
    paddingInfo.cbLabel = 0;

    /*
     * First obtain the required ciphertext-buffer size.
     *
     * sizeof(payload) - 1 excludes the C string's terminating NUL byte.
     */
    status = BCryptEncrypt(
        key,
        (PUCHAR)payload,
        (ULONG)(sizeof(payload) - 1U),
        &paddingInfo,
        NULL,
        0,
        NULL,
        0,
        &ciphertextLength,
        BCRYPT_PAD_OAEP);

    if (!BCRYPT_SUCCESS(status))
    {
        printCryptoError("BCryptEncrypt(size query)", status);
        goto cleanup;
    }

    if (ciphertextLength == 0)
    {
        fputs("BCryptEncrypt returned an invalid ciphertext size\n", stderr);
        goto cleanup;
    }

    ciphertext = (BYTE *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        ciphertextLength);

    if (ciphertext == NULL)
    {
        fputs("Unable to allocate the ciphertext buffer\n", stderr);
        goto cleanup;
    }

    status = BCryptEncrypt(
        key,
        (PUCHAR)payload,
        (ULONG)(sizeof(payload) - 1U),
        &paddingInfo,
        NULL,
        0,
        ciphertext,
        ciphertextLength,
        &bytesWritten,
        BCRYPT_PAD_OAEP);

    if (!BCRYPT_SUCCESS(status))
    {
        printCryptoError("BCryptEncrypt", status);
        goto cleanup;
    }

    if (bytesWritten > ciphertextLength)
    {
        fputs("BCryptEncrypt returned an invalid output length\n", stderr);
        goto cleanup;
    }

    printBytesLine(ciphertext, bytesWritten);
    success = TRUE;

cleanup:
    if (ciphertext != NULL)
    {
        /*
         * Ciphertext is not secret, but clearing the allocation makes this
         * safe if the buffer is later reused for sensitive intermediate data.
         */
        SecureZeroMemory(ciphertext, ciphertextLength);
        HeapFree(GetProcessHeap(), 0, ciphertext);
    }

    if (key != NULL)
    {
        BCryptDestroyKey(key);
    }

    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    if (!success)
    {
        fputs("Encryption failed\n", stderr);
    }
}
