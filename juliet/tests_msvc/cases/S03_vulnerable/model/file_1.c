// ===== file_1.c =====

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_KEY_SIZE       32U /* 256 bits */
#define GCM_NONCE_SIZE     12U /* Recommended size for GCM */
#define GCM_TAG_SIZE       16U /* 128-bit authentication tag */

static void printBytesLine(const BYTE *bytes, ULONG length)
{
    ULONG i;

    if (bytes == NULL)
    {
        return;
    }

    for (i = 0; i < length; ++i)
    {
        printf("%02X", bytes[i]);
    }

    putchar('\n');
}

static void printNtStatusError(const char *operation, NTSTATUS status)
{
    fprintf(
        stderr,
        "%s failed with NTSTATUS 0x%08lX\n",
        operation,
        (unsigned long)status);
}

void S03_entry(void)
{
    NTSTATUS status;
    BCRYPT_ALG_HANDLE hAlgorithm = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authenticationInfo;

    BYTE key[AES_KEY_SIZE] = {0};
    BYTE nonce[GCM_NONCE_SIZE] = {0};
    BYTE tag[GCM_TAG_SIZE] = {0};

    /*
     * Mutable plaintext buffer so that it can be cleared after use.
     * No terminating NUL is encrypted.
     */
    BYTE plaintext[] = {
        'S', 't', 'r', 'i', 'n', 'g', ' ',
        't', 'o', ' ',
        'b', 'e', ' ',
        'e', 'n', 'c', 'r', 'y', 'p', 't', 'e', 'd'
    };

    BYTE ciphertext[sizeof(plaintext)] = {0};

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    ULONG ciphertextLength = 0;

    /*
     * Generate a cryptographically random AES-256 key.
     *
     * This example uses an ephemeral key. A real application that needs to
     * decrypt the data later must store or transfer this key using an
     * appropriate key-management mechanism, such as a TPM, DPAPI, a KMS, or
     * a properly protected credential store. It must not be hard-coded or
     * logged.
     */
    status = BCryptGenRandom(
        NULL,
        key,
        sizeof(key),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printNtStatusError("BCryptGenRandom for key", status);
        goto cleanup;
    }

    /*
     * GCM requires a unique nonce for each encryption performed with a given
     * key. A fresh 96-bit random nonce is generated here.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printNtStatusError("BCryptGenRandom for nonce", status);
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &hAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printNtStatusError("BCryptOpenAlgorithmProvider", status);
        goto cleanup;
    }

    status = BCryptSetProperty(
        hAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printNtStatusError("BCryptSetProperty(BCRYPT_CHAIN_MODE_GCM)", status);
        goto cleanup;
    }

    status = BCryptGetProperty(
        hAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printNtStatusError("BCryptGetProperty(BCRYPT_OBJECT_LENGTH)", status);
        goto cleanup;
    }

    if (propertyLength != sizeof(keyObjectLength) || keyObjectLength == 0)
    {
        fprintf(stderr, "Invalid AES key-object length\n");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        fprintf(stderr, "Unable to allocate the AES key object\n");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        hAlgorithm,
        &hKey,
        keyObject,
        keyObjectLength,
        key,
        sizeof(key),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printNtStatusError("BCryptGenerateSymmetricKey", status);
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authenticationInfo);

    authenticationInfo.pbNonce = nonce;
    authenticationInfo.cbNonce = sizeof(nonce);
    authenticationInfo.pbTag = tag;
    authenticationInfo.cbTag = sizeof(tag);

    /*
     * AES-GCM encrypts and produces an authentication tag. GCM does not use
     * block padding, so the ciphertext has the same length as the plaintext.
     */
    status = BCryptEncrypt(
        hKey,
        plaintext,
        sizeof(plaintext),
        &authenticationInfo,
        NULL,
        0,
        ciphertext,
        sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printNtStatusError("BCryptEncrypt", status);
        goto cleanup;
    }

    if (ciphertextLength != sizeof(plaintext))
    {
        fprintf(stderr, "Unexpected AES-GCM ciphertext length\n");
        goto cleanup;
    }

    /*
     * The nonce and authentication tag are not secret and normally accompany
     * the ciphertext. The key must remain secret and therefore is not printed.
     */
    printf("Nonce:      ");
    printBytesLine(nonce, sizeof(nonce));

    printf("Ciphertext: ");
    printBytesLine(ciphertext, ciphertextLength);

    printf("Tag:        ");
    printBytesLine(tag, sizeof(tag));

cleanup:
    if (hKey != NULL)
    {
        BCryptDestroyKey(hKey);
        hKey = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (hAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        hAlgorithm = NULL;
    }

    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(plaintext, sizeof(plaintext));

    /*
     * These values are not secret, but clearing all temporary buffers avoids
     * retaining unnecessary data in this demonstration.
     */
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(tag, sizeof(tag));
}
