#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <stdio.h>

#pragma comment(lib, "Bcrypt.lib")

#define PAYLOAD "String to be encrypted"

#define AES_KEY_SIZE_BYTES 32U
#define GCM_NONCE_SIZE_BYTES 12U
#define GCM_TAG_SIZE_BYTES 16U

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

static void reportCryptoError(const char *operation, NTSTATUS status)
{
    fprintf(
        stderr,
        "%s failed with NTSTATUS 0x%08lX\n",
        operation,
        (unsigned long)status
    );
}

void S16_entry(void)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE keyHandle = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    BYTE key[AES_KEY_SIZE_BYTES];
    BYTE nonce[GCM_NONCE_SIZE_BYTES];
    BYTE authenticationTag[GCM_TAG_SIZE_BYTES];

    /*
     * AES-GCM ciphertext has the same length as the plaintext.
     * sizeof(PAYLOAD) includes the terminating null byte, which is not
     * encrypted here.
     */
    BYTE ciphertext[sizeof(PAYLOAD) - 1U];

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyResultLength = 0;

    ULONG plaintextLength = (ULONG)(sizeof(PAYLOAD) - 1U);
    ULONG ciphertextLength = 0;

    NTSTATUS status;
    BOOL encryptionSucceeded = FALSE;

    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    /*
     * Open the AES algorithm provider. CNG algorithm-provider handles do not
     * create persistent key containers.
     */
    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptOpenAlgorithmProvider", status);
        goto cleanup;
    }

    /*
     * Use authenticated AES-GCM rather than unauthenticated encryption.
     */
    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptSetProperty", status);
        goto cleanup;
    }

    /*
     * Determine how much provider-specific memory the key object requires.
     */
    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyResultLength,
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptGetProperty", status);
        goto cleanup;
    }

    if (propertyResultLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Invalid key-object length returned by crypto provider");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength
    );

    if (keyObject == NULL)
    {
        printLine("Unable to allocate the AES key object");
        goto cleanup;
    }

    /*
     * Generate a random AES-256 key. In a real application requiring later
     * decryption, this key must instead be retrieved from or stored in a
     * secure key-management system.
     */
    status = BCryptGenRandom(
        NULL,
        key,
        (ULONG)sizeof(key),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptGenRandom for key", status);
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithm,
        &keyHandle,
        keyObject,
        keyObjectLength,
        key,
        (ULONG)sizeof(key),
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptGenerateSymmetricKey", status);
        goto cleanup;
    }

    /*
     * Generate a unique random 96-bit GCM nonce. A nonce must never be reused
     * with the same AES-GCM key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptGenRandom for nonce", status);
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);

    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * No additional authenticated data is used in this example.
     */
    authInfo.pbAuthData = NULL;
    authInfo.cbAuthData = 0;

    status = BCryptEncrypt(
        keyHandle,
        (PUCHAR)PAYLOAD,
        plaintextLength,
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportCryptoError("BCryptEncrypt", status);
        goto cleanup;
    }

    if (ciphertextLength != plaintextLength)
    {
        printLine("Crypto provider returned an unexpected ciphertext length");
        goto cleanup;
    }

    encryptionSucceeded = TRUE;

    /*
     * The nonce and authentication tag are not secret and must accompany the
     * ciphertext for decryption and authentication.
     */
    printLine("Nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

cleanup:
    if (keyHandle != NULL)
    {
        BCryptDestroyKey(keyHandle);
        keyHandle = NULL;
    }

    /*
     * Erase raw key bytes and provider-specific key-object memory before
     * releasing them.
     */
    SecureZeroMemory(key, sizeof(key));

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        algorithm = NULL;
    }

    if (!encryptionSucceeded)
    {
        /*
         * Avoid retaining partial cryptographic output after failure.
         */
        SecureZeroMemory(nonce, sizeof(nonce));
        SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
        SecureZeroMemory(ciphertext, sizeof(ciphertext));

        printLine("Encryption failed");
    }
}
