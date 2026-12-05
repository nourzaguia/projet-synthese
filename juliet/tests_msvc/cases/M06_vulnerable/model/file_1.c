#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_KEY_SIZE       32U
#define GCM_NONCE_SIZE     12U
#define GCM_TAG_SIZE       16U

BOOL M06_bLoad(BYTE *cryptoKey, DWORD cryptoKeySize);

void M06_entry(void)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE hAlgorithm = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tagLengths;

    BYTE cryptoKey[AES_KEY_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE tag[GCM_TAG_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1U];

    PUCHAR keyObject = NULL;

    DWORD keyObjectLength = 0;
    DWORD bytesReturned = 0;
    DWORD ciphertextLength = 0;
    DWORD plaintextLength = (DWORD)(sizeof(plaintext) - 1U);

    NTSTATUS status;
    BOOL keyWasLoaded = FALSE;

    ZeroMemory(cryptoKey, sizeof(cryptoKey));
    ZeroMemory(nonce, sizeof(nonce));
    ZeroMemory(tag, sizeof(tag));
    ZeroMemory(ciphertext, sizeof(ciphertext));
    ZeroMemory(&tagLengths, sizeof(tagLengths));

    /*
     * Generate a fresh random AES-256 key. In an application that must later
     * decrypt this data, this function should instead retrieve the key from a
     * protected key store, such as a TPM, HSM, DPAPI-protected storage, or a
     * managed secrets service.
     */
    if (!M06_bLoad(cryptoKey, (DWORD)sizeof(cryptoKey)))
    {
        printLine("Unable to generate the encryption key");
        goto cleanup;
    }

    keyWasLoaded = TRUE;

    status = BCryptOpenAlgorithmProvider(
        &hAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (status != 0)
    {
        printLine("BCryptOpenAlgorithmProvider failed");
        goto cleanup;
    }

    status = BCryptSetProperty(
        hAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (status != 0)
    {
        printLine("Unable to select AES-GCM mode");
        goto cleanup;
    }

    /*
     * Verify that the provider supports a 16-byte authentication tag rather
     * than assuming that every possible provider does.
     */
    status = BCryptGetProperty(
        hAlgorithm,
        BCRYPT_AUTH_TAG_LENGTH,
        (PUCHAR)&tagLengths,
        (ULONG)sizeof(tagLengths),
        &bytesReturned,
        0);

    if (status != 0 || bytesReturned != sizeof(tagLengths))
    {
        printLine("Unable to obtain AES-GCM tag-length information");
        goto cleanup;
    }

    if (GCM_TAG_SIZE < tagLengths.dwMinLength ||
        GCM_TAG_SIZE > tagLengths.dwMaxLength ||
        (tagLengths.dwIncrement != 0 &&
         ((GCM_TAG_SIZE - tagLengths.dwMinLength) %
          tagLengths.dwIncrement) != 0))
    {
        printLine("The AES provider does not support a 16-byte GCM tag");
        goto cleanup;
    }

    status = BCryptGetProperty(
        hAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &bytesReturned,
        0);

    if (status != 0 ||
        bytesReturned != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Unable to obtain the AES key-object size");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Unable to allocate the AES key object");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        hAlgorithm,
        &hKey,
        keyObject,
        keyObjectLength,
        cryptoKey,
        (ULONG)sizeof(cryptoKey),
        0);

    /*
     * BCryptGenerateSymmetricKey has consumed the raw key bytes. The CNG key
     * handle retains the operational key, so erase the caller-owned copy now.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
    keyWasLoaded = FALSE;

    if (status != 0)
    {
        printLine("BCryptGenerateSymmetricKey failed");
        goto cleanup;
    }

    /*
     * A unique, unpredictable nonce is required for each encryption under a
     * given GCM key. Twelve bytes is the standard nonce size for AES-GCM.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status != 0)
    {
        printLine("Unable to generate the AES-GCM nonce");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = tag;
    authInfo.cbTag = (ULONG)sizeof(tag);

    /*
     * No padding flag is used with GCM. GCM ciphertext has the same length as
     * the plaintext; the authentication tag is returned separately.
     */
    status = BCryptEncrypt(
        hKey,
        (PUCHAR)plaintext,
        plaintextLength,
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (status != 0)
    {
        printLine("AES-GCM encryption failed");
        goto cleanup;
    }

    /*
     * The nonce and tag are not secrets. They must accompany the ciphertext
     * so that an authorized recipient can authenticate and decrypt it.
     */
    printLine("Nonce:");
    printBytesLine(nonce, (int)sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, (int)ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(tag, (int)sizeof(tag));

cleanup:
    if (hKey != NULL)
    {
        BCryptDestroyKey(hKey);
        hKey = NULL;
    }

    if (keyWasLoaded)
    {
        SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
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

    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
    SecureZeroMemory(&authInfo, sizeof(authInfo));
}
