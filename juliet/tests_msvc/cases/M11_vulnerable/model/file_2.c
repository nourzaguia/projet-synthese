#include "common.h"
#include "m11_crypto.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#define M11_GCM_NONCE_SIZE 12U
#define M11_GCM_TAG_SIZE   16U

BOOL M11_bUse(const M11_67_structType *myStruct)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    BYTE nonce[M11_GCM_NONCE_SIZE];
    BYTE authenticationTag[M11_GCM_TAG_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1U];

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    ULONG ciphertextLength = 0;

    NTSTATUS status;
    BOOL success = FALSE;

    ZeroMemory(nonce, sizeof(nonce));
    ZeroMemory(authenticationTag, sizeof(authenticationTag));
    ZeroMemory(ciphertext, sizeof(ciphertext));

    if (myStruct == NULL ||
        myStruct->structFirst == NULL ||
        myStruct->structFirstLength != M11_AES_KEY_SIZE)
    {
        printLine("Invalid AES-256 key");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error opening the AES algorithm provider");
        goto cleanup;
    }

    /*
     * GCM provides both encryption and authentication. This prevents
     * undetected modification of the ciphertext.
     */
    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error selecting AES-GCM mode");
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Error obtaining the AES key-object length");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Error allocating the AES key object");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithm,
        &key,
        keyObject,
        keyObjectLength,
        (PUCHAR)myStruct->structFirst,
        myStruct->structFirstLength,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error creating the AES key");
        goto cleanup;
    }

    /*
     * A fresh 96-bit nonce is generated for every encryption. Reusing a
     * nonce with the same GCM key would seriously compromise security.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error generating the AES-GCM nonce");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);

    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * No additional authenticated data is used in this example. Protocol
     * metadata can be supplied through authInfo.pbAuthData if necessary.
     */
    authInfo.pbAuthData = NULL;
    authInfo.cbAuthData = 0;

    status = BCryptEncrypt(
        key,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1U),
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error encrypting with AES-GCM");
        goto cleanup;
    }

    if (ciphertextLength != sizeof(ciphertext))
    {
        printLine("Unexpected AES-GCM ciphertext length");
        goto cleanup;
    }

    /*
     * The nonce and tag are not secrets. They must accompany the ciphertext
     * so that an authorized recipient can authenticate and decrypt it.
     */
    printLine("AES-GCM nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

    success = TRUE;

cleanup:
    if (key != NULL)
    {
        BCryptDestroyKey(key);
        key = NULL;
    }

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

    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(nonce, sizeof(nonce));

    return success;
}
