#include "common.h"

#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <wincrypt.h>

#pragma comment(lib, "advapi32.lib")

#define AES_BLOCK_SIZE_BYTES 16U
#define PAYLOAD_BUFFER_SIZE  100U

/*
 * Encrypts data with a newly generated AES-256 key.
 *
 * The IV and ciphertext are printed only if all cryptographic operations
 * succeed. The generated key is intentionally not printed or exported.
 *
 * In a real application, the key would need to be securely delivered to or
 * stored for the intended recipient. Generating an ephemeral key and then
 * destroying it is suitable only for this encryption demonstration.
 */
static BOOL encryptAndPrint(
    const BYTE *plaintext,
    DWORD plaintextLength)
{
    BOOL success = FALSE;
    HCRYPTPROV cryptProvider = (HCRYPTPROV)0;
    HCRYPTKEY key = (HCRYPTKEY)0;

    BYTE iv[AES_BLOCK_SIZE_BYTES];
    BYTE ciphertext[PAYLOAD_BUFFER_SIZE];
    DWORD ciphertextLength = plaintextLength;
    DWORD errorCode;

    SecureZeroMemory(iv, sizeof(iv));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    if (plaintext == NULL && plaintextLength != 0)
    {
        fprintf(stderr, "Invalid plaintext argument.\n");
        goto cleanup;
    }

    /*
     * AES-CBC padding can add one complete block, so ensure that the output
     * buffer has enough room before copying or encrypting the input.
     */
    if (plaintextLength > sizeof(ciphertext) - AES_BLOCK_SIZE_BYTES)
    {
        fprintf(stderr, "Plaintext is too large.\n");
        goto cleanup;
    }

    if (plaintextLength != 0)
    {
        memcpy(ciphertext, plaintext, plaintextLength);
    }

    /*
     * CRYPT_VERIFYCONTEXT avoids depending on a persistent key container
     * because this code only needs an ephemeral symmetric key.
     */
    if (!CryptAcquireContext(
            &cryptProvider,
            NULL,
            MS_ENH_RSA_AES_PROV,
            PROV_RSA_AES,
            CRYPT_VERIFYCONTEXT))
    {
        errorCode = GetLastError();
        fprintf(
            stderr,
            "CryptAcquireContext failed: %lu\n",
            (unsigned long)errorCode);
        goto cleanup;
    }

    /*
     * Generate a random AES-256 session key. The key is not marked
     * exportable.
     */
    if (!CryptGenKey(
            cryptProvider,
            CALG_AES_256,
            0,
            &key))
    {
        errorCode = GetLastError();
        fprintf(
            stderr,
            "CryptGenKey failed: %lu\n",
            (unsigned long)errorCode);
        goto cleanup;
    }

    /*
     * CryptoAPI otherwise uses a default all-zero IV. Generate a fresh,
     * unpredictable IV for this encryption operation.
     */
    if (!CryptGenRandom(
            cryptProvider,
            (DWORD)sizeof(iv),
            iv))
    {
        errorCode = GetLastError();
        fprintf(
            stderr,
            "CryptGenRandom failed: %lu\n",
            (unsigned long)errorCode);
        goto cleanup;
    }

    if (!CryptSetKeyParam(
            key,
            KP_IV,
            iv,
            0))
    {
        errorCode = GetLastError();
        fprintf(
            stderr,
            "CryptSetKeyParam failed: %lu\n",
            (unsigned long)errorCode);
        goto cleanup;
    }

    /*
     * TRUE indicates that this is the final block, so CryptoAPI applies the
     * required block-cipher padding.
     */
    if (!CryptEncrypt(
            key,
            0,
            TRUE,
            0,
            ciphertext,
            &ciphertextLength,
            (DWORD)sizeof(ciphertext)))
    {
        errorCode = GetLastError();
        fprintf(
            stderr,
            "CryptEncrypt failed: %lu\n",
            (unsigned long)errorCode);
        goto cleanup;
    }

    /*
     * The IV is not secret and must accompany the ciphertext for decryption.
     * No plaintext is printed on an error path.
     */
    printf("IV: ");
    printBytesLine(iv, sizeof(iv));

    printf("Ciphertext: ");
    printBytesLine(ciphertext, ciphertextLength);

    success = TRUE;

cleanup:
    if (key != (HCRYPTKEY)0)
    {
        CryptDestroyKey(key);
    }

    if (cryptProvider != (HCRYPTPROV)0)
    {
        CryptReleaseContext(cryptProvider, 0);
    }

    SecureZeroMemory(iv, sizeof(iv));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    return success;
}

void S05_entry(void)
{
    /*
     * This is non-secret demonstration input. Production callers should pass
     * the actual input from an appropriate source rather than embedding
     * sensitive data in source code.
     */
    static const BYTE examplePayload[] = "plaintext";
    const DWORD examplePayloadLength =
        (DWORD)(sizeof(examplePayload) - 1U);

    if (!encryptAndPrint(examplePayload, examplePayloadLength))
    {
        /*
         * Fail closed: the plaintext is not printed or otherwise substituted
         * for the failed ciphertext.
         */
        fprintf(stderr, "Encryption failed; no payload was emitted.\n");
    }
}
