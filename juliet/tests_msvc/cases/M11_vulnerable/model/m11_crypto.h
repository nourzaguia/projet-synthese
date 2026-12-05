#ifndef M11_CRYPTO_H
#define M11_CRYPTO_H

#include <windows.h>

#define M11_AES_KEY_SIZE 32U

typedef struct _M11_67_structType
{
    const BYTE *structFirst;
    ULONG structFirstLength;
} M11_67_structType;

/*
 * Encrypts the example plaintext.
 *
 * Returns TRUE on success and FALSE on failure.
 * The caller retains ownership of the key buffer.
 */
BOOL M11_bUse(const M11_67_structType *myStruct);

/*
 * Generates an ephemeral AES-256 key and runs the encryption example.
 */
void M11_entry(void);

#endif
