#ifndef COMMON_H
#define COMMON_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

void printLine(const char *text);
void printBytesLine(const BYTE *bytes, DWORD length);

/*
 * Encrypts the demonstration plaintext with AES-256-GCM.
 * The caller supplies exactly 32 bytes of random key material.
 */
BOOL M12_bUse(const BYTE cryptoKey[32]);

void M12_entry(void);

#ifdef __cplusplus
}
#endif

#endif
