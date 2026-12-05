#ifndef PASSWORD_STORE_H
#define PASSWORD_STORE_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>

#define PASSWORD_SALT_SIZE 16
#define PASSWORD_HASH_SIZE 32

/*
 * PBKDF2 is used because it is available through the Windows CNG API.
 * The iteration count should be periodically reviewed and increased.
 */
#define PASSWORD_DEFAULT_ITERATIONS 600000UL
#define PASSWORD_MIN_ITERATIONS     100000UL
#define PASSWORD_MAX_ITERATIONS     10000000UL

typedef struct PasswordRecord
{
    ULONG iterations;
    UCHAR salt[PASSWORD_SALT_SIZE];
    UCHAR hash[PASSWORD_HASH_SIZE];
} PasswordRecord;

BOOL derivePasswordHash(
    const char *password,
    size_t passwordLength,
    const UCHAR salt[PASSWORD_SALT_SIZE],
    ULONG iterations,
    UCHAR output[PASSWORD_HASH_SIZE]
);

BOOL loadPasswordRecord(PasswordRecord *record);

/*
 * Creates or replaces the password record and protects its directory with
 * an ACL. This function is intended to be called by an administrator.
 */
BOOL savePasswordRecord(const PasswordRecord *record);

BOOL constantTimeEqual(
    const UCHAR *left,
    const UCHAR *right,
    size_t length
);

#endif
