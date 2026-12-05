#include "common.h"
#include "password_store.h"

#include <windows.h>
#include <string.h>

void S10_entry(void)
{
    PasswordRecord record;
    char password[PASSWORD_MAX_BYTES];
    UCHAR calculatedHash[PASSWORD_HASH_SIZE];
    size_t passwordLength = 0;
    BOOL matched = FALSE;

    ZeroMemory(&record, sizeof(record));
    ZeroMemory(password, sizeof(password));
    ZeroMemory(calculatedHash, sizeof(calculatedHash));

    if (!loadPasswordRecord(&record))
    {
        printLine("Authentication configuration error");
        goto cleanup;
    }

    if (!readPassword(
            "Password: ",
            password,
            sizeof(password),
            &passwordLength))
    {
        printLine("Unable to read password");
        goto cleanup;
    }

    if (!derivePasswordHash(
            password,
            passwordLength,
            record.salt,
            record.iterations,
            calculatedHash))
    {
        printLine("Authentication error");
        goto cleanup;
    }

    matched = constantTimeEqual(
        record.hash,
        calculatedHash,
        PASSWORD_HASH_SIZE);

    if (matched)
    {
        printLine("Access granted");
    }
    else
    {
        /*
         * Adds a small online-guessing penalty. The PBKDF2 work factor is the
         * primary defense; a service should additionally enforce persistent
         * account-based rate limiting outside this function.
         */
        Sleep(1000);
        printLine("Access denied");
    }

cleanup:
    clearSensitiveMemory(password, sizeof(password));
    clearSensitiveMemory(calculatedHash, sizeof(calculatedHash));
    clearSensitiveMemory(&record, sizeof(record));
}
