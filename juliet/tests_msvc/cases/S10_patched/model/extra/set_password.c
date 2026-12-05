#include "common.h"
#include "password_store.h"

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

int main(void)
{
    PasswordRecord record;
    char password[PASSWORD_MAX_BYTES];
    char confirmation[PASSWORD_MAX_BYTES];
    size_t passwordLength = 0;
    size_t confirmationLength = 0;
    int exitCode = 1;

    ZeroMemory(&record, sizeof(record));
    ZeroMemory(password, sizeof(password));
    ZeroMemory(confirmation, sizeof(confirmation));

    if (!readPassword(
            "New password: ",
            password,
            sizeof(password),
            &passwordLength))
    {
        fputs("Unable to read password.\n", stderr);
        goto cleanup;
    }

    if (passwordLength == 0)
    {
        fputs("The password must not be empty.\n", stderr);
        goto cleanup;
    }

    if (!readPassword(
            "Confirm password: ",
            confirmation,
            sizeof(confirmation),
            &confirmationLength))
    {
        fputs("Unable to read password confirmation.\n", stderr);
        goto cleanup;
    }

    if (passwordLength != confirmationLength ||
        !constantTimeEqual(
            (const UCHAR *)password,
            (const UCHAR *)confirmation,
            passwordLength))
    {
        fputs("Passwords do not match.\n", stderr);
        goto cleanup;
    }

    record.iterations = PASSWORD_DEFAULT_ITERATIONS;

    if (!BCRYPT_SUCCESS(BCryptGenRandom(
            NULL,
            record.salt,
            PASSWORD_SALT_SIZE,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
    {
        fputs("Unable to generate a cryptographic salt.\n", stderr);
        goto cleanup;
    }

    if (!derivePasswordHash(
            password,
            passwordLength,
            record.salt,
            record.iterations,
            record.hash))
    {
        fputs("Unable to derive the password hash.\n", stderr);
        goto cleanup;
    }

    /*
     * Run this utility elevated. It creates:
     *
     *   %ProgramData%\SecurePasswordVerifier\password.dat
     *
     * Users receive read access only; Administrators and SYSTEM receive full
     * access.
     */
    if (!savePasswordRecord(&record))
    {
        fprintf(
            stderr,
            "Unable to save password data; run as administrator "
            "(Windows error %lu).\n",
            GetLastError());
        goto cleanup;
    }

    printLine("Password updated successfully");
    exitCode = 0;

cleanup:
    clearSensitiveMemory(password, sizeof(password));
    clearSensitiveMemory(confirmation, sizeof(confirmation));
    clearSensitiveMemory(&record, sizeof(record));
    return exitCode;
}
