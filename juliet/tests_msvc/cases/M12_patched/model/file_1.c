#include "common.h"

#include <windows.h>
#include <stdio.h>
#include <string.h>

#define M12_PASSWORD_BUFFER_SIZE 100
#define M12_MIN_PASSWORD_LENGTH  12

BOOL M12_bUse(const char *cryptoKey, size_t cryptoKeyLen);

void M12_entry(void)
{
    char cryptoKeyBuffer[M12_PASSWORD_BUFFER_SIZE] = { 0 };
    size_t cryptoKeyLen;
    int character;
    BOOL newlineFound = FALSE;

    if (fgets(cryptoKeyBuffer,
              (int)sizeof(cryptoKeyBuffer),
              stdin) == NULL)
    {
        printLine("Unable to read the encryption password");
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    cryptoKeyLen = strlen(cryptoKeyBuffer);

    /*
     * Remove a newline only if one was actually read. Handle both
     * Unix LF and Windows CRLF line endings.
     */
    if (cryptoKeyLen > 0 &&
        cryptoKeyBuffer[cryptoKeyLen - 1] == '\n')
    {
        cryptoKeyBuffer[--cryptoKeyLen] = '\0';
        newlineFound = TRUE;

        if (cryptoKeyLen > 0 &&
            cryptoKeyBuffer[cryptoKeyLen - 1] == '\r')
        {
            cryptoKeyBuffer[--cryptoKeyLen] = '\0';
        }
    }

    /*
     * If no newline was read and stdin is not at EOF, the input did
     * not fit in the buffer. Reject it rather than silently using a
     * truncated password.
     */
    if (!newlineFound && !feof(stdin))
    {
        do
        {
            character = getchar();
        }
        while (character != '\n' && character != EOF);

        printLine("The encryption password is too long");
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    /*
     * This prevents empty and trivially short passwords. In a real
     * application, consider accepting a randomly generated key or
     * passphrase and applying an appropriate password policy.
     */
    if (cryptoKeyLen < M12_MIN_PASSWORD_LENGTH)
    {
        printLine("The encryption password must contain at least 12 characters");
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    if (!M12_bUse(cryptoKeyBuffer, cryptoKeyLen))
    {
        printLine("Encryption failed");
    }

    /*
     * Erase the password before the stack buffer goes out of scope.
     * SecureZeroMemory is designed not to be optimized away.
     */
    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
}
