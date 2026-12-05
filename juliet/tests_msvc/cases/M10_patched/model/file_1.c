#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include "common.h"

#include <windows.h>
#include <stdio.h>
#include <string.h>

#define PASSWORD_BUFFER_SIZE 128
#define MIN_PASSWORD_LENGTH  12

int M10_bUse(const unsigned char *password, size_t passwordLength);

void M10_entry(void)
{
    char password[PASSWORD_BUFFER_SIZE];
    char *newline;
    size_t passwordLength;
    int nextCharacter;
    int encryptionSucceeded;

    ZeroMemory(password, sizeof(password));

    if (fgets(password, (int)sizeof(password), stdin) == NULL)
    {
        printLine("Unable to read the encryption password");
        SecureZeroMemory(password, sizeof(password));
        return;
    }

    newline = strchr(password, '\n');

    if (newline != NULL)
    {
        *newline = '\0';
    }
    else
    {
        /*
         * Determine whether the line ended at EOF or was too long for the
         * buffer. This avoids silently encrypting with a truncated password.
         */
        nextCharacter = fgetc(stdin);

        if (nextCharacter != EOF && nextCharacter != '\n')
        {
            do
            {
                nextCharacter = fgetc(stdin);
            }
            while (nextCharacter != EOF && nextCharacter != '\n');

            printLine("Encryption password is too long");
            SecureZeroMemory(password, sizeof(password));
            return;
        }
    }

    /*
     * This is useful if stdin is opened in a mode where CRLF is not
     * automatically translated to LF.
     */
    passwordLength = strlen(password);

    if (passwordLength > 0 && password[passwordLength - 1] == '\r')
    {
        password[passwordLength - 1] = '\0';
        --passwordLength;
    }

    if (passwordLength < MIN_PASSWORD_LENGTH)
    {
        printLine("Encryption password must contain at least 12 characters");
        SecureZeroMemory(password, sizeof(password));
        return;
    }

    encryptionSucceeded = M10_bUse(
        (const unsigned char *)password,
        passwordLength);

    /*
     * Erase the password regardless of whether encryption succeeded.
     * SecureZeroMemory is used so that the compiler does not optimize away
     * the clearing operation.
     */
    SecureZeroMemory(password, sizeof(password));

    if (!encryptionSucceeded)
    {
        printLine("Encryption failed");
    }
}
