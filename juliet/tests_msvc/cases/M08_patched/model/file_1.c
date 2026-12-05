#include "common.h"

#include <windows.h>
#include <stdio.h>
#include <string.h>

void M08_bUse(const char *password, size_t passwordLen);

#define M08_PASSWORD_BUFFER_SIZE 100

void M08_entry(void)
{
    char password[M08_PASSWORD_BUFFER_SIZE];
    size_t passwordLen;
    int hadNewline;
    int nextCharacter;

    SecureZeroMemory(password, sizeof(password));

    if (fgets(password, (int)sizeof(password), stdin) == NULL)
    {
        printLine("Failed to read the password");
        SecureZeroMemory(password, sizeof(password));
        return;
    }

    passwordLen = strlen(password);
    hadNewline = 0;

    if (passwordLen > 0 && password[passwordLen - 1] == '\n')
    {
        password[--passwordLen] = '\0';
        hadNewline = 1;
    }

    /*
     * Remove a possible carriage return. This supports input ending in
     * either LF or CRLF, including environments that do not translate
     * CRLF automatically.
     */
    if (passwordLen > 0 && password[passwordLen - 1] == '\r')
    {
        password[--passwordLen] = '\0';
    }

    /*
     * If fgets() did not read a newline, determine whether the input
     * exactly filled the buffer or was too long.
     */
    if (!hadNewline)
    {
        nextCharacter = getchar();

        if (nextCharacter != '\n' && nextCharacter != EOF)
        {
            /*
             * Consume the remainder so that it cannot affect a later read.
             */
            do
            {
                nextCharacter = getchar();
            }
            while (nextCharacter != '\n' && nextCharacter != EOF);

            printLine("Password is too long");
            SecureZeroMemory(password, sizeof(password));
            return;
        }
    }

    if (passwordLen == 0)
    {
        printLine("An empty password is not allowed");
        SecureZeroMemory(password, sizeof(password));
        return;
    }

    M08_bUse(password, passwordLen);

    /*
     * Do not leave the password in the caller's stack buffer.
     * SecureZeroMemory is intended not to be optimized away.
     */
    SecureZeroMemory(password, sizeof(password));
}
