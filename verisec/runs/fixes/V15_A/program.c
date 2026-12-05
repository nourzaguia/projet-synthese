#include "support.h"

#define ADDRSIZE  500
#define PSBUFSIZE BASE_SZ
#define MAXNAME   (4 * BASE_SZ / 5)

#define TRUE  1
#define FALSE 0

int main(void)
{
    char addr[ADDRSIZE];
    char pvpbuf[PSBUFSIZE];

    size_t addr_len = 0;
    size_t p = 0;
    size_t q = 0;
    int ch;

    /*
     * Read and terminate addr safely. getc() must return either EOF or a
     * value representable as an unsigned byte.
     */
    for (;;) {
        ch = getc();

        if (ch == EOF)
            break;

        if (ch < 0 || ch > 255)
            return 1;

        if (ch == EOS)
            break;

        if (addr_len >= (size_t)ADDRSIZE - 1)
            return 1;

        addr[addr_len++] = (char)(unsigned char)ch;
    }

    addr[addr_len] = EOS;

    /*
     * Copy addr into pvpbuf. A backslash immediately before '!' is removed;
     * other backslashes are preserved.
     */
    while (p < addr_len) {
        unsigned char current = (unsigned char)addr[p];

        if (current == '\\' &&
            p + 1 < addr_len &&
            (unsigned char)addr[p + 1] == '!') {
            current = '!';
            p += 2;
        } else {
            p++;
        }

        /*
         * Leave room for the terminator and enforce the configured maximum
         * output name length before writing.
         */
        if (q >= (size_t)MAXNAME ||
            q >= (size_t)PSBUFSIZE - 1) {
            return 1;
        }

        pvpbuf[q++] = (char)current;
    }

    pvpbuf[q] = EOS;

    return 0;
}
