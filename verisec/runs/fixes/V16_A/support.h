#ifndef SUPPORT_H
#define SUPPORT_H

/*
 * Expose the POSIX.1-2008 realpath() interface, including support for a
 * NULL destination buffer.
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include <limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <unistd.h>

#ifndef EOS
#define EOS '\0'
#endif

#endif
