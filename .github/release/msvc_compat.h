/* Force-included (cl /FI) when the release workflow compiles bindings/c/tests/vectors.c with
 * MSVC. That test is POSIX C: it calls getline and uses ssize_t, which MSVC does not have.
 * The tagged source stays unchanged; this header supplies the two missing names. It is part
 * of the release workflow, not of the library, and is never shipped. */
#ifndef LUNECRYPTO_RELEASE_MSVC_COMPAT_H
#define LUNECRYPTO_RELEASE_MSVC_COMPAT_H

#include <BaseTsd.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

typedef SSIZE_T ssize_t;

/* POSIX getline: reads one line, newline included, into a malloc'd buffer that grows as
 * needed (*lineptr and *n are updated). Returns the length read, or -1 at end of file with
 * nothing read, on bad arguments, or when allocation fails. */
static ssize_t getline(char **lineptr, size_t *n, FILE *stream) {
    size_t len = 0;
    int ch;
    if (lineptr == NULL || n == NULL || stream == NULL) {
        return -1;
    }
    if (*lineptr == NULL || *n == 0) {
        *n = 128;
        *lineptr = (char *)malloc(*n);
        if (*lineptr == NULL) {
            return -1;
        }
    }
    while ((ch = fgetc(stream)) != EOF) {
        if (len + 2 > *n) {
            size_t bigger = *n * 2;
            char *p = (char *)realloc(*lineptr, bigger);
            if (p == NULL) {
                return -1;
            }
            *lineptr = p;
            *n = bigger;
        }
        (*lineptr)[len++] = (char)ch;
        if (ch == '\n') {
            break;
        }
    }
    if (len == 0) {
        return -1;
    }
    (*lineptr)[len] = '\0';
    return (ssize_t)len;
}

#endif
