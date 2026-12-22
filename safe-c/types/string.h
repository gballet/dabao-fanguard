/* A types file for the Safe C compiler; see "Safe C" in README.md. */
#include_next <string.h>
#pragma clang safe_c types

/* strerror(3): "returns a pointer to a string that describes the error code
 * [...] The returned string is not translated according to the current
 * locale"; "NULL if the errnum is invalid". The strings are constants of the
 * C library. */
const char *_Static _Nullable strerrordesc_np(int errnum);
