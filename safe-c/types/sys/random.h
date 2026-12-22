/* A types file for the Safe C compiler; see "Safe C" in README.md. */
#include_next <sys/random.h>
#pragma clang safe_c types

/* getrandom(2): "fills the buffer pointed to by buf with up to buflen random
 * bytes". */
ssize_t getrandom(void *__sized_by(buflen) buf, size_t buflen, unsigned int flags);
