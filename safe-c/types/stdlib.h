/* A types file for the Safe C compiler; see "Safe C" in README.md. It comes
 * before the system's header, which has realpath() return a plain `char *`:
 * Safe C takes what it reads first. */
#pragma clang safe_c types

/* realpath(3): "If resolved_path is specified as NULL, then realpath() uses
 * malloc(3) to allocate a buffer [...] The caller should deallocate this
 * buffer using free(3)"; "If there is an error, it returns NULL". The path
 * that it returns is "a null-terminated string". */
char *__null_terminated _Owned _Nullable realpath(const char *path, char *_Nullable resolved_path);

#include_next <stdlib.h>
