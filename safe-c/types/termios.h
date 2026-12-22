/* A types file for the Safe C compiler; see "Safe C" in README.md. */
#include_next <termios.h>
#pragma clang safe_c types

/* termios(3): tcgetattr() "gets the parameters associated with the object
 * referred by fd and stores them in the termios structure referenced by
 * termios_p"; tcsetattr() sets them "from the termios structure referred to
 * by termios_p"; cfmakeraw() changes that structure. */
int tcgetattr(int fd, struct termios *termios_p);
int tcsetattr(int fd, int optional_actions, const struct termios *termios_p);
void cfmakeraw(struct termios *termios_p);
