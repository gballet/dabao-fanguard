/* A types file for the Safe C compiler; see "Safe C" in README.md. */
#include_next <signal.h>
#pragma clang safe_c types

/* sigaction(2): "If act is non-NULL, the new action for signal signum is
 * installed from act. If oldact is non-NULL, the previous action is saved in
 * oldact." It copies *act. */
int sigaction(int signum, const struct sigaction *_Nullable act, struct sigaction *_Nullable oldact);
