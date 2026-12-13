/*
 * What src/daemon.c shares with the part of fanguard that talks to the
 * system, which is src/linux.c (fanotify, /proc) or src/macos.c (Endpoint
 * Security, libproc): the settings, the profiles, the events that wait for
 * the dongle, and what the daemon asks of the system. Not part of the
 * interface with Zig; that is fanguard.h.
 */
#ifndef FG_DAEMON_H
#define FG_DAEMON_H

#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "fanguard.h"

struct fg_settings {
	const char *approver;
	const char *run_as; /* the user who sees the approver (for the GUI) */
	uid_t uid;
	gid_t gid;
	char *home;
	gid_t *groups;
	int ngroups;
	int timeout_s;
	int cache_s;
	bool recursive;
	const char *dongle;  /* serial device of the dongle, the only approver */
	const char *key_dir; /* holds PROFILE.pub for each profile */
};
extern struct fg_settings cfg;

/*
 * A group of watched files, with a key of its own on the dongle.
 *
 * On Linux each profile has fanotify groups of its own, so the descriptor an
 * event arrives on says which profile the file belongs to. That holds
 * wherever the file goes: a mark follows its file through links and renames,
 * and disappears with it. On macOS the paths of each profile are kept in
 * src/paths.zig. Either way, a file that ends up watched by two profiles
 * needs the approval of both.
 */
struct profile {
	const char *name;
#ifdef __linux__
	int fan_fd;   /* permission events */
	int notif_fd; /* reports new files and folders; -1 if unsupported */
#endif
	uint8_t pubkey[FG_PUBKEY_LEN]; /* the dongle's key for this profile */
};

extern struct profile profiles[FG_MAX_PROFILES];
extern size_t n_profiles;
extern pid_t self_pid;
extern volatile sig_atomic_t stop;

/* ------------------------------------------------------------------ util */

void logmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
int64_t now_ms(void);
/* Reads up to sz bytes of a small file such as /proc/PID/status. */
ssize_t read_small(const char *path, char *buf, size_t sz);
/* The target of a symlink such as /proc/self/fd/N, as a slice of buf. Sets
 * "?" and returns false if it cannot be read or does not fit. */
bool read_link(const char *path, char *buf, size_t sz, struct fg_str *out);
/* Only for strings this program built, or got NUL-terminated from libc. */
struct fg_str cstr(const char *s);
/* For log lines: file names can hold any byte, newlines included. Both
 * return the same static buffer, so use one of them once per logmsg() call,
 * and on the main thread only. */
const char *esc_str(struct fg_str s);
const char *esc(const char *s);

/* ---------------------------------------------------------------- events */

/* One open or exec of a watched file: the kernel holds the process until
 * fg_watch_respond() has answered. */
struct fg_event {
	const struct profile *profile;
	pid_t pid;
	bool is_exec;
	/* When the kernel stops waiting for the answer, on the clock of
	 * now_ms(); INT64_MAX if it waits for as long as it takes, as fanotify
	 * does. Endpoint Security kills a client that has not answered by then. */
	int64_t deadline;
#ifdef __APPLE__
	const void *msg;  /* the es_message_t, retained until it is answered */
	const void *file; /* the es_file_t in it that is watched */
	uint32_t later;   /* bit i: profiles[i] watches the file as well, and is
			   * asked once `profile` has approved */
#else
	int fd; /* the file, from fanotify */
#endif
};

/* Queues an event for the dongle's decision. If there is no memory left to
 * queue it, it is denied. */
void fg_event_push(struct fg_event ev);
/* Takes the next event that still waits for its answer off the queue. */
bool fg_event_pop(struct fg_event *out);

/* The running approver and everything it spawns must be answered at once:
 * they would otherwise wait on the very request they are showing, until the
 * timeout. It must not get at a watched file without a press, like anyone
 * else, so the answer is no. True, after logging it, if pid is one of them. */
bool fg_from_approver(pid_t pid);

/* Uses up one of the opens that an exec which was allowed has paid for (see
 * "exec follow-ups" in daemon.c), if process pid has one left in profile p
 * for that file. */
bool exec_grant_take(const struct profile *p, pid_t pid, dev_t dev, ino_t ino);

/* ---------------------------------------- the system: linux.c or macos.c */

/* Why fanguard must be root here, and what fg_watch_start() counts. */
extern const char fg_watch_needs_root[], fg_watch_unit[];

/* Gets ready to watch; nothing is watched yet. False, after saying why on
 * stderr, if this system does not let fanguard watch. */
bool fg_watch_init(void);
/* Watches, in profile p, a path named on the command line or in the
 * configuration file. False, after logging why, if it cannot be watched. */
bool fg_watch_path(const struct profile *p, const char *path);
/* Call once every path has been given. Returns how many fg_watch_unit there
 * are; or -1, after saying why on stderr, if nothing can be watched. */
int fg_watch_start(void);

/* The most descriptors that fg_watch_poll() fills. */
#define FG_WATCH_FDS (2 * FG_MAX_PROFILES)
/* Fills fds with the descriptors that events arrive on, and returns how
 * many that is. */
size_t fg_watch_poll(struct pollfd *fds);
/* Serves what was reported on those descriptors: answers the events that
 * can be answered at once, and queues the others with fg_event_push(). */
void fg_watch_serve(const struct pollfd *fds);
/* Is there more to do, whether or not a descriptor says so? */
bool fg_watch_busy(void);

/* The file of an event. False if it cannot be examined. */
bool fg_watch_stat(const struct fg_event *ev, struct stat *st);

/* Who opens what, as far as the system tells: the rest of a request. */
struct fg_access {
	struct fg_str path, exe, comm; /* "?" if unknown; see fg_request */
	uint64_t fsid;
	pid_t ppid;
	int64_t uid;
	char path_buf[PATH_MAX], exe_buf[PATH_MAX], comm_buf[64]; /* for the above */
};
/* Valid until the event is answered. False if the file cannot be examined. */
bool fg_watch_describe(const struct fg_event *ev, struct fg_access *a);

/* Answers the kernel, once for each event. */
void fg_watch_respond(const struct fg_event *ev, bool allow);
/* Denies every event that still waits, and stops watching: from here on
 * everything is allowed again. */
void fg_watch_stop(void);

/* The parent of a process, or -1. */
pid_t parent_of(pid_t pid);
/* The path of the executable that is running into exe[sz], NUL-terminated,
 * and which file that is. */
bool fg_self_exe(char *exe, size_t sz, struct stat *running);
/* What tells this machine from others, into buf: the "host" of a request.
 * Returns its length, 0 if there is none. */
size_t fg_host_id(char *buf, size_t sz);

#endif
