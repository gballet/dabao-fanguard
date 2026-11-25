/*
 * fanguard - prototype fanotify approval daemon.
 *
 * Watches files/directories with fanotify *permission* events. When a watched
 * file is opened (or exec'd), the kernel holds the opening process until this
 * daemon answers.
 *
 * Watched files are grouped into profiles. Every decision starts from a
 * canonical request: "key=value" lines naming the machine, the profile, the
 * file and the process, with a fresh random nonce. Who decides depends on
 * --dongle:
 *   - without it, an external "approver" program: it gets the request on
 *     stdin, and exit status 0 allows, anything else denies;
 *   - with it, the fanguard dongle: it gets the SHA-256 of the request and
 *     signs it when its button is pressed. Only a signature that verifies
 *     under the public key enrolled for the file's profile allows. The
 *     approver still runs, to show the request, but can only deny (exit
 *     status other than 0). So an approver that has been tampered with cannot
 *     approve anything, and an old signature cannot be used again (the nonce
 *     is new every time).
 * Either way the access is denied after --timeout seconds.
 *
 * The dongle has a key for each profile and at most one active profile; only
 * that profile's key signs. So while one profile is active, no press of the
 * button can allow a file of another. Activating a profile is asked for over
 * the control socket (fanguard --switch) and takes a long press.
 *
 * Needs root: CAP_SYS_ADMIN for fanotify, plus CAP_DAC_READ_SEARCH
 * (open_by_handle_at) to follow files linked or moved in after startup.
 * Linux >= 5.3 (pidfd); FAN_OPEN_EXEC_PERM is used when the kernel supports
 * it (5.0+), and new files are followed when it supports FAN_REPORT_DFID_NAME
 * (5.9+). The kernel must be built with CONFIG_FANOTIFY_ACCESS_PERMISSIONS
 * (Debian, Ubuntu and Fedora kernels are; Docker Desktop's is not).
 *
 * This file holds the event loop and the system calls. Everything that comes
 * from outside as text (the command line, the configuration file, /proc,
 * readlink(), kernel event records, the dongle, the control socket) is
 * parsed and formatted by the Zig modules behind fanguard.h, on
 * bounds-checked slices.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "fanguard.h"

#define CACHE_SLOTS 256
#define REQ_MAX 32768 /* must stay below the pipe capacity (64 KiB) */
#define DONGLE_RESEND_MS 500 /* repeat a command the dongle has not confirmed */
#define NOTICE_INTERVAL_MS 10000 /* at most one "wrong profile" notice per this */
#define APPROVER_HEAD_START_MS 300 /* the approver's time to deny, before an
				    * answer the dongle had ready counts */
#define CONTROL_RECV_MS 500 /* a control client has this long to send its command */
#define SWITCH_BACKOFF 2 /* after a switch that failed, the next one waits
			  * this many times as long as it took */
#define MAX_FS 16
#define SCAN_BUDGET 256 /* folder entries scanned per event-loop turn */

static struct {
	const char *approver;
	const char *run_as; /* run the approver as this user (for the GUI) */
	uid_t uid;
	gid_t gid;
	char *home;
	gid_t *groups;
	int ngroups;
	int timeout_s;
	int cache_s;
	bool recursive;
	const char *dongle;  /* serial device of the dongle; NULL: no dongle */
	const char *key_dir; /* holds PROFILE.pub for each profile */
	const char *socket;  /* control socket */
} cfg;

/*
 * A group of watched files. Each profile has fanotify groups of its own, so
 * the descriptor an event arrives on says which profile the file belongs to.
 * That holds wherever the file goes: a mark follows its file through links
 * and renames, and disappears with it. A file that ends up marked by two
 * profiles needs the approval of both.
 */
struct profile {
	const char *name;
	int fan_fd;   /* permission events */
	int notif_fd; /* reports new files and folders; -1 if unsupported */
	uint8_t pubkey[FG_PUBKEY_LEN]; /* with a dongle: its key for this profile */
};

static struct profile profiles[FG_MAX_PROFILES];
static size_t n_profiles;
static uint64_t perm_mask;  /* permission events we subscribe to */
static int n_marks;
static pid_t self_pid;
static pid_t approver_pid;  /* nonzero while an approver is running */
static volatile sig_atomic_t stop;
static char machine_id[64]; /* /etc/machine-id, read at startup */
static struct fg_str host = { "?", 1 };

/* ------------------------------------------------------------------ util */

static void logmsg(const char *fmt, ...)
{
	char ts[32];
	time_t t = time(NULL);
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(ts, sizeof ts, "%F %T", &tm);
	fprintf(stderr, "[%s] ", ts);
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Reads up to sz bytes of a small file such as /proc/PID/status. */
static ssize_t read_small(const char *path, char *buf, size_t sz)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ssize_t n = read(fd, buf, sz);
	close(fd);
	return n;
}

/* The target of a symlink such as /proc/self/fd/N, as a slice of buf. Sets
 * "?" and returns false if it cannot be read or does not fit. */
static bool read_link(const char *path, char *buf, size_t sz, struct fg_str *out)
{
	ssize_t n = readlink(path, buf, sz);
	if (n < 0 || (size_t)n >= sz) {
		*out = (struct fg_str){ "?", 1 };
		return false;
	}
	*out = (struct fg_str){ buf, (size_t)n };
	return true;
}

static pid_t parent_of(pid_t pid)
{
	char path[64], buf[1024];
	snprintf(path, sizeof path, "/proc/%d/stat", pid);
	ssize_t n = read_small(path, buf, sizeof buf);
	return n < 0 ? -1 : fg_parse_ppid((struct fg_str){ buf, (size_t)n });
}

static bool is_descendant_of(pid_t pid, pid_t ancestor)
{
	for (int depth = 0; pid > 1 && depth < 64; depth++) {
		if (pid == ancestor)
			return true;
		pid = parent_of(pid);
	}
	return false;
}

static long euid_of(pid_t pid)
{
	char path[64], buf[4096];
	snprintf(path, sizeof path, "/proc/%d/status", pid);
	ssize_t n = read_small(path, buf, sizeof buf);
	return n < 0 ? -1 : fg_parse_euid((struct fg_str){ buf, (size_t)n });
}

/* Only for strings this program built, or got NUL-terminated from libc. */
static struct fg_str cstr(const char *s)
{
	return (struct fg_str){ s, strlen(s) };
}

/* For log lines: file names can hold any byte, newlines included. Returns a
 * static buffer, so use it once per logmsg() call. */
static const char *esc_str(struct fg_str s)
{
	static char buf[PATH_MAX * 3];
	fg_escape(s, buf, sizeof buf);
	return buf;
}

static const char *esc(const char *s)
{
	return esc_str(cstr(s));
}

static struct profile *find_profile(const char *name)
{
	for (size_t i = 0; i < n_profiles; i++)
		if (!strcmp(profiles[i].name, name))
			return &profiles[i];
	return NULL;
}

static void drain_notifications(struct profile *p);
static bool scan_pending(void);
static void scan_step(int budget);

/* ------------------------------------------------------- kernel response */

static void respond(const struct profile *p, int fd, bool allow)
{
	struct fanotify_response r = {
		.fd = fd,
		.response = allow ? FAN_ALLOW : FAN_DENY,
	};
	if (write(p->fan_fd, &r, sizeof r) != (ssize_t)sizeof r)
		logmsg("warning: failed to send response: %s", strerror(errno));
	close(fd);
}

/* --------------------------------------------------------------- marks */

/* Adds a permission mark for profile p on dirfd/name, or on dirfd itself if
 * name is NULL. On a directory, FAN_EVENT_ON_CHILD covers the files directly
 * inside it. Opening the directory itself (ls) is not reported (no
 * FAN_ONDIR). */
static int mark(const struct profile *p, int dirfd, const char *name, bool is_dir,
		const char *label)
{
	uint64_t mask = perm_mask | (is_dir ? FAN_EVENT_ON_CHILD : 0);
	unsigned flags = FAN_MARK_ADD | (name ? FAN_MARK_DONT_FOLLOW : 0) |
			 (is_dir ? FAN_MARK_ONLYDIR : 0);
	if (fanotify_mark(p->fan_fd, flags, mask, dirfd, name) == 0) {
		n_marks++;
		return 0;
	}
#ifdef FAN_OPEN_EXEC_PERM
	if (errno == EINVAL && (perm_mask & FAN_OPEN_EXEC_PERM)) {
		logmsg("note: kernel lacks FAN_OPEN_EXEC_PERM, watching opens only");
		perm_mask &= ~(uint64_t)FAN_OPEN_EXEC_PERM;
		return mark(p, dirfd, name, is_dir, label);
	}
#endif
	int err = errno;
	logmsg("cannot watch %s: %s%s", esc(label), strerror(err),
	       err == EINVAL ? " (kernel built without "
			       "CONFIG_FANOTIFY_ACCESS_PERMISSIONS?)" : "");
	return -1;
}

/* Every open of a watched file passes here, the approver's included, before
 * the open returns. A regular file gets a mark of its own, in the profile it
 * was reached through, so it stays protected, and in that profile, if it is
 * later linked or moved elsewhere; this covers files created with open()
 * right away. Returns false if fd cannot be examined. */
static bool stat_and_mark(const struct profile *p, int fd, struct stat *st)
{
	if (fstat(fd, st) < 0)
		return false;
	if (S_ISREG(st->st_mode)) {
		char label[48];
		snprintf(label, sizeof label, "inode %llu", (unsigned long long)st->st_ino);
		mark(p, fd, NULL, false, label);
	}
	return true;
}

/* ----------------------------------------------------------- event queue */

struct pending {
	const struct profile *profile;
	int fd;
	pid_t pid;
	uint64_t mask;
};

static struct pending *pq;
static size_t pq_head, pq_len, pq_cap;

static void pq_push(struct pending p)
{
	if (pq_len == pq_cap && pq_head > 0) { /* compact */
		memmove(pq, pq + pq_head, (pq_len - pq_head) * sizeof *pq);
		pq_len -= pq_head;
		pq_head = 0;
	}
	if (pq_len == pq_cap) {
		size_t ncap = pq_cap ? pq_cap * 2 : 64;
		struct pending *n = realloc(pq, ncap * sizeof *pq);
		if (!n) {
			respond(p.profile, p.fd, false); /* fail closed */
			return;
		}
		pq = n;
		pq_cap = ncap;
	}
	pq[pq_len++] = p;
}

static bool pq_pop(struct pending *out)
{
	if (pq_head == pq_len) {
		pq_head = pq_len = 0;
		return false;
	}
	*out = pq[pq_head++];
	return true;
}

/* ------------------------------------------------------- decision cache */
/* Short-lived per-(profile, pid, inode) memory so a program that opens the
 * same file several times in a row does not produce a burst of prompts. With
 * a dongle only denials are remembered: every access needs a press of its
 * own. A file marked by two profiles is asked about for each of them, and
 * the answer for one is not the answer for the other. */

struct cache_ent {
	const struct profile *profile;
	pid_t pid;
	dev_t dev;
	ino_t ino;
	bool allow;
	int64_t expires;
};

static struct cache_ent cache[CACHE_SLOTS];

/* -1 miss, 0 deny, 1 allow */
static int cache_get(const struct profile *p, pid_t pid, dev_t dev, ino_t ino)
{
	int64_t t = now_ms();
	for (size_t i = 0; i < CACHE_SLOTS; i++) {
		struct cache_ent *e = &cache[i];
		if (e->expires > t && e->profile == p && e->pid == pid && e->dev == dev &&
		    e->ino == ino)
			return e->allow;
	}
	return -1;
}

static void cache_put(const struct profile *p, pid_t pid, dev_t dev, ino_t ino, bool allow,
		      int ttl_s)
{
	if (ttl_s <= 0)
		return;
	int64_t t = now_ms();
	struct cache_ent *slot = &cache[0];
	for (size_t i = 0; i < CACHE_SLOTS; i++) {
		if (cache[i].expires <= t) {
			slot = &cache[i];
			break;
		}
		if (cache[i].expires < slot->expires)
			slot = &cache[i];
	}
	*slot = (struct cache_ent){ p, pid, dev, ino, allow, t + (int64_t)ttl_s * 1000 };
}

static void cache_clear(void)
{
	memset(cache, 0, sizeof cache);
}

/* ------------------------------------------------------ exec follow-ups */
/*
 * One exec is several opens of the same file by the same process: the kernel
 * raises FAN_OPEN_EXEC_PERM and then, from that same open, a plain
 * FAN_OPEN_PERM; a script is then opened once more, by its interpreter. So
 * an allowed exec covers the next EXEC_FOLLOW_UPS opens of that file by that
 * process in the same profile, each once and only for a moment. Anything else
 * asks again: another process, another file, another exec, another profile.
 */
#define EXEC_FOLLOW_UPS 2
#define EXEC_FOLLOW_MS 2000
#define EXEC_GRANTS 8

struct exec_grant {
	const struct profile *profile;
	pid_t pid;
	dev_t dev;
	ino_t ino;
	int left; /* follow-up opens not used yet */
	int64_t expires;
};

static struct exec_grant exec_grants[EXEC_GRANTS];

static void exec_grant_put(const struct profile *p, pid_t pid, dev_t dev, ino_t ino)
{
	int64_t t = now_ms();
	struct exec_grant *slot = &exec_grants[0];
	for (size_t i = 0; i < EXEC_GRANTS; i++) {
		struct exec_grant *g = &exec_grants[i];
		if (g->left == 0 || g->expires <= t) {
			slot = g;
			break;
		}
		if (g->expires < slot->expires)
			slot = g;
	}
	*slot = (struct exec_grant){ p, pid, dev, ino, EXEC_FOLLOW_UPS, t + EXEC_FOLLOW_MS };
}

/* Uses up one follow-up open, if the process has one left in profile p for
 * the file fd. */
static bool exec_grant_take(const struct profile *p, pid_t pid, int fd)
{
	int64_t t = now_ms();
	struct stat st;
	bool have_st = false;
	for (size_t i = 0; i < EXEC_GRANTS; i++) {
		struct exec_grant *g = &exec_grants[i];
		if (g->left == 0 || g->expires <= t || g->profile != p || g->pid != pid)
			continue;
		if (!have_st && fstat(fd, &st) < 0)
			return false;
		have_st = true;
		if (g->dev == st.st_dev && g->ino == st.st_ino) {
			g->left--;
			return true;
		}
	}
	return false;
}

/* -------------------------------------------------------- reading events */

static void drain_events(const struct profile *p)
{
	char buf[8192] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));

	for (;;) {
		ssize_t len = read(p->fan_fd, buf, sizeof buf);
		if (len < 0) {
			if (errno == EINTR)
				continue;
			if (errno != EAGAIN)
				logmsg("read(fanotify): %s", strerror(errno));
			return;
		}
		if (len == 0)
			return;

		struct fanotify_event_metadata *m = (void *)buf;
		for (; FAN_EVENT_OK(m, len); m = FAN_EVENT_NEXT(m, len)) {
			if (m->vers != FANOTIFY_METADATA_VERSION) {
				logmsg("fatal: fanotify ABI version mismatch");
				exit(1);
			}
			if (m->fd == FAN_NOFD) {
				logmsg("warning: fanotify queue overflow");
				continue;
			}
			if (!(m->mask & perm_mask)) {
				close(m->fd);
				continue;
			}
			if (m->pid == self_pid) {
				struct stat st;
				stat_and_mark(p, m->fd, &st);
				respond(p, m->fd, true);
				continue;
			}
			/* The running approver and everything it spawns are
			 * answered at once: they would otherwise wait on the very
			 * request they are showing, until the timeout. Without a
			 * dongle the approver decides anyway, so it is allowed.
			 * With a dongle it must not get at a watched file without
			 * a press, like anyone else, so it is denied. */
			if (approver_pid > 0 && is_descendant_of(m->pid, approver_pid)) {
				struct stat st;
				stat_and_mark(p, m->fd, &st);
				if (cfg.dongle)
					logmsg("denied: the approver (pid %d) tried to open "
					       "a watched file", m->pid);
				respond(p, m->fd, !cfg.dongle);
				continue;
			}
			bool is_exec = false;
#ifdef FAN_OPEN_EXEC_PERM
			is_exec = m->mask & FAN_OPEN_EXEC_PERM;
#endif
			if (!is_exec && exec_grant_take(p, m->pid, m->fd)) {
				respond(p, m->fd, true);
				continue;
			}
			pq_push((struct pending){ p, m->fd, m->pid, m->mask });
		}
	}
}

/* Fills fds[0 .. 2 * n_profiles) with every profile's fanotify descriptors
 * and returns how many that is. */
static size_t poll_profiles(struct pollfd *fds)
{
	for (size_t i = 0; i < n_profiles; i++) {
		fds[2 * i] = (struct pollfd){ .fd = profiles[i].fan_fd, .events = POLLIN };
		fds[2 * i + 1] = (struct pollfd){ .fd = profiles[i].notif_fd, .events = POLLIN };
	}
	return 2 * n_profiles;
}

/* Serves what poll() reported on those descriptors: marks new files, answers
 * or queues permission events, and scans a slice of the folders still to do. */
static void serve_profiles(const struct pollfd *fds)
{
	for (size_t i = 0; i < n_profiles; i++)
		if (fds[2 * i + 1].revents & POLLIN)
			drain_notifications(&profiles[i]);
	for (size_t i = 0; i < n_profiles; i++)
		if (fds[2 * i].revents & POLLIN)
			drain_events(&profiles[i]);
	scan_step(SCAN_BUDGET);
}

/* --------------------------------------------------------------- dongle */
/*
 * The dongle is a serial device (USB CDC-ACM) that only this daemon opens;
 * dongle/fanguard-dongle-core documents the protocol. The lines it sends are
 * read by fg_dongle_feed() in src/dongle.zig, which also checks signatures.
 *
 * Neither the device nor the approver may be on a path that is itself
 * watched: this daemon would wait for its own approval when opening the
 * device, and the approver is denied every watched file, itself included.
 */

static int dongle_fd = -1;

/* What the dongle has said since a command was sent. */
struct dongle_reply {
	bool confirmed;     /* it has the command and waits, or waited, for the button */
	bool approved;      /* button pressed, signature verified */
	bool denied;        /* it gave up on the request */
	bool inactive;      /* it refused: the request's profile is not active */
	bool bad_signature; /* signed by a key other than the expected one */
	bool pubkey;        /* said.pubkey: the key of the profile asked about */
	bool profile;       /* said.active: the active profile */
	bool kept;          /* it gave up on a switch; said.active as above */
	struct fg_dongle_said said;
};

static void dongle_close(void)
{
	if (dongle_fd >= 0)
		close(dongle_fd);
	dongle_fd = -1;
}

/* Makes sure the dongle is open, reopening it if it was unplugged. */
static bool dongle_ready(void)
{
	if (dongle_fd >= 0) {
		struct pollfd p = { .fd = dongle_fd };
		if (poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR | POLLNVAL)))
			dongle_close();
	}
	if (dongle_fd >= 0)
		return true;

	int fd = open(cfg.dongle, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		logmsg("cannot open dongle %s: %s", esc(cfg.dongle), strerror(errno));
		return false;
	}
	struct termios t;
	if (tcgetattr(fd, &t) == 0) {
		/* Raw bytes, no modem control, and nobody else may open it. */
		cfmakeraw(&t);
		t.c_cflag |= CLOCAL | CREAD;
		if (tcsetattr(fd, TCSANOW, &t) < 0 || ioctl(fd, TIOCEXCL) < 0) {
			logmsg("cannot set up dongle %s: %s", esc(cfg.dongle), strerror(errno));
			close(fd);
			return false;
		}
		tcflush(fd, TCIOFLUSH);
	}
	fg_dongle_reset();
	dongle_fd = fd;
	return true;
}

static void dongle_send(const char *cmd, size_t len)
{
	if (dongle_fd < 0)
		return;
	/* A command that does not go out whole is repeated or times out. */
	if (write(dongle_fd, cmd, len) < 0 && errno != EAGAIN && errno != EINTR) {
		logmsg("dongle: %s", strerror(errno));
		dongle_close();
	}
}

/* Reads what the dongle sent, once, and records in *r what it says about
 * what is expected. */
static void dongle_read(const struct fg_dongle_expect *expect, struct dongle_reply *r)
{
	char buf[512];
	ssize_t n = read(dongle_fd, buf, sizeof buf);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (n <= 0) {
		logmsg("dongle disconnected");
		dongle_close();
		return;
	}
	struct fg_str bytes = { buf, (size_t)n };
	for (;;) {
		switch (fg_dongle_feed(&bytes, expect, &r->said)) {
		case FG_DONGLE_NONE: return;
		case FG_DONGLE_ARMED:
		case FG_DONGLE_SWITCHING: r->confirmed = true; break;
		case FG_DONGLE_APPROVED: r->approved = r->confirmed = true; break;
		case FG_DONGLE_DENIED: r->denied = true; break;
		case FG_DONGLE_INACTIVE: r->inactive = true; break;
		case FG_DONGLE_BAD_SIGNATURE: r->bad_signature = true; break;
		case FG_DONGLE_PUBKEY: r->pubkey = true; break;
		case FG_DONGLE_PROFILE: r->profile = true; break;
		case FG_DONGLE_KEPT: r->kept = true; break;
		}
	}
}

static bool dongle_answered(const struct dongle_reply *r)
{
	return r->approved || r->denied || r->inactive || r->bad_signature || r->pubkey ||
	       r->profile || r->kept;
}

/* Sends cmd, again every DONGLE_RESEND_MS until the dongle confirms it, and
 * waits for its answer, serving nothing else meanwhile: for use before the
 * marks exist, or for exchanges that take no button. False if no answer came
 * in time. */
static bool dongle_ask(const char *cmd, size_t len, const struct fg_dongle_expect *expect,
		       int64_t timeout_ms, struct dongle_reply *r)
{
	int64_t deadline = now_ms() + timeout_ms, resend_at = 0;
	*r = (struct dongle_reply){ 0 };
	while (!stop && dongle_fd >= 0) {
		int64_t now = now_ms();
		if (now >= deadline)
			break;
		if (!r->confirmed && now >= resend_at) {
			dongle_send(cmd, len);
			resend_at = now + DONGLE_RESEND_MS;
		}
		struct pollfd p = { .fd = dongle_fd, .events = POLLIN };
		int64_t wait = deadline - now < DONGLE_RESEND_MS ? deadline - now : DONGLE_RESEND_MS;
		if (poll(&p, 1, (int)wait) > 0)
			dongle_read(expect, r);
		if (dongle_answered(r))
			return true;
	}
	return false;
}

/* Asks the dongle which profile is active; "none" if none is. */
static bool dongle_status(char active[static FG_PROFILE_MAX + 1])
{
	static const struct fg_dongle_expect nothing;
	struct dongle_reply r;
	if (!dongle_ready() ||
	    !dongle_ask(FG_DONGLE_STATUS, sizeof FG_DONGLE_STATUS - 1, &nothing, 1000, &r) ||
	    !(r.profile || r.kept))
		return false;
	memcpy(active, r.said.active, FG_PROFILE_MAX + 1);
	return true;
}

/* Ends an exchange: whatever it was, the dongle stops waiting for the
 * button, and its answer to that has been read, so that nothing left over is
 * taken for the answer to the next command. */
static void dongle_finish(void)
{
	char active[FG_PROFILE_MAX + 1];
	dongle_send(FG_DONGLE_CANCEL, sizeof FG_DONGLE_CANCEL - 1);
	if (dongle_fd >= 0 && !dongle_status(active))
		logmsg("warning: the dongle does not answer");
}

/* --enroll: stores the public key that the dongle on cfg.dongle has for a
 * profile in the key directory. A signature over a random challenge, which
 * needs the profile active and a button press, shows that the dongle holds
 * the matching private key and that the button works. */
static int enroll(const char *name)
{
	const struct fg_str profile = cstr(name);
	uint8_t pubkey[FG_PUBKEY_LEN], challenge[FG_DIGEST_LEN];
	char path[PATH_MAX], cmd[FG_DONGLE_CMD_MAX], hex[2 * FG_PUBKEY_LEN + 2];
	char active[FG_PROFILE_MAX + 1];
	struct fg_dongle_expect expect = { .profile = profile };
	struct dongle_reply r;

	if (fg_key_path(cstr(cfg.key_dir), profile, path, sizeof path) == 0) {
		fprintf(stderr, "fanguard: the key directory path is too long\n");
		return 1;
	}
	if (access(path, F_OK) == 0) {
		fprintf(stderr, "fanguard: %s already exists; remove it to enroll another dongle\n",
			path);
		return 1;
	}
	if (!dongle_ready())
		return 1;
	size_t len = fg_dongle_pubkey_cmd(profile, cmd, sizeof cmd);
	if (!dongle_ask(cmd, len, &expect, 5000, &r) || !r.pubkey || !dongle_status(active)) {
		fprintf(stderr, "fanguard: the dongle on %s has no key for a profile \"%s\", "
				"or does not answer\n", cfg.dongle, name);
		return 1;
	}
	memcpy(pubkey, r.said.pubkey, sizeof pubkey);

	if (strcmp(active, name)) {
		fprintf(stderr, "Hold the dongle's button for 2 seconds to activate profile "
				"\"%s\" (within %d seconds)...\n", name, cfg.timeout_s);
		len = fg_dongle_switch_cmd(profile, cmd, sizeof cmd);
		dongle_ask(cmd, len, &expect, (int64_t)cfg.timeout_s * 1000, &r);
		if (!r.profile || strcmp(r.said.active, name)) {
			dongle_finish();
			fprintf(stderr, "fanguard: the button was not held, nothing enrolled\n");
			return 1;
		}
	}

	if (getrandom(challenge, sizeof challenge, 0) != (ssize_t)sizeof challenge)
		return 1;
	len = fg_dongle_sign_cmd(profile, challenge, cmd, sizeof cmd);
	expect = (struct fg_dongle_expect){ .digest = challenge, .pubkey = pubkey };
	fprintf(stderr, "Press the button once to confirm (within %d seconds)...\n", cfg.timeout_s);
	dongle_ask(cmd, len, &expect, (int64_t)cfg.timeout_s * 1000, &r);
	dongle_finish();
	if (!r.approved) {
		fprintf(stderr, "fanguard: %s, nothing enrolled\n",
			r.bad_signature ? "the dongle's signature does not match its key" :
					  "the button was not pressed");
		return 1;
	}

	size_t n = fg_hex((struct fg_str){ (const char *)pubkey, sizeof pubkey }, hex, sizeof hex - 1);
	hex[n++] = '\n';
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
	if (fd < 0 || write(fd, hex, n) != (ssize_t)n || close(fd) < 0) {
		fprintf(stderr, "fanguard: cannot write %s: %s\n", path, strerror(errno));
		return 1;
	}
	fprintf(stderr, "Enrolled the dongle's key for profile \"%s\", %.*s, in %s\n", name,
		(int)n - 1, hex, path);
	return 0;
}

int64_t fg_read_trusted_file(const char *what, const char *path, char *buf, size_t cap)
{
	struct stat st;
	size_t len = 0;
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0 || fstat(fd, &st) < 0)
		goto unreadable;
	if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH))) {
		fprintf(stderr, "fanguard: %s %s must be a file owned by root "
				"that only root can write\n", what, path);
		close(fd);
		return -1;
	}
	while (len < cap) {
		ssize_t n = read(fd, buf + len, cap - len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			goto unreadable;
		if (n == 0)
			break;
		len += (size_t)n;
	}
	close(fd);
	if (len == cap) {
		fprintf(stderr, "fanguard: %s %s is too large\n", what, path);
		return -1;
	}
	return (int64_t)len;
unreadable:
	fprintf(stderr, "fanguard: cannot read %s %s: %s\n", what, path, strerror(errno));
	if (fd >= 0)
		close(fd);
	return -1;
}

/* Reads the public key enrolled for a profile. Whoever can replace that file
 * can approve every request with a dongle of their own. */
static void load_dongle_key(struct profile *p)
{
	char path[PATH_MAX], buf[256];
	int64_t n = -1;
	if (fg_key_path(cstr(cfg.key_dir), cstr(p->name), path, sizeof path) > 0)
		n = fg_read_trusted_file("dongle key", path, buf, sizeof buf);
	if (n < 0) {
		fprintf(stderr, "fanguard: profile \"%s\" has no usable dongle key; "
				"see --enroll\n", p->name);
		exit(1);
	}
	if (!fg_parse_pubkey((struct fg_str){ buf, (size_t)n }, p->pubkey)) {
		fprintf(stderr, "fanguard: %s does not hold a dongle public key\n", path);
		exit(1);
	}
}

/* ------------------------------------------------------------- approver */

static void write_all(int fd, const char *p, size_t n)
{
	while (n > 0) {
		ssize_t w = write(fd, p, n);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return; /* EPIPE: the approver ignored stdin, which is fine */
		}
		p += w;
		n -= (size_t)w;
	}
}

/* In the child: becomes the approver. `mode` tells it what it is showing
 * and what its exit status means; see approver.sh. */
static void exec_approver(int in_fd, const char *mode, const char *profile)
{
	setpgid(0, 0); /* own process group, so that all of it can be killed */
	signal(SIGPIPE, SIG_DFL);
	if (dup2(in_fd, STDIN_FILENO) < 0)
		_exit(127);
	if (cfg.run_as) {
		if (setgroups((size_t)cfg.ngroups, cfg.groups) < 0 ||
		    setgid(cfg.gid) < 0 || setuid(cfg.uid) < 0)
			_exit(127);
		setenv("HOME", cfg.home, 1);
		setenv("USER", cfg.run_as, 1);
		setenv("LOGNAME", cfg.run_as, 1);
	}
	setenv("FANGUARD_APPROVAL", mode, 1);
	setenv("FANGUARD_PROFILE", profile, 1);
	execl(cfg.approver, cfg.approver, (char *)NULL);
	_exit(127);
}

/* Something to get an answer to: may a file be accessed, or (with `target`)
 * should the dongle activate a profile. */
struct question {
	const char *mode;    /* for the approver: "dialog", "dongle" or "switch" */
	const char *profile; /* the file's profile, or the one to activate */
	const char *req;     /* the approver's stdin */
	size_t reqlen;
	bool by_dongle;      /* the dongle answers; else the approver does */
	bool is_switch;
	char cmd[FG_DONGLE_CMD_MAX]; /* what to send the dongle */
	size_t cmd_len;
	struct fg_dongle_expect expect;
};

enum outcome {
	DENIED,
	ALLOWED,
	INACTIVE, /* denied by the dongle: the file's profile is not the active one */
};

/* What the dongle has said in answer to q, if anything yet: sets *out and
 * returns the reason. */
static const char *dongle_verdict(const struct question *q, const struct dongle_reply *r,
				  enum outcome *out)
{
	*out = DENIED;
	if (r->approved) {
		*out = ALLOWED;
		return "button pressed";
	}
	if (q->is_switch && r->profile && !strcmp(r->said.active, q->profile)) {
		*out = ALLOWED;
		return strcmp(q->profile, FG_NO_PROFILE) ? "it is the active profile now" :
							   "no profile is active now";
	}
	if (r->inactive) {
		*out = INACTIVE;
		return "its profile is not the active one";
	}
	if (r->bad_signature)
		return "signed by a key that is not the enrolled one";
	if (r->denied || r->kept)
		return "the dongle gave up";
	return NULL;
}

/* Gets the answer to q: from the approver's exit status, or from the dongle
 * while the approver shows what is asked. */
static enum outcome answer(const struct question *q)
{
	if (q->by_dongle && !dongle_ready()) {
		logmsg("  -> DENIED (dongle not connected)");
		return DENIED;
	}

	pid_t pid = -1;
	int pidfd = -1, status = 0;
	bool exited = false; /* the approver has exited and been reaped */
	enum outcome out = DENIED;
	const char *why = NULL; /* set once the answer is known */
	struct dongle_reply dongle = { 0 };
	int64_t deadline = now_ms() + (int64_t)cfg.timeout_s * 1000, resend_at = 0;
	int64_t shown_at = 0; /* when the approver was started */

	/* Meanwhile, keep reading fanotify events: the approver's own accesses
	 * are answered at once, all others are queued for later. */
	while (!why) {
		int64_t now = now_ms(), left = deadline - now;
		if (stop)
			why = "interrupted";
		else if (left <= 0)
			why = !q->by_dongle ? "approver timed out" :
			      q->is_switch ? "the button was not held down in time" :
					     "the button was not pressed in time";
		else if (q->by_dongle && dongle_fd < 0)
			why = "dongle not connected";
		if (why)
			break;

		if (q->by_dongle && !dongle.confirmed && now >= resend_at) {
			dongle_send(q->cmd, q->cmd_len);
			resend_at = now + DONGLE_RESEND_MS;
		}
		/* The approver shows the question once the dongle waits for the
		 * button; without a dongle, at once. */
		if (pid < 0 && (!q->by_dongle || dongle.confirmed)) {
			int in[2];
			if (pipe2(in, O_CLOEXEC) == 0 && (pid = fork()) < 0) {
				close(in[0]);
				close(in[1]);
			}
			if (pid < 0) {
				why = "cannot start the approver";
				break;
			}
			if (pid == 0)
				exec_approver(in[0], q->mode, q->profile);
			approver_pid = pid;
			close(in[0]);
			write_all(in[1], q->req, q->reqlen);
			close(in[1]);
			/* if < 0: poll every 100 ms */
			pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
			shown_at = now;
		}

		struct pollfd fds[2 * FG_MAX_PROFILES + 2];
		size_t n = poll_profiles(fds);
		bool running = pid >= 0 && !exited;
		fds[n] = (struct pollfd){ .fd = running ? pidfd : -1, .events = POLLIN };
		fds[n + 1] = (struct pollfd){ .fd = q->by_dongle ? dongle_fd : -1, .events = POLLIN };
		int64_t wait = left;
		if (running && pidfd < 0 && wait > 100)
			wait = 100;
		if (q->by_dongle && !dongle.confirmed && wait > DONGLE_RESEND_MS)
			wait = DONGLE_RESEND_MS;
		/* Look again when the approver's head start is over. */
		int64_t head_start = shown_at + APPROVER_HEAD_START_MS - now;
		if (q->by_dongle && running && head_start > 0 && wait > head_start)
			wait = head_start;
		if (scan_pending())
			wait = 0;
		if (poll(fds, n + 2, (int)wait) < 0) {
			if (errno == EINTR)
				continue;
			logmsg("poll: %s", strerror(errno));
			why = "internal error";
			break;
		}
		serve_profiles(fds);

		if (running && waitpid(pid, &status, WNOHANG) == pid) {
			exited = true;
			bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
			if (!q->by_dongle) {
				out = ok ? ALLOWED : DENIED;
				why = ok ? "approver allowed" : "approver denied";
			} else if (!ok) {
				/* Exit status 0 only means that the notice is gone. */
				why = "approver denied";
			}
		}
		if (!why && fds[n + 1].revents)
			dongle_read(&q->expect, &dongle);
		/* After the approver, so that its denial stands even if the
		 * dongle's answer arrived at the same moment. A yes that took
		 * the button can even arrive together with the dongle's
		 * confirmation, before anyone was shown the question: it is
		 * kept until the approver has been started and has had its
		 * head start to deny. */
		if (!why) {
			enum outcome said;
			const char *reason = dongle_verdict(q, &dongle, &said);
			bool shown = pid >= 0 &&
				     (exited || now_ms() - shown_at >= APPROVER_HEAD_START_MS);
			if (reason && (said != ALLOWED || !dongle.confirmed || shown)) {
				out = said;
				why = reason;
			}
		}
	}

	if (q->by_dongle)
		dongle_finish();
	if (pid >= 0 && !exited) {
		kill(-pid, SIGKILL);
		waitpid(pid, &status, 0);
	}
	if (pidfd >= 0)
		close(pidfd);
	approver_pid = 0;
	logmsg("  -> %s (%s)", out == ALLOWED ? "ALLOWED" : "DENIED", why);
	return out;
}

/* May the file of profile p that req describes be accessed? */
static enum outcome decide(const struct profile *p, const char *req, size_t reqlen)
{
	uint8_t digest[FG_DIGEST_LEN];
	struct question q = {
		.mode = cfg.dongle ? "dongle" : "dialog",
		.profile = p->name,
		.req = req,
		.reqlen = reqlen,
		.by_dongle = cfg.dongle != NULL,
	};
	if (q.by_dongle) {
		fg_sha256((struct fg_str){ req, reqlen }, digest);
		q.cmd_len = fg_dongle_sign_cmd(cstr(p->name), digest, q.cmd, sizeof q.cmd);
		q.expect = (struct fg_dongle_expect){ .digest = digest, .pubkey = p->pubkey };
	}
	return answer(&q);
}

/* Has the dongle activate a profile, or none for "none". That takes a long
 * press of its button, except for "none". */
static bool switch_profile(const char *name)
{
	struct question q = {
		.mode = "switch",
		.profile = name,
		.req = "",
		.by_dongle = true,
		.is_switch = true,
		.expect = { .profile = cstr(name) },
	};
	q.cmd_len = fg_dongle_switch_cmd(cstr(name), q.cmd, sizeof q.cmd);
	logmsg("request: activate profile %s", name);
	if (answer(&q) != ALLOWED)
		return false;
	/* What was denied for want of this profile can be asked again at once. */
	cache_clear();
	return true;
}

/* Tells the user that an access was denied because its profile is not the
 * active one: without this they would only see a failed open, and an attempt
 * on the other profile's files is worth knowing about. The approver shows
 * the notice on its own time; nobody waits for it. */
static void notify_inactive(const struct profile *p, const char *req, size_t reqlen)
{
	static int64_t last;
	int64_t now = now_ms();
	if (last && now - last < NOTICE_INTERVAL_MS)
		return;
	last = now;

	int in[2];
	if (pipe2(in, O_CLOEXEC) < 0)
		return;
	pid_t pid = fork();
	if (pid == 0) {
		if (fork() != 0) /* the notice is not our child: init reaps it */
			_exit(0);
		exec_approver(in[0], "inactive", p->name);
	}
	close(in[0]);
	if (pid > 0) {
		write_all(in[1], req, reqlen); /* fits the pipe, so does not block */
		waitpid(pid, NULL, 0);
	}
	close(in[1]);
}

/* -------------------------------------------------------------- warning */

/* The paths that were named but are not watched, as the approver gets them:
 * one "unwatched=PATH" line each. Smaller than what a pipe holds, so that
 * writing it to an approver that does not read cannot block; paths that do
 * not fit are counted, and logged, but not listed. */
static char unwatched[32 * 1024];
static size_t unwatched_len, n_unwatched;

static void note_unwatched(const char *path)
{
	size_t room = sizeof unwatched - unwatched_len;
	int n = snprintf(unwatched + unwatched_len, room, "unwatched=%s\n", esc(path));
	n_unwatched++;
	if (n > 0 && (size_t)n < room)
		unwatched_len += (size_t)n;
}

/* The approver that is out to warn the user, while it runs. It may run for
 * long: started at boot, it has nobody to tell until the user logs in. */
static pid_t warner_pid;
static int warner_fd = -1; /* its pidfd: readable once it has exited */

/* Has the approver program tell the user which paths are not watched: a
 * line in the log of a daemon in the background is a line nobody reads.
 * Does not wait for it. */
static void warn_user(void)
{
	char head[64];
	int head_len = snprintf(head, sizeof head, "fanguard-warning-v1\ncount=%zu\n",
				n_unwatched);
	int in[2];
	pid_t pid = -1;
	if (pipe2(in, O_CLOEXEC) == 0 && (pid = fork()) < 0) {
		close(in[0]);
		close(in[1]);
	}
	if (pid < 0) {
		logmsg("warning: cannot start the approver to show this to the user: %s",
		       strerror(errno));
		return;
	}
	if (pid == 0)
		exec_approver(in[0], "warning", ""); /* about paths of any profile */
	/* Also here, so that stop_warner() finds the group however soon. */
	setpgid(pid, pid);
	close(in[0]);
	write_all(in[1], head, (size_t)head_len);
	write_all(in[1], unwatched, unwatched_len);
	close(in[1]);
	warner_pid = pid;
	warner_fd = (int)syscall(SYS_pidfd_open, pid, 0);
}

/* Reaps the warning approver if it is done, or with `now` set kills it:
 * a warning from a fanguard that has stopped would no longer be true. */
static void stop_warner(bool now)
{
	if (!warner_pid)
		return;
	if (now)
		kill(-warner_pid, SIGKILL);
	pid_t r;
	do
		r = waitpid(warner_pid, NULL, now ? 0 : WNOHANG);
	while (r < 0 && errno == EINTR);
	if (r == 0)
		return; /* still at it */
	warner_pid = 0;
	if (warner_fd >= 0)
		close(warner_fd);
	warner_fd = -1;
}

/* -------------------------------------------------------- one decision */

static void handle_event(const struct pending *ev)
{
	const struct profile *p = ev->profile;
	struct stat st;
	if (!stat_and_mark(p, ev->fd, &st)) {
		respond(p, ev->fd, false);
		return;
	}

	int cached = cache_get(p, ev->pid, st.st_dev, st.st_ino);
	if (cached >= 0) {
		respond(p, ev->fd, cached);
		return;
	}

	char lnk[64], path[PATH_MAX], exe[PATH_MAX], comm[64];
	struct fg_str path_s, exe_s, comm_s = { "?", 1 };
	snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", ev->fd);
	read_link(lnk, path, sizeof path, &path_s);
	snprintf(lnk, sizeof lnk, "/proc/%d/exe", ev->pid);
	read_link(lnk, exe, sizeof exe, &exe_s);
	snprintf(lnk, sizeof lnk, "/proc/%d/comm", ev->pid);
	ssize_t comm_len = read_small(lnk, comm, sizeof comm);
	if (comm_len > 0)
		comm_s = (struct fg_str){ comm, (size_t)comm_len };

	bool is_exec = false;
#ifdef FAN_OPEN_EXEC_PERM
	is_exec = ev->mask & FAN_OPEN_EXEC_PERM;
#endif
	const char *op = is_exec ? "exec" : "open";

	unsigned char rnd[16];
	struct statfs sfs;
	uint64_t fsid = 0;
	_Static_assert(sizeof sfs.f_fsid == sizeof fsid, "fsid_t is 64 bits");
	if (getrandom(rnd, sizeof rnd, 0) != (ssize_t)sizeof rnd || fstatfs(ev->fd, &sfs) < 0) {
		respond(p, ev->fd, false);
		return;
	}
	memcpy(&fsid, &sfs.f_fsid, sizeof fsid);

	const struct fg_request r = {
		.nonce = { (const char *)rnd, sizeof rnd },
		.time = time(NULL),
		.host = host,
		.profile = cstr(p->name),
		.op = cstr(op),
		.path = path_s,
		.comm = comm_s,
		.exe = exe_s,
		.dev_major = major(st.st_dev),
		.dev_minor = minor(st.st_dev),
		.fsid = fsid,
		.ino = st.st_ino,
		.size = st.st_size,
		.ctime_s = st.st_ctim.tv_sec,
		.ctime_ns = (uint32_t)st.st_ctim.tv_nsec,
		.pid = ev->pid,
		.ppid = parent_of(ev->pid),
		.uid = euid_of(ev->pid),
	};
	static char req[REQ_MAX];
	size_t n = fg_build_request(&r, req, sizeof req);
	if (n == 0) {
		respond(p, ev->fd, false);
		return;
	}

	static char e_path[PATH_MAX * 3], e_exe[PATH_MAX * 3];
	fg_escape(path_s, e_path, sizeof e_path);
	fg_escape(exe_s, e_exe, sizeof e_exe);
	logmsg("request: %s %s (profile %s) by pid %d (%s)", op, e_path, p->name, ev->pid, e_exe);
	enum outcome out = decide(p, req, n);
	bool allow = out == ALLOWED;
	respond(p, ev->fd, allow);
	if (out == INACTIVE)
		notify_inactive(p, req, n);

	if (!allow || !cfg.dongle)
		cache_put(p, ev->pid, st.st_dev, st.st_ino, allow, cfg.cache_s);
	if (allow && is_exec)
		exec_grant_put(p, ev->pid, st.st_dev, st.st_ino);
}

/* -------------------------------------------------------- control socket */
/*
 * Where "fanguard --switch" and "fanguard --status" reach the running daemon:
 * one command line per connection, one answer line back. Any user may
 * connect and ask which profile is active. Switching, to no profile too, is
 * for root and the user given with --user: a switch keeps the daemon from
 * its other work until the button has been held or the time is up, and has
 * the approver show a dialog, so not everyone gets to ask for one.
 */

static int control_fd = -1;

/* The client whose command is being received. One at a time: the others
 * wait to be accepted. What it sends is taken as it comes, between other
 * events, so a client that is slow holds nothing up; its whole line must be
 * there by `deadline`. */
static struct {
	int fd; /* -1: none */
	char line[64];
	size_t len;
	int64_t deadline;
} client = { .fd = -1 };

/* A switch that fails has kept the daemon busy for nothing, so the next one
 * is refused until SWITCH_BACKOFF times as long has passed. */
static int64_t switch_again_at;

static void control_open(void)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	if (strlen(cfg.socket) >= sizeof addr.sun_path) {
		logmsg("warning: socket path too long; --switch will not work");
		return;
	}
	strcpy(addr.sun_path, cfg.socket);
	unlink(cfg.socket);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0 ||
	    chmod(cfg.socket, 0666) < 0 || listen(fd, 8) < 0) {
		logmsg("warning: cannot listen on %s: %s; --switch will not work",
		       esc(cfg.socket), strerror(errno));
		if (fd >= 0)
			close(fd);
		return;
	}
	control_fd = fd;
}

static void control_accept(void)
{
	int fd = accept4(control_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
	if (fd < 0)
		return;
	client.fd = fd;
	client.len = 0;
	client.deadline = now_ms() + CONTROL_RECV_MS;
}

static bool may_switch(int fd)
{
	struct ucred peer;
	socklen_t len = sizeof peer;
	return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0 &&
	       (peer.uid == 0 || (cfg.run_as && peer.uid == cfg.uid));
}

/* Carries out the command that the client on fd sent, and answers it. The
 * answer is short enough never to wait for the client to read. */
static void control_answer(int fd, struct fg_str line)
{
	char reply[160], name[FG_PROFILE_MAX + 1];
	struct fg_str arg;
	switch (fg_parse_control(line, &arg)) {
	case FG_CONTROL_STATUS:
		if (dongle_status(name))
			snprintf(reply, sizeof reply, "ok %s\n", name);
		else
			snprintf(reply, sizeof reply, "error the dongle does not answer\n");
		break;
	case FG_CONTROL_SWITCH: {
		/* fg_parse_control() checked the length of the name */
		memcpy(name, arg.ptr, arg.len);
		name[arg.len] = '\0';
		/* Deactivating takes no press, so it cannot keep the daemon busy. */
		bool press = strcmp(name, FG_NO_PROFILE);
		int64_t t0 = now_ms();
		if (!may_switch(fd)) {
			snprintf(reply, sizeof reply, "error only root%s%s can switch profiles\n",
				 cfg.run_as ? " and " : "", cfg.run_as ? cfg.run_as : "");
		} else if (press && !find_profile(name)) {
			snprintf(reply, sizeof reply, "error no profile \"%s\" is configured\n", name);
		} else if (press && t0 < switch_again_at) {
			snprintf(reply, sizeof reply, "error the last switch was not completed; "
				 "try again in %lld second(s)\n",
				 (long long)(switch_again_at - t0 + 999) / 1000);
		} else if (switch_profile(name)) {
			snprintf(reply, sizeof reply, "ok %s\n", name);
		} else {
			int64_t t1 = now_ms();
			if (press)
				switch_again_at = t1 + SWITCH_BACKOFF * (t1 - t0);
			snprintf(reply, sizeof reply, "error profile \"%s\" was not activated\n", name);
		}
		break;
	}
	default:
		snprintf(reply, sizeof reply, "error unknown command\n");
	}
	if (write(fd, reply, strlen(reply)) < 0)
		logmsg("control: %s", strerror(errno));
}

/* Takes what the client has sent so far. Once its line is complete, or its
 * time is up, carries out what it sent and drops it. */
static void control_receive(void)
{
	ssize_t n = read(client.fd, client.line + client.len, sizeof client.line - client.len);
	if (n > 0)
		client.len += (size_t)n;
	bool more = n > 0 || (n < 0 && (errno == EAGAIN || errno == EINTR));
	if (more && client.len < sizeof client.line &&
	    !memchr(client.line, '\n', client.len) && now_ms() < client.deadline)
		return;
	int fd = client.fd;
	client.fd = -1;
	control_answer(fd, (struct fg_str){ client.line, client.len });
	close(fd);
}

int fg_control(const char *path, const char *command)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char reply[256];
	size_t len = 0;
	ssize_t n;
	if (strlen(path) >= sizeof addr.sun_path) {
		fprintf(stderr, "fanguard: socket path too long\n");
		return 1;
	}
	strcpy(addr.sun_path, path);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0 ||
	    write(fd, command, strlen(command)) < 0) {
		fprintf(stderr, "fanguard: cannot reach the daemon on %s: %s\n", path, strerror(errno));
		return 1;
	}
	if (!strncmp(command, "switch ", 7) && strcmp(command, "switch " FG_NO_PROFILE "\n"))
		fprintf(stderr, "Hold the dongle's button for 2 seconds...\n");
	while (len < sizeof reply - 1 && (n = read(fd, reply + len, sizeof reply - 1 - len)) > 0)
		len += (size_t)n;
	close(fd);
	reply[len] = '\0';
	bool ok = !strncmp(reply, "ok ", 3);
	fprintf(ok ? stdout : stderr, "%s%s", ok ? "" : "fanguard: ",
		len ? reply + (ok ? 3 : 0) : "no answer from the daemon\n");
	return ok ? 0 : 1;
}

/* ----------------------------------------------------------- marking */
/*
 * A mark on a folder only covers opens made *through* that folder. A process
 * running as the file's owner can hard-link or rename a protected file to
 * somewhere else without opening it, then open it there and never be asked.
 * So every protected file also gets a mark of its own (an inode mark), which
 * follows the file through links and renames. The file keeps that mark,
 * wherever it goes, until it is deleted or fanguard stops.
 *
 * Files and folders that appear after startup are marked two ways:
 *   - a file created with open() raises a permission event in its folder,
 *     and stat_and_mark() marks it before that open returns;
 *   - a second, notification-only fanotify group reports entries that are
 *     created, linked or moved into a watched folder, and follow_new()
 *     marks them (and, with --recursive, queues new folders for scanning).
 * An entry linked or moved in can be linked out again before its report is
 * handled. That window is short, but it exists.
 */

/* open_by_handle_at() needs an fd on the same filesystem as the handle. It
 * must not be O_PATH (the kernel rejects those here). Opening a watched
 * folder is safe: folder opens are not reported without FAN_ONDIR. */
static struct {
	fsid_t fsid;
	int fd;
} fs_refs[MAX_FS];
static int n_fs_refs;

static void remember_fs(const char *dir)
{
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	struct statfs sfs;
	if (fd < 0 || fstatfs(fd, &sfs) < 0)
		goto out;
	for (int i = 0; i < n_fs_refs; i++)
		if (!memcmp(&fs_refs[i].fsid, &sfs.f_fsid, sizeof sfs.f_fsid))
			goto out;
	if (n_fs_refs == MAX_FS) {
		logmsg("warning: too many filesystems; new files under %s are "
		       "covered only through their folder", esc(dir));
		goto out;
	}
	fs_refs[n_fs_refs].fsid = sfs.f_fsid;
	fs_refs[n_fs_refs++].fd = fd;
	return;
out:
	if (fd >= 0)
		close(fd);
}

static void follow_folder(const struct profile *p, const char *dir)
{
	if (p->notif_fd < 0)
		return;
	if (fanotify_mark(p->notif_fd, FAN_MARK_ADD | FAN_MARK_ONLYDIR | FAN_MARK_DONT_FOLLOW,
			  FAN_CREATE | FAN_MOVED_TO | FAN_ONDIR, AT_FDCWD, dir) < 0) {
		logmsg("warning: cannot follow new files in %s: %s", esc(dir), strerror(errno));
		return;
	}
	remember_fs(dir);
}

/*
 * Folders still to be listed. Scanning runs in slices of SCAN_BUDGET
 * entries, so a large folder added at run time does not hold up permission
 * events, approver deadlines or shutdown. Each folder is marked and followed
 * when it is queued, before it is listed, so entries created meanwhile are
 * either listed or reported. Only stats and lists: it never opens a file, so
 * it cannot block on its own marks.
 */
struct scan_job {
	const struct profile *profile;
	char *path;
	dev_t dev; /* stay on this filesystem */
};
static struct scan_job *scan_q, scan_cur;
static size_t scan_len, scan_cap;
static DIR *scan_dir; /* listing of scan_cur, if one is in progress */

static bool scan_pending(void)
{
	return scan_dir || scan_len;
}

/* Marks and follows a folder and queues it to be listed. Returns false,
 * after logging why, if the folder is not watched. */
static bool scan_push(const struct profile *p, const char *path, dev_t dev)
{
	if (scan_len == scan_cap) {
		size_t ncap = scan_cap ? scan_cap * 2 : 16;
		struct scan_job *n = realloc(scan_q, ncap * sizeof *n);
		if (!n)
			goto oom;
		scan_q = n;
		scan_cap = ncap;
	}
	char *copy = strdup(path);
	if (!copy)
		goto oom;
	if (mark(p, AT_FDCWD, copy, true, copy) < 0) {
		free(copy);
		return false;
	}
	follow_folder(p, copy);
	scan_q[scan_len++] = (struct scan_job){ p, copy, dev };
	return true;
oom:
	logmsg("warning: out of memory, not watching %s", esc(path));
	return false;
}

/* Starts listing the next queued folder. A folder that cannot be listed
 * keeps its mark, so its files are still covered through it. */
static void scan_next_dir(void)
{
	while (!scan_dir && scan_len) {
		scan_cur = scan_q[--scan_len];
		const char *path = scan_cur.path;
		int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (fd >= 0 && (scan_dir = fdopendir(fd)))
			return;
		logmsg("warning: cannot list %s: %s; its files are covered "
		       "only through it", esc(path), strerror(errno));
		if (fd >= 0)
			close(fd);
		free(scan_cur.path);
	}
}

static void scan_step(int budget)
{
	while (budget-- > 0 && !stop) {
		if (!scan_dir) {
			scan_next_dir();
			if (!scan_dir)
				return;
		}
		errno = 0;
		struct dirent *de = readdir(scan_dir);
		if (!de) {
			if (errno)
				logmsg("warning: cannot list %s: %s", esc(scan_cur.path),
				       strerror(errno));
			closedir(scan_dir);
			scan_dir = NULL;
			free(scan_cur.path);
			continue;
		}
		struct fg_str name = { de->d_name, strnlen(de->d_name, sizeof de->d_name) };
		if (name.len > 0 && name.ptr[0] == '.' &&
		    (name.len == 1 || (name.len == 2 && name.ptr[1] == '.')))
			continue;
		struct stat st;
		if (fstatat(dirfd(scan_dir), de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
			continue; /* already gone */
		bool is_dir = S_ISDIR(st.st_mode);
		if (!S_ISREG(st.st_mode) &&
		    !(is_dir && cfg.recursive && st.st_dev == scan_cur.dev))
			continue;
		char path[PATH_MAX];
		if (fg_join_path(cstr(scan_cur.path), name, path, sizeof path) == 0) {
			logmsg("warning: path too long, not watching %s", esc_str(name));
			continue;
		}
		if (is_dir)
			scan_push(scan_cur.profile, path, st.st_dev);
		else
			mark(scan_cur.profile, dirfd(scan_dir), de->d_name, false, path);
	}
}

/* Watches, in profile p, a path named on the command line or in the
 * configuration file. Returns false, after logging why, if it cannot be
 * watched. */
static bool watch_path(const struct profile *p, const char *path)
{
	/* Resolve symlinks in a path that was named; inside a folder, the
	 * scan does not follow them. */
	char real[PATH_MAX];
	struct stat st;
	if (!realpath(path, real) || stat(real, &st) < 0) {
		logmsg("cannot watch %s: %s", esc(path), strerror(errno));
		return false;
	}
	if (S_ISDIR(st.st_mode))
		return scan_push(p, real, st.st_dev);
	return mark(p, AT_FDCWD, real, false, real) == 0;
}

#ifdef FAN_REPORT_DFID_NAME
/* name: the entry name from the event record, checked by fg_dfid_name() and
 * followed by a NUL. */
static void follow_new(const struct profile *p, const struct fanotify_event_info_fid *fid,
		       struct fg_str name)
{
	struct file_handle *fh = (struct file_handle *)fid->handle;
	int mnt = -1;
	for (int i = 0; i < n_fs_refs && mnt < 0; i++)
		if (!memcmp(&fs_refs[i].fsid, &fid->fsid, sizeof fs_refs[i].fsid))
			mnt = fs_refs[i].fd;
	if (mnt < 0)
		return;
	int dfd = open_by_handle_at(mnt, fh, O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0) {
		/* ESTALE: the folder is already gone. Anything else (EPERM
		 * without CAP_DAC_READ_SEARCH, EMFILE, ...) leaves the new
		 * entry unmarked, so say so. */
		if (errno != ESTALE)
			logmsg("warning: cannot follow new entry %s: %s", esc_str(name),
			       strerror(errno));
		return;
	}

	struct stat st;
	if (fstatat(dfd, name.ptr, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
	    (S_ISREG(st.st_mode) || (S_ISDIR(st.st_mode) && cfg.recursive))) {
		char lnk[64], dir[PATH_MAX], path[PATH_MAX];
		struct fg_str dir_s;
		snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", dfd);
		bool fits = read_link(lnk, dir, sizeof dir, &dir_s) &&
			    fg_join_path(dir_s, name, path, sizeof path) > 0;
		if (S_ISREG(st.st_mode))
			mark(p, dfd, name.ptr, false, fits ? path : name.ptr);
		else if (fits)
			scan_push(p, path, st.st_dev);
		else
			logmsg("warning: path too long, not watching %s", esc_str(name));
	}
	close(dfd);
}
#endif

/* Handles one buffer of reports per call. Whatever is left keeps the
 * descriptor readable, so the event loop comes back to it after serving
 * permission events and deadlines. */
static void drain_notifications(struct profile *p)
{
#ifdef FAN_REPORT_DFID_NAME
	char buf[8192] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));
	ssize_t len;
	do
		len = read(p->notif_fd, buf, sizeof buf);
	while (len < 0 && errno == EINTR);
	if (len < 0) {
		if (errno != EAGAIN) {
			/* Not expected for a group that reports no fds; stop
			 * rather than spin on a descriptor that stays readable. */
			logmsg("warning: read(fanotify notifications): %s; no longer "
			       "following new files of profile %s", strerror(errno), p->name);
			close(p->notif_fd);
			p->notif_fd = -1;
		}
		return;
	}
	struct fanotify_event_metadata *m = (void *)buf;
	for (; FAN_EVENT_OK(m, len); m = FAN_EVENT_NEXT(m, len)) {
		if (m->vers != FANOTIFY_METADATA_VERSION) {
			logmsg("fatal: fanotify ABI version mismatch");
			exit(1);
		}
		if (m->event_len <= m->metadata_len)
			continue;
		struct fg_str record = { (const char *)m + m->metadata_len,
					 m->event_len - m->metadata_len };
		struct fg_str name;
		if (fg_dfid_name(record, FAN_EVENT_INFO_TYPE_DFID_NAME, &name))
			follow_new(p, (const void *)record.ptr, name);
	}
#else
	(void)p;
#endif
}

/* ------------------------------------------------------------- setup */

static void check_approver(void)
{
	struct stat st;
	if (stat(cfg.approver, &st) < 0 || !S_ISREG(st.st_mode) || !(st.st_mode & S_IXUSR)) {
		fprintf(stderr, "fanguard: approver %s is not an executable file\n", cfg.approver);
		exit(1);
	}
	if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
		fprintf(stderr,
			"fanguard: WARNING: %s can be modified by non-root users;\n"
			"          whoever can edit it can approve every request.\n",
			cfg.approver);
}

static void resolve_user(void)
{
	struct passwd *pw = getpwnam(cfg.run_as);
	if (!pw) {
		fprintf(stderr, "fanguard: unknown user %s\n", cfg.run_as);
		exit(1);
	}
	cfg.uid = pw->pw_uid;
	cfg.gid = pw->pw_gid;
	cfg.home = strdup(pw->pw_dir);

	/* Resolve supplementary groups now, so the forked child does not have
	 * to read /etc/group (which might itself be a watched file). */
	int ng = 0;
	getgrouplist(cfg.run_as, cfg.gid, NULL, &ng);
	cfg.groups = calloc((size_t)(ng > 0 ? ng : 1), sizeof(gid_t));
	if (!cfg.home || !cfg.groups ||
	    getgrouplist(cfg.run_as, cfg.gid, cfg.groups, &ng) < 0) {
		fprintf(stderr, "fanguard: cannot resolve groups of %s\n", cfg.run_as);
		exit(1);
	}
	cfg.ngroups = ng;
}

#ifdef FAN_REPORT_DFID_NAME
/* open_by_handle_at(), which follow_new() relies on, needs
 * CAP_DAC_READ_SEARCH. Root has it unless a service manager dropped it. */
static bool has_cap(int cap)
{
	char buf[8192];
	uint64_t eff;
	ssize_t n = read_small("/proc/self/status", buf, sizeof buf);
	return n >= 0 && fg_parse_cap_eff((struct fg_str){ buf, (size_t)n }, &eff) &&
	       (eff >> cap & 1);
}
#endif

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

int fg_run(const struct fg_config *conf)
{
	cfg.approver = conf->approver;
	cfg.run_as = conf->run_as;
	cfg.timeout_s = conf->timeout_s;
	cfg.cache_s = conf->cache_s;
	cfg.recursive = conf->recursive;
	cfg.dongle = conf->dongle;
	cfg.key_dir = conf->key_dir;
	cfg.socket = conf->socket;
	if (geteuid() != 0) {
		fprintf(stderr, "fanguard: must run as root "
				"(fanotify permission events need CAP_SYS_ADMIN)\n");
		return 1;
	}

	/* Everything that may read files from disk happens before the marks
	 * exist: this daemon must never open a watched file itself, because it
	 * would then be blocked waiting for its own answer. */
	if (!conf->enroll)
		check_approver();
	if (cfg.run_as)
		resolve_user();
	tzset();
	self_pid = getpid();
	ssize_t id_len = read_small("/etc/machine-id", machine_id, sizeof machine_id);
	while (id_len > 0 && (unsigned char)machine_id[id_len - 1] <= ' ')
		id_len--;
	if (id_len > 0)
		host = (struct fg_str){ machine_id, (size_t)id_len };

	struct sigaction sa = { .sa_handler = on_signal }; /* no SA_RESTART */
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	if (conf->enroll)
		return enroll(conf->enroll);

	n_profiles = conf->n_profiles < FG_MAX_PROFILES ? conf->n_profiles : FG_MAX_PROFILES;
	for (size_t i = 0; i < n_profiles; i++) {
		profiles[i] = (struct profile){ .name = conf->profiles[i].name, .fan_fd = -1,
						.notif_fd = -1 };
		if (cfg.dongle)
			load_dongle_key(&profiles[i]);
	}
	if (cfg.dongle && !dongle_ready())
		logmsg("warning: every request is denied until the dongle is connected");

	bool follow = false;
#ifdef FAN_REPORT_DFID_NAME
	follow = has_cap(CAP_DAC_READ_SEARCH);
	if (!follow)
		logmsg("note: no CAP_DAC_READ_SEARCH, cannot follow new files");
#else
	logmsg("note: built without FAN_REPORT_DFID_NAME, cannot follow new files");
#endif
	for (size_t i = 0; i < n_profiles; i++) {
		/* FAN_UNLIMITED_QUEUE matters: when the queue overflows, the
		 * kernel drops permission events, and a dropped event means the
		 * access is allowed. */
		profiles[i].fan_fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK |
							   FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS,
						   O_RDONLY | O_LARGEFILE | O_CLOEXEC);
		if (profiles[i].fan_fd < 0) {
			perror("fanotify_init");
			return 1;
		}
#ifdef FAN_REPORT_DFID_NAME
		if (!follow)
			continue;
		profiles[i].notif_fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK |
							     FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS |
							     FAN_REPORT_DFID_NAME,
						     O_RDONLY | O_CLOEXEC);
		if (profiles[i].notif_fd < 0) {
			logmsg("note: kernel cannot report new files (needs Linux 5.9)");
			follow = false;
		}
#endif
	}
	if (!follow)
		logmsg("note: files linked or moved into a watched folder later "
		       "are covered only through that folder");

	perm_mask = FAN_OPEN_PERM;
#ifdef FAN_OPEN_EXEC_PERM
	perm_mask |= FAN_OPEN_EXEC_PERM;
#endif
	size_t n_paths = 0;
	for (size_t i = 0; i < n_profiles; i++) {
		n_paths += conf->profiles[i].n_paths;
		for (size_t j = 0; j < conf->profiles[i].n_paths; j++)
			if (!watch_path(&profiles[i], conf->profiles[i].paths[j]))
				note_unwatched(conf->profiles[i].paths[j]);
	}
	/* Stopping here would leave the other paths without protection too, so
	 * carry on with those, and make sure the user hears about the rest:
	 * even with nothing left to watch, stay up for that. */
	if (n_unwatched) {
		logmsg("warning: %zu of the %zu path(s) to watch cannot be watched and "
		       "are NOT protected", n_unwatched, n_paths);
		warn_user();
	}
	while (scan_pending() && !stop)
		scan_step(SCAN_BUDGET);
	if (cfg.dongle)
		control_open();
	logmsg("fanguard: %d mark(s) active in %zu profile(s), approver %s%s%s%s", n_marks,
	       n_profiles, cfg.approver, cfg.run_as ? " running as " : "",
	       cfg.run_as ? cfg.run_as : "", cfg.dongle ? ", approval by dongle" : "");

	while (!stop) {
		struct pending ev;
		while (!stop && pq_pop(&ev))
			handle_event(&ev);
		if (stop)
			break;
		stop_warner(false);
		struct pollfd fds[2 * FG_MAX_PROFILES + 3];
		size_t n = poll_profiles(fds);
		fds[n] = (struct pollfd){ .fd = client.fd < 0 ? control_fd : -1, .events = POLLIN };
		fds[n + 1] = (struct pollfd){ .fd = client.fd, .events = POLLIN };
		fds[n + 2] = (struct pollfd){ .fd = warner_fd, .events = POLLIN };
		int64_t wait = -1;
		if (scan_pending()) {
			wait = 0;
		} else if (client.fd >= 0) {
			wait = client.deadline - now_ms();
			if (wait < 0)
				wait = 0;
		}
		if (poll(fds, n + 3, (int)wait) < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			break;
		}
		serve_profiles(fds);
		if (fds[n].revents & POLLIN)
			control_accept();
		else if (client.fd >= 0 && (fds[n + 1].revents || now_ms() >= client.deadline))
			control_receive();
	}

	/* Deny whatever is still queued. Closing the groups removes the marks,
	 * so from here on everything is allowed again. */
	struct pending ev;
	for (size_t i = 0; i < n_profiles; i++)
		drain_events(&profiles[i]);
	while (pq_pop(&ev))
		respond(ev.profile, ev.fd, false);
	stop_warner(true);
	for (size_t i = 0; i < n_profiles; i++)
		close(profiles[i].fan_fd);
	dongle_close();
	if (control_fd >= 0)
		unlink(cfg.socket);
	logmsg("fanguard: stopped");
	return 0;
}
