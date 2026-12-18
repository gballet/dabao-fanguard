/*
 * fanguard - approval daemon for watched files.
 *
 * Watches files and directories through the kernel: with fanotify
 * *permission* events on Linux (src/linux.c), with Endpoint Security on macOS
 * (src/macos.c). When a watched file is opened (or exec'd), the kernel holds
 * the opening process until this daemon answers.
 *
 * Watched files are grouped into profiles. Every decision starts from a
 * canonical request: "key=value" lines naming the machine, the profile, the
 * file and the process, with a fresh random nonce. Only the fanguard dongle
 * can approve: it gets the SHA-256 of the request and signs it when its
 * button is held down for 2 seconds (5 if the dongle warns of the request,
 * see dongle/fanguard-dongle-core/src/risk.rs); a short press denies. Only a signature
 * that verifies under the public key enrolled for the file's profile allows.
 * An external "approver" program runs alongside, to show the request (on
 * stdin) to the user, and can only deny (exit status other than 0). So an
 * approver that has been tampered with cannot approve anything, and an old
 * signature cannot be used again (the nonce is new every time). The access is
 * denied after --timeout seconds.
 *
 * The dongle has a key for each profile. A request names the profile of its
 * file, the approver shows that name to the user, and the dongle is asked to
 * sign with that profile's key.
 *
 * This file holds the event loop, the dongle and the approver, for both
 * systems; daemon.h says what it asks of the file for each. Everything that
 * comes from outside as text (the command line, the configuration file,
 * /proc, readlink(), kernel event records, the dongle) is parsed and
 * formatted by the Zig modules behind fanguard.h, on bounds-checked slices.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/select.h>
#define st_ctim st_ctimespec
#else
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#endif

#include "daemon.h"

#define CACHE_SLOTS 256
#define REQ_MAX 32768 /* must stay below the pipe capacity (64 KiB) */
#define DONGLE_RESEND_MS 500 /* repeat a command the dongle has not confirmed */
#define DONGLE_CHECK_MS 1000 /* wait for each key when checking a dongle */
/* How long before its deadline an event has its answer: with less than this
 * left, the daemon no longer asks, and denies. It is the longest that the
 * event loop stays away from the queue, checking a dongle just plugged in
 * (DONGLE_CHECK_MS for each profile), and a second to spare. */
#define ANSWER_MARGIN_MS (DONGLE_CHECK_MS * FG_MAX_PROFILES + 1000)
/* How the log says who sees the approver; see exec_approver(). */
#ifdef __APPLE__
#define APPROVER_USER " shown to "
#else
#define APPROVER_USER " running as "
#endif

struct fg_settings cfg;

struct profile profiles[FG_MAX_PROFILES];
size_t n_profiles;
pid_t self_pid;
static pid_t approver_pid;  /* nonzero while an approver is running */
volatile sig_atomic_t stop;
static char machine_id[64]; /* from fg_host_id(), read at startup */
static struct fg_str host = { "?", 1 };

/* ------------------------------------------------------------------ util */

void logmsg(const char *fmt, ...)
{
	char ts[32];
	time_t t = time(NULL);
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(ts, sizeof ts, "%F %T", &tm);
	flockfile(stderr); /* a line at a time: on macOS two threads log */
	fprintf(stderr, "[%s] ", ts);
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	funlockfile(stderr);
}

int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Reads up to sz bytes of a small file such as /proc/PID/status. */
ssize_t read_small(const char *path, char *buf, size_t sz)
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
bool read_link(const char *path, char *buf, size_t sz, struct fg_str *out)
{
	ssize_t n = readlink(path, buf, sz);
	if (n < 0 || (size_t)n >= sz) {
		*out = (struct fg_str){ "?", 1 };
		return false;
	}
	*out = (struct fg_str){ buf, (size_t)n };
	return true;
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

bool fg_from_approver(pid_t pid)
{
	if (approver_pid <= 0 || !is_descendant_of(pid, approver_pid))
		return false;
	logmsg("denied: the approver (pid %d) tried to open a watched file", pid);
	return true;
}

/* Only for strings this program built, or got NUL-terminated from libc. */
struct fg_str cstr(const char *s)
{
	return (struct fg_str){ s, strlen(s) };
}

/* For log lines: file names can hold any byte, newlines included. Returns a
 * static buffer, so use it once per logmsg() call, on the main thread. */
const char *esc_str(struct fg_str s)
{
	static char buf[PATH_MAX * 3];
	fg_escape(s, buf, sizeof buf);
	return buf;
}

const char *esc(const char *s)
{
	return esc_str(cstr(s));
}

/* poll(2), for descriptors to read from. On macOS poll() does not serve
 * devices (see its manual page), and the dongle is one: select(2) does. */
static int wait_fds(struct pollfd *fds, size_t n, int timeout_ms)
{
#ifdef __APPLE__
	fd_set rd;
	int max = -1;
	FD_ZERO(&rd);
	for (size_t i = 0; i < n; i++) {
		fds[i].revents = 0;
		if (fds[i].fd < 0)
			continue;
		if (fds[i].fd >= FD_SETSIZE) {
			errno = EINVAL;
			return -1;
		}
		FD_SET(fds[i].fd, &rd);
		if (fds[i].fd > max)
			max = fds[i].fd;
	}
	struct timeval tv = { timeout_ms / 1000, timeout_ms % 1000 * 1000 };
	int r = select(max + 1, &rd, NULL, NULL, timeout_ms < 0 ? NULL : &tv);
	for (size_t i = 0; r > 0 && i < n; i++)
		if (fds[i].fd >= 0 && FD_ISSET(fds[i].fd, &rd))
			fds[i].revents = POLLIN;
	return r;
#else
	return poll(fds, n, timeout_ms);
#endif
}

static bool root_only_path_ok(const char *what, const char *path, bool may_be_missing);
static void require_root_only(const char *what, const char *path, bool may_be_missing);

/* ----------------------------------------------------------- event queue */

static struct fg_event *pq;
static size_t pq_head, pq_len, pq_cap;

void fg_event_push(struct fg_event ev)
{
	if (pq_len == pq_cap && pq_head > 0) { /* compact */
		memmove(pq, pq + pq_head, (pq_len - pq_head) * sizeof *pq);
		pq_len -= pq_head;
		pq_head = 0;
	}
	if (pq_len == pq_cap) {
		size_t ncap = pq_cap ? pq_cap * 2 : 64;
		struct fg_event *n = realloc(pq, ncap * sizeof *pq);
		if (!n) {
			fg_watch_respond(&ev, false); /* fail closed */
			return;
		}
		pq = n;
		pq_cap = ncap;
	}
	pq[pq_len++] = ev;
}

bool fg_event_pop(struct fg_event *out)
{
	while (pq_head < pq_len) {
		*out = pq[pq_head++];
		if (out->profile) /* or pq_expire() has answered it */
			return true;
	}
	pq_head = pq_len = 0;
	return false;
}

static const char too_late[] = "the system would not wait any longer for an answer";

/* Denies the queued events that have ANSWER_MARGIN_MS or less until their
 * deadline: there is no time left to ask about them. A daemon that misses a
 * deadline is killed, and with it gone every open is allowed. Returns when
 * the next event is due; with fanotify, which sets no deadline, never. */
static int64_t pq_expire(void)
{
	int64_t now = now_ms(), next = INT64_MAX;
	for (size_t i = pq_head; i < pq_len; i++) {
		struct fg_event *ev = &pq[i];
		if (!ev->profile)
			continue;
		int64_t due = ev->deadline - ANSWER_MARGIN_MS;
		if (due > now) {
			if (due < next)
				next = due;
			continue;
		}
		logmsg("denied: pid %d, behind other requests: %s", ev->pid, too_late);
		fg_watch_respond(ev, false);
		ev->profile = NULL;
	}
	return next;
}

/* ------------------------------------------------------- decision cache */
/* Short-lived per-(profile, pid, inode) memory of denials, so a program that
 * opens the same file several times in a row after a denial does not produce
 * a burst of prompts. Approvals are never remembered: every access needs a
 * press of its own. A file marked by two profiles is asked about for each of
 * them, and a denial for one is not a denial for the other. */

struct cache_ent {
	const struct profile *profile;
	pid_t pid;
	dev_t dev;
	ino_t ino;
	int64_t expires;
};

static struct cache_ent cache[CACHE_SLOTS];

static bool cache_denied(const struct profile *p, pid_t pid, dev_t dev, ino_t ino)
{
	int64_t t = now_ms();
	for (size_t i = 0; i < CACHE_SLOTS; i++) {
		struct cache_ent *e = &cache[i];
		if (e->expires > t && e->profile == p && e->pid == pid && e->dev == dev &&
		    e->ino == ino)
			return true;
	}
	return false;
}

static void cache_deny(const struct profile *p, pid_t pid, dev_t dev, ino_t ino, int ttl_s)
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
	*slot = (struct cache_ent){ p, pid, dev, ino, t + (int64_t)ttl_s * 1000 };
}

/* ------------------------------------------------------ exec follow-ups */
/*
 * One exec is several opens of the same file by the same process: on Linux
 * the kernel raises FAN_OPEN_EXEC_PERM and then, from that same open, a plain
 * FAN_OPEN_PERM; on either system a script is then opened once more, by its
 * interpreter. So an allowed exec covers the next EXEC_FOLLOW_UPS opens of
 * that file by that process in the same profile, each once and only for a
 * moment. Anything else asks again: another process, another file, another
 * exec, another profile.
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

bool exec_grant_take(const struct profile *p, pid_t pid, dev_t dev, ino_t ino)
{
	int64_t t = now_ms();
	for (size_t i = 0; i < EXEC_GRANTS; i++) {
		struct exec_grant *g = &exec_grants[i];
		if (g->left > 0 && g->expires > t && g->profile == p && g->pid == pid &&
		    g->dev == dev && g->ino == ino) {
			g->left--;
			return true;
		}
	}
	return false;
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
static bool dongle_is_enrolled(void);

struct dongle_reply {
	bool armed;         /* the dongle has the request, waiting for the button */
	bool approved;      /* button held down, signature verified */
	bool refused;       /* button pressed briefly: the user says no */
	bool denied;        /* the dongle gave up on the request */
	bool bad_signature; /* signed by a key other than the expected one */
	bool incomplete;    /* signed, but the signature arrived garbled */
	bool pubkey;        /* the dongle reported the key of the profile asked about */
	bool error;         /* the dongle did not take a command */
};

static void dongle_close(void)
{
	if (dongle_fd >= 0)
		close(dongle_fd);
	dongle_fd = -1;
}

/* Has the dongle been unplugged since it was opened? */
static bool dongle_gone(void)
{
#ifdef __APPLE__
	/* select() has no word for it; a device that is gone answers nothing. */
	int queued;
	return ioctl(dongle_fd, FIONREAD, &queued) < 0;
#else
	struct pollfd p = { .fd = dongle_fd };
	return poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR | POLLNVAL));
#endif
}

/* Makes sure the dongle is open, reopening it if it was unplugged. */
static bool dongle_ready(void)
{
	if (dongle_fd >= 0 && dongle_gone())
		dongle_close();
	if (dongle_fd >= 0)
		return true;

	int fd = open(cfg.dongle, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		logmsg("cannot open dongle %s: %s", esc(cfg.dongle), strerror(errno));
		return false;
	}
	/* Checked on every open, since the device comes back with every replug.
	 * Whoever else can write to it can send the dongle commands (or, during
	 * --enroll, answer in its place); whoever else can read it sees what it
	 * signs. On Linux the udev rule makes it root's, mode 0600. */
#ifdef __APPLE__
	/* macOS has no such rule, and lets anyone open a serial device: take
	 * this one for root. TIOCEXCL, below, then keeps the others away from
	 * its second name too (/dev/tty.* for /dev/cu.*). A program that had it
	 * open before stays: it can get in the way, but no signature that it
	 * obtains answers a request of this daemon's. */
	fchmod(fd, S_IRUSR | S_IWUSR);
#endif
	struct stat st;
	if (fstat(fd, &st) < 0 || !S_ISCHR(st.st_mode) || st.st_uid != 0 ||
	    (st.st_mode & (S_IRWXG | S_IRWXO))) {
		logmsg("refusing dongle %s: it must be a character device that only root "
		       "can read and write (on Linux, see dongle/70-fanguard-dongle.rules)",
		       esc(cfg.dongle));
		close(fd);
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
	if (!dongle_is_enrolled()) {
		dongle_close();
		return false;
	}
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
 * what is expected. A public key it reports is stored in pubkey_out. */
static void dongle_read(const struct fg_dongle_expect *expect, uint8_t *pubkey_out,
			struct dongle_reply *r)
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
	struct fg_str bytes = { buf, (size_t)n }, reason;
	for (;;) {
		switch (fg_dongle_feed(&bytes, expect, pubkey_out, &reason)) {
		case FG_DONGLE_NONE: return;
		case FG_DONGLE_ARMED: r->armed = true; break;
		case FG_DONGLE_APPROVED: r->approved = true; break;
		case FG_DONGLE_REFUSED: r->refused = true; break;
		case FG_DONGLE_DENIED: r->denied = true; break;
		case FG_DONGLE_BAD_SIGNATURE: r->bad_signature = true; break;
		case FG_DONGLE_INCOMPLETE: r->incomplete = true; break;
		case FG_DONGLE_PUBKEY: r->pubkey = true; break;
		case FG_DONGLE_ERROR:
			/* Said once: the command is repeated until it is taken. */
			if (!r->error)
				logmsg("dongle: it did not take a command (%s); if that goes on, its "
				       "firmware is older than this fanguard: flash it again (see "
				       "README.md)", esc_str(reason));
			r->error = true;
			break;
		}
	}
}

static bool dongle_answered(const struct dongle_reply *r)
{
	return r->approved || r->refused || r->denied || r->bad_signature || r->incomplete ||
	       r->pubkey;
}

/* Sends cmd, again every DONGLE_RESEND_MS until the dongle confirms it, and
 * waits for an answer. Nothing else is served meanwhile: it is used before
 * the marks exist, or for the short check of a dongle just opened. False if
 * no answer came in time. */
static bool dongle_ask(const char *cmd, size_t len, const struct fg_dongle_expect *expect,
		       uint8_t *pubkey_out, int64_t timeout_ms, struct dongle_reply *r)
{
	int64_t deadline = now_ms() + timeout_ms, resend_at = 0;
	*r = (struct dongle_reply){ 0 };
	while (!stop && dongle_fd >= 0) {
		int64_t now = now_ms();
		if (now >= deadline)
			break;
		if (!r->armed && now >= resend_at) {
			dongle_send(cmd, len);
			resend_at = now + DONGLE_RESEND_MS;
		}
		struct pollfd p = { .fd = dongle_fd, .events = POLLIN };
		int64_t wait = deadline - now < DONGLE_RESEND_MS ? deadline - now : DONGLE_RESEND_MS;
		if (wait_fds(&p, 1, (int)wait) > 0)
			dongle_read(expect, pubkey_out, r);
		if (dongle_answered(r))
			return true;
	}
	return false;
}

/* Is the dongle just opened the enrolled one? It is asked for its key of
 * each profile, which must be the key enrolled for that profile. Another
 * dongle could not approve anything anyway (its signatures do not verify),
 * but it is refused here, as soon as it is plugged in, rather than at the
 * first press. Each answer takes milliseconds; only a device that does not
 * answer makes the event loop wait, DONGLE_CHECK_MS per profile. */
static bool dongle_is_enrolled(void)
{
	for (size_t i = 0; i < n_profiles; i++) {
		const struct profile *p = &profiles[i];
		char cmd[FG_DONGLE_CMD_MAX];
		uint8_t key[FG_PUBKEY_LEN];
		struct dongle_reply r;
		struct fg_dongle_expect expect = { .profile = cstr(p->name) };
		size_t len = fg_dongle_pubkey_cmd(cstr(p->name), cmd, sizeof cmd);
		if (!dongle_ask(cmd, len, &expect, key, DONGLE_CHECK_MS, &r) || !r.pubkey) {
			logmsg("refusing dongle %s: it reports no key for profile \"%s\"",
			       esc(cfg.dongle), p->name);
			return false;
		}
		if (memcmp(key, p->pubkey, sizeof key) != 0) {
			logmsg("refusing dongle %s: its key for profile \"%s\" is not the enrolled "
			       "one, so this is not the enrolled dongle", esc(cfg.dongle), p->name);
			return false;
		}
	}
	return true;
}

/* --enroll: stores the public key that the dongle on cfg.dongle has for a
 * profile in the key directory. A signature over a random challenge, which
 * needs the button held down, shows that the dongle holds the matching
 * private key and that the button works. */
static int enroll(const char *name)
{
	const struct fg_str profile = cstr(name);
	uint8_t pubkey[FG_PUBKEY_LEN], challenge[FG_DIGEST_LEN];
	char path[PATH_MAX], cmd[FG_DONGLE_CMD_MAX], hex[2 * FG_PUBKEY_LEN + 2];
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
	/* Whoever can write to the key's folder could swap the key afterwards. */
	require_root_only("dongle key", path, true);
	if (!dongle_ready())
		return 1;
	size_t len = fg_dongle_pubkey_cmd(profile, cmd, sizeof cmd);
	if (!dongle_ask(cmd, len, &expect, pubkey, 5000, &r)) {
		fprintf(stderr, "fanguard: the dongle on %s has no key for a profile \"%s\", "
				"or does not answer\n", cfg.dongle, name);
		return 1;
	}
	if (getentropy(challenge, sizeof challenge) < 0)
		return 1;
	len = fg_dongle_sign_cmd(profile, challenge, (struct fg_str){ "", 0 }, cmd, sizeof cmd);
	expect = (struct fg_dongle_expect){ .digest = challenge, .pubkey = pubkey };
	fprintf(stderr, "Hold the dongle's button down for 2 seconds to confirm "
			"(within %d seconds)...\n", cfg.timeout_s);
	bool answered = dongle_ask(cmd, len, &expect, NULL, (int64_t)cfg.timeout_s * 1000, &r);
	if (!r.approved) {
		if (!answered)
			dongle_send(FG_DONGLE_CANCEL, sizeof FG_DONGLE_CANCEL - 1);
		fprintf(stderr, "fanguard: %s, nothing enrolled\n",
			r.bad_signature ? "the dongle's signature does not match its key" :
			r.incomplete ? "the dongle's signature arrived incomplete over USB; try again" :
			r.refused ? "the button was let go too soon" :
				    "the button was not held down");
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
	/* A missing file is reported below, as a file that cannot be read. */
	if (!root_only_path_ok(what, path, true))
		return -1;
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
		fprintf(stderr, "fanguard: %s does not hold a dongle public key (a key enrolled "
				"before post-quantum signatures, Ed25519 alone, must be enrolled "
				"again)\n", path);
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

/* In the child: becomes the approver. */
static void exec_approver(int in_fd)
{
	setpgid(0, 0); /* own process group, so that all of it can be killed */
	signal(SIGPIPE, SIG_DFL);
	if (dup2(in_fd, STDIN_FILENO) < 0)
		_exit(127);
#ifndef __APPLE__
	if (cfg.run_as) {
		if (setgroups((size_t)cfg.ngroups, cfg.groups) < 0 ||
		    setgid(cfg.gid) < 0 || setuid(cfg.uid) < 0)
			_exit(127);
		setenv("HOME", cfg.home, 1);
		setenv("USER", cfg.run_as, 1);
		setenv("LOGNAME", cfg.run_as, 1);
	}
#endif
	/* On macOS the approver stays root: from a daemon, only root reaches a
	 * user's desktop (launchctl asuser). It is the approver that steps
	 * down, to the user in $FANGUARD_USER; see macos/approver.sh. */
	execl(cfg.approver, cfg.approver, (char *)NULL);
	_exit(127);
}

/* Starts the approver, with the read end of a pipe as its standard input;
 * *to is the other end. `mode` tells it what it is showing and what its exit
 * status means; see approver.sh. Returns its pid, or -1. */
static pid_t start_approver(const char *mode, const char *profile, int *to)
{
	int in[2];
	if (pipe(in) < 0)
		return -1;
	fcntl(in[0], F_SETFD, FD_CLOEXEC);
	fcntl(in[1], F_SETFD, FD_CLOEXEC);
	/* For the approver. Set here rather than in the child: on macOS this
	 * process has a second thread, and the child of such a process can
	 * count on little more than exec. */
	setenv("FANGUARD_APPROVAL", mode, 1);
	setenv("FANGUARD_PROFILE", profile, 1);
	pid_t pid = fork();
	if (pid < 0) {
		int err = errno;
		close(in[0]);
		close(in[1]);
		errno = err;
		return -1;
	}
	if (pid == 0)
		exec_approver(in[0]);
	close(in[0]);
	*to = in[1];
	return pid;
}

/* A descriptor that turns readable when process pid exits; or -1, and then
 * whoever waits for the process has to look now and then. */
static int exit_fd(pid_t pid)
{
#ifdef __linux__
	return (int)syscall(SYS_pidfd_open, pid, 0);
#else
	(void)pid;
	return -1;
#endif
}

/* May the file of ev that req describes be accessed? Only the dongle can say
 * yes: with its button held down, it signs with the key of the file's
 * profile. A short press denies, and so can the approver, which shows the
 * request. The dongle gets the file's path as well, for its own screen. */
static bool decide(const struct fg_event *ev, struct fg_str path, const char *req, size_t reqlen)
{
	const struct profile *p = ev->profile;
	/* First, as checking a dongle just plugged in takes a while. */
	pq_expire();
	if (!dongle_ready()) {
		logmsg("  -> DENIED (dongle not connected)");
		return false;
	}
	int64_t deadline = now_ms() + (int64_t)cfg.timeout_s * 1000, resend_at = 0;
	/* The kernel may want its answer sooner than the user is given. */
	bool rushed = ev->deadline - ANSWER_MARGIN_MS < deadline;
	if (rushed)
		deadline = ev->deadline - ANSWER_MARGIN_MS;
	if (deadline <= now_ms()) {
		logmsg("  -> DENIED (%s)", too_late);
		return false;
	}
	uint8_t digest[FG_DIGEST_LEN];
	char sign_cmd[FG_DONGLE_CMD_MAX];
	fg_sha256((struct fg_str){ req, reqlen }, digest);
	size_t sign_len = fg_dongle_sign_cmd(cstr(p->name), digest, path, sign_cmd, sizeof sign_cmd);
	struct fg_dongle_expect expect = { .digest = digest, .pubkey = p->pubkey, .path = path };

	int to;
	pid_t pid = start_approver("dongle", p->name, &to);
	if (pid < 0) {
		logmsg("  -> DENIED (cannot start the approver: %s)", strerror(errno));
		return false;
	}
	approver_pid = pid;
	write_all(to, req, reqlen);
	close(to);

	int pidfd = exit_fd(pid); /* if < 0: poll every 100 ms */
	int status = 0;
	bool exited = false; /* the approver has exited and been reaped */
	bool allow = false;
	const char *why = NULL; /* set once the decision is made */
	struct dongle_reply dongle = { 0 };

	/* While the user decides, keep reading events: the approver's own
	 * accesses are answered at once, all others are queued for later. */
	while (!why) {
		int64_t now = now_ms(), left = deadline - now;
		if (stop)
			why = "interrupted";
		else if (left <= 0)
			why = rushed ? too_late :
			      dongle.error && !dongle.armed ? "the dongle did not take the request" :
							      "the button was not touched in time";
		else if (dongle_fd < 0)
			why = "dongle not connected";
		if (why)
			break;
		if (!dongle.armed && now >= resend_at) {
			dongle_send(sign_cmd, sign_len);
			resend_at = now + DONGLE_RESEND_MS;
		}

		struct pollfd fds[FG_WATCH_FDS + 2];
		size_t n = fg_watch_poll(fds);
		fds[n] = (struct pollfd){ .fd = exited ? -1 : pidfd, .events = POLLIN };
		fds[n + 1] = (struct pollfd){ .fd = dongle_fd, .events = POLLIN };
		int64_t wait = left;
		if (!exited && pidfd < 0 && wait > 100)
			wait = 100;
		if (!dongle.armed && wait > DONGLE_RESEND_MS)
			wait = DONGLE_RESEND_MS;
		/* Not past the moment that a queued event must be denied. */
		int64_t due = pq_expire() - now;
		if (due < wait)
			wait = due > 0 ? due : 0;
		if (fg_watch_busy())
			wait = 0;
		if (wait_fds(fds, n + 2, (int)wait) < 0) {
			if (errno == EINTR)
				continue;
			logmsg("poll: %s", strerror(errno));
			why = "internal error";
			break;
		}
		fg_watch_serve(fds);

		if (!exited && waitpid(pid, &status, WNOHANG) == pid) {
			exited = true;
			/* Exit status 0 only means that the notice is gone. */
			if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
				why = "approver denied";
		}
		/* After the approver, so that its denial stands even if a
		 * signature arrived at the same moment. */
		if (!why && fds[n + 1].revents) {
			dongle_read(&expect, NULL, &dongle);
			if (dongle.approved) {
				allow = true;
				why = "button held down";
			} else if (dongle.refused) {
				why = "denied with the button";
			} else if (dongle.incomplete) {
				why = "the button approved, but the dongle's post-quantum signature "
				      "arrived incomplete over USB";
			} else if (dongle.bad_signature) {
				why = "the dongle's signature does not verify: not the enrolled key, "
				      "or a firmware older than this fanguard";
			} else if (dongle.denied) {
				why = "the dongle gave up";
			}
		}
	}

	if (!allow)
		dongle_send(FG_DONGLE_CANCEL, sizeof FG_DONGLE_CANCEL - 1);
	if (!exited) {
		kill(-pid, SIGKILL);
		waitpid(pid, &status, 0);
	}
	if (pidfd >= 0)
		close(pidfd);
	approver_pid = 0;
	logmsg("  -> %s (%s)", allow ? "ALLOWED" : "DENIED", why);
	return allow;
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
	int to;
	pid_t pid = start_approver("warning", "", &to); /* about paths of any profile */
	if (pid < 0) {
		logmsg("warning: cannot start the approver to show this to the user: %s",
		       strerror(errno));
		return;
	}
	/* Also here, so that stop_warner() finds the group however soon. */
	setpgid(pid, pid);
	write_all(to, head, (size_t)head_len);
	write_all(to, unwatched, unwatched_len);
	close(to);
	warner_pid = pid;
	warner_fd = exit_fd(pid);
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

static void handle_event(const struct fg_event *ev)
{
	const struct profile *p = ev->profile;
	struct stat st;
	if (!fg_watch_stat(ev, &st)) {
		fg_watch_respond(ev, false);
		return;
	}

	if (cache_denied(p, ev->pid, st.st_dev, st.st_ino)) {
		fg_watch_respond(ev, false);
		return;
	}

	const char *op = ev->is_exec ? "exec" : "open";

	unsigned char rnd[16];
	struct fg_access a;
	if (getentropy(rnd, sizeof rnd) < 0 || !fg_watch_describe(ev, &a)) {
		fg_watch_respond(ev, false);
		return;
	}

	const struct fg_request r = {
		.nonce = { (const char *)rnd, sizeof rnd },
		.time = time(NULL),
		.host = host,
		.profile = cstr(p->name),
		.op = cstr(op),
		.path = a.path,
		.comm = a.comm,
		.exe = a.exe,
		.dev_major = (uint32_t)major(st.st_dev),
		.dev_minor = (uint32_t)minor(st.st_dev),
		.fsid = a.fsid,
		.ino = st.st_ino,
		.size = st.st_size,
		.ctime_s = st.st_ctim.tv_sec,
		.ctime_ns = (uint32_t)st.st_ctim.tv_nsec,
		.pid = ev->pid,
		.ppid = a.ppid,
		.uid = a.uid,
	};
	static char req[REQ_MAX];
	size_t n = fg_build_request(&r, req, sizeof req);
	if (n == 0) {
		fg_watch_respond(ev, false);
		return;
	}

	static char e_path[PATH_MAX * 3], e_exe[PATH_MAX * 3];
	fg_escape(a.path, e_path, sizeof e_path);
	fg_escape(a.exe, e_exe, sizeof e_exe);
	logmsg("request: %s %s (profile %s) by pid %d (%s)", op, e_path, p->name, ev->pid, e_exe);
	bool allow = decide(ev, a.path, req, n);
	/* The answer ends the event, and with it what `a` points into. */
	fg_watch_respond(ev, allow);

	if (!allow)
		cache_deny(p, ev->pid, st.st_dev, st.st_ino, cfg.cache_s);
	if (allow && ev->is_exec)
		exec_grant_put(p, ev->pid, st.st_dev, st.st_ino);
}

/* ------------------------------------------------------ self-protection */
/*
 * fanguard trusts a few files: its own executable, the approver, the
 * enrolled public keys and the dongle's device. Whoever can change one of
 * them gets past fanguard: an approver they wrote runs their code at every
 * request (as root without --user), a key of theirs lets their own dongle
 * sign, and an executable of theirs is what root starts next time. So each
 * must be root's and writable only by root,
 * and so must every folder on the way to it: whoever can write to a folder
 * can rename the file in it away and put another in its place, whatever the
 * file's own mode. A folder that others may write to is fine if it has the
 * sticky bit, as /tmp does: then only the owner of an entry, root here, can
 * rename or remove it. Symlinks on the way must be root's too, and the path
 * to their target is checked the same way.
 *
 * This is checked at startup, before any mark exists. Once these files are
 * safe from other users, only root can change them; fanguard does not try
 * to defend against root.
 */

#define MAX_LINKS 16 /* symlinks followed while checking one path */

/* On macOS every serial device can be opened by anyone when it appears, and
 * there is no udev rule to say otherwise. dongle_ready() takes the dongle's
 * for root each time it opens it, and looks at it then. Nothing else that
 * fanguard trusts may be a device. */
static bool device_taken_on_open(const struct stat *st)
{
#ifdef __APPLE__
	return S_ISCHR(st->st_mode);
#else
	(void)st;
	return false;
#endif
}

static bool fail_why(char *why, size_t whysz, const char *fmt, const char *path)
{
	snprintf(why, whysz, fmt, esc(path));
	return false;
}

/* Checks every entry on the way to path, the last one included; if
 * may_be_missing, the last one need not exist (yet). On failure, says why in
 * why[whysz]. */
static bool root_only_path(struct fg_str path, bool may_be_missing, int *links, char *why,
			   size_t whysz)
{
	char prefix[PATH_MAX];
	struct stat st;
	if (path.len == 0 || path.ptr[0] != '/' || path.len >= sizeof prefix) {
		snprintf(why, whysz, "not an absolute path of at most %d bytes", PATH_MAX - 1);
		return false;
	}
	if (stat("/", &st) < 0 || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
		return fail_why(why, whysz, "%s can be written by users other than root", "/");

	size_t start, end = 0, next_start, next_end;
	while (fg_next_component(path, end, &start, &end)) {
		bool last = !fg_next_component(path, end, &next_start, &next_end);
		memcpy(prefix, path.ptr, end);
		prefix[end] = '\0';
		if (lstat(prefix, &st) < 0) {
			if (last && may_be_missing && errno == ENOENT)
				return true;
			snprintf(why, whysz, "cannot check %s: %s", esc(prefix), strerror(errno));
			return false;
		}
		if (st.st_uid != 0)
			return fail_why(why, whysz, "%s is not owned by root", prefix);

		if (S_ISLNK(st.st_mode)) {
			/* A symlink's own mode means nothing; where it points
			 * must pass the same test. */
			char target[PATH_MAX], joined[PATH_MAX];
			struct fg_str t;
			if (++*links > MAX_LINKS)
				return fail_why(why, whysz, "too many symlinks on the way to %s",
						prefix);
			if (!read_link(prefix, target, sizeof target, &t) || t.len == 0)
				return fail_why(why, whysz, "cannot read symlink %s", prefix);
			if (t.ptr[0] != '/') {
				/* Relative to the folder that holds the link. */
				if (fg_join_path((struct fg_str){ prefix, start }, t, joined,
						 sizeof joined) == 0)
					return fail_why(why, whysz, "path too long behind %s", prefix);
				t = cstr(joined);
			}
			if (!root_only_path(t, may_be_missing && last, links, why, whysz))
				return false;
		} else if ((st.st_mode & (S_IWGRP | S_IWOTH)) &&
			   !(S_ISDIR(st.st_mode) && (st.st_mode & S_ISVTX) && !last) &&
			   !(last && device_taken_on_open(&st))) {
			return fail_why(why, whysz, "%s can be written by users other than root",
					prefix);
		}
	}
	return true;
}

/* False, after saying why on stderr, if `path` (the `what` of fanguard) is
 * not safe from other users. */
static bool root_only_path_ok(const char *what, const char *path, bool may_be_missing)
{
	char why[PATH_MAX * 3 + 64];
	int links = 0;
	if (root_only_path(cstr(path), may_be_missing, &links, why, sizeof why))
		return true;
	fprintf(stderr, "fanguard: %s %s is not protected from other users: %s\n", what,
		esc(path), why);
	return false;
}

static void require_root_only(const char *what, const char *path, bool may_be_missing)
{
	if (!root_only_path_ok(what, path, may_be_missing))
		exit(1);
}

/* The executable that is running must be the one at the path checked. */
static void check_self(void)
{
	char exe[PATH_MAX];
	struct stat running, on_disk;
	if (!fg_self_exe(exe, sizeof exe, &running)) {
		fprintf(stderr, "fanguard: cannot find my own executable: %s\n", strerror(errno));
		exit(1);
	}
	require_root_only("executable", exe, false);
	if (stat(exe, &on_disk) < 0 || on_disk.st_dev != running.st_dev ||
	    on_disk.st_ino != running.st_ino) {
		fprintf(stderr, "fanguard: executable %s was replaced while starting\n", esc(exe));
		exit(1);
	}
}

static void check_approver(void)
{
	struct stat st;
	if (stat(cfg.approver, &st) < 0 || !S_ISREG(st.st_mode) || !(st.st_mode & S_IXUSR)) {
		fprintf(stderr, "fanguard: approver %s is not an executable file\n", cfg.approver);
		exit(1);
	}
	require_root_only("approver", cfg.approver, false);
}

/* ------------------------------------------------------------- setup */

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

#ifdef __APPLE__
	/* The approver stays root there, and is told who is to see it: see
	 * exec_approver(). */
	setenv("FANGUARD_USER", cfg.run_as, 1);
#else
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
#endif
}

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
	if (geteuid() != 0) {
		fprintf(stderr, "fanguard: must run as root (%s)\n", fg_watch_needs_root);
		return 1;
	}

	/* Everything that may read files from disk happens before the marks
	 * exist: this daemon must never open a watched file itself, because it
	 * would then be blocked waiting for its own answer. */
	check_self();
	if (!conf->enroll)
		check_approver();
	/* The device may be unplugged now; dongle_ready() checks the device
	 * itself each time it opens it. */
	require_root_only("dongle", cfg.dongle, true);
	if (cfg.run_as)
		resolve_user();
	tzset();
	self_pid = getpid();
	size_t id_len = fg_host_id(machine_id, sizeof machine_id);
	if (id_len > 0)
		host = (struct fg_str){ machine_id, id_len };

	struct sigaction sa = { .sa_handler = on_signal }; /* no SA_RESTART */
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	if (conf->enroll)
		return enroll(conf->enroll);

	n_profiles = conf->n_profiles < FG_MAX_PROFILES ? conf->n_profiles : FG_MAX_PROFILES;
	for (size_t i = 0; i < n_profiles; i++) {
		profiles[i] = (struct profile){ .name = conf->profiles[i].name };
		load_dongle_key(&profiles[i]);
	}
	if (!dongle_ready())
		logmsg("warning: every request is denied until the dongle is connected");

	if (!fg_watch_init())
		return 1;
	size_t n_paths = 0;
	for (size_t i = 0; i < n_profiles; i++) {
		n_paths += conf->profiles[i].n_paths;
		for (size_t j = 0; j < conf->profiles[i].n_paths; j++)
			if (!fg_watch_path(&profiles[i], conf->profiles[i].paths[j]))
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
	int n_watched = fg_watch_start();
	if (n_watched < 0) {
		stop_warner(true);
		return 1;
	}
	logmsg("fanguard: %d %s active in %zu profile(s), approver %s%s%s, approval by dongle",
	       n_watched, fg_watch_unit, n_profiles, cfg.approver, cfg.run_as ? APPROVER_USER : "",
	       cfg.run_as ? cfg.run_as : "");

	while (!stop) {
		struct fg_event ev;
		while (!stop && fg_event_pop(&ev))
			handle_event(&ev);
		if (stop)
			break;
		stop_warner(false);
		struct pollfd fds[FG_WATCH_FDS + 1];
		size_t n = fg_watch_poll(fds);
		fds[n] = (struct pollfd){ .fd = warner_fd, .events = POLLIN };
		/* A warner without a descriptor is looked after now and then. */
		int wait = fg_watch_busy() ? 0 : warner_pid && warner_fd < 0 ? 1000 : -1;
		if (wait_fds(fds, n + 1, wait) < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			break;
		}
		fg_watch_serve(fds);
	}

	/* Deny whatever is still queued. From here on everything is allowed
	 * again. */
	fg_watch_stop();
	stop_warner(true);
	dongle_close();
	logmsg("fanguard: stopped");
	return 0;
}
