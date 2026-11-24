/*
 * Interface between the Zig side of fanguard (src/main.zig, src/args.zig,
 * src/text.zig) and the C daemon core (src/daemon.c). build.zig translates
 * this header for Zig, so both sides share one definition of every type.
 *
 * Strings that come from outside (the command line, /proc, readlink(), the
 * kernel) cross this interface as pointer+length pairs, and are parsed and
 * formatted in Zig on bounds-checked slices. Output buffers are passed with
 * their capacity; the Zig side never writes past it.
 */
#ifndef FANGUARD_H
#define FANGUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DEFAULT_APPROVER "/usr/local/lib/fanguard/approve-dialog.sh"
#define DEFAULT_CONFIG "/etc/fanguard/protected.json"

/* A read-only byte string; not necessarily NUL-terminated. */
struct fg_str {
	const char *ptr;
	size_t len;
};

/* ------------------------------------------------ implemented in daemon.c */

struct fg_config {
	const char *approver;     /* absolute path, NUL-terminated */
	const char *run_as;       /* NULL: run the approver as root */
	int32_t timeout_s;        /* > 0 */
	int32_t cache_s;          /* >= 0 */
	bool recursive;
	const char *dongle;       /* serial device of the dongle; NULL: no dongle */
	const char *dongle_key;   /* file with the dongle's public key */
	bool enroll;              /* write dongle_key from the dongle, then exit */
	const char *const *paths; /* n_paths NUL-terminated paths to watch */
	size_t n_paths;
};

/* Runs the daemon until SIGINT/SIGTERM; returns the process exit status. */
int fg_run(const struct fg_config *cfg);

/* Reads a file that fanguard takes its orders from (the list of protected
 * paths, the dongle's public key) into buf. Whoever can write such a file
 * can switch the protection off, so it must be a regular file owned by root
 * that only root can write. `what` names the file in messages. Returns the
 * length, less than cap, or -1 after saying on stderr what is wrong. */
int64_t fg_read_trusted_file(const char *what, const char *path, char *buf, size_t cap);

/* ------------------------------------------------- implemented in text.zig */

/* Percent-encodes control characters and '%' into out, NUL-terminated.
 * Stops before an escape that would not fit. Returns the length written
 * (without the NUL); cap must be at least 1. */
size_t fg_escape(struct fg_str in, char *out, size_t cap);

/* Parent pid from the contents of /proc/PID/stat, or -1. */
int32_t fg_parse_ppid(struct fg_str stat);

/* Effective uid from the contents of /proc/PID/status, or -1. */
int64_t fg_parse_euid(struct fg_str status);

/* CapEff from the contents of /proc/PID/status; false if missing. */
bool fg_parse_cap_eff(struct fg_str status, uint64_t *eff);

/* Writes "dir/name" and a NUL into out. Returns the length (without the
 * NUL), or 0 if it does not fit. */
size_t fg_join_path(struct fg_str dir, struct fg_str name, char *out, size_t cap);

/* Checks the info record that follows a fanotify event (struct
 * fanotify_event_info_fid, then struct file_handle, then the entry name): its
 * type, its length, the handle size, and that the name is NUL-terminated
 * inside it. On success sets *name to the name (the NUL follows it). */
bool fg_dfid_name(struct fg_str record, uint8_t info_type, struct fg_str *name);

/* One approval request; see writeRequest in text.zig for the format. */
struct fg_request {
	struct fg_str nonce; /* random bytes, written in hex */
	int64_t time;
	struct fg_str host;  /* /etc/machine-id */
	struct fg_str op;
	struct fg_str path;
	struct fg_str comm; /* contents of /proc/PID/comm; first line used */
	struct fg_str exe;
	uint32_t dev_major;
	uint32_t dev_minor;
	uint64_t fsid;
	uint64_t ino;
	int64_t size;
	int64_t ctime_s;
	uint32_t ctime_ns;
	int32_t pid;
	int32_t ppid;
	int64_t uid;
};

/* Writes the request into out. Returns its length, or 0 if it does not fit. */
size_t fg_build_request(const struct fg_request *req, char *out, size_t cap);

/* ----------------------------------------------- implemented in dongle.zig */

#define DEFAULT_DONGLE_KEY "/etc/fanguard/dongle.pub"
#define FG_DIGEST_LEN 32 /* SHA-256 */
#define FG_PUBKEY_LEN 32 /* Ed25519 */

/* SHA-256 of data into out[FG_DIGEST_LEN]. */
void fg_sha256(struct fg_str data, uint8_t *out);

/* Writes bytes as lowercase hex and a NUL into out. Returns the length
 * (without the NUL), or 0 if it does not fit. */
size_t fg_hex(struct fg_str bytes, char *out, size_t cap);

/* Writes the command that asks the dongle to sign digest[FG_DIGEST_LEN].
 * Returns its length, or 0 if it does not fit. */
size_t fg_dongle_sign_cmd(const uint8_t *digest, char *out, size_t cap);

enum fg_dongle_event {
	FG_DONGLE_NONE,          /* nothing (more) of interest in the bytes */
	FG_DONGLE_ARMED,         /* the dongle is waiting for the button */
	FG_DONGLE_APPROVED,      /* button pressed, signature verified */
	FG_DONGLE_DENIED,        /* the dongle gave up on the request */
	FG_DONGLE_BAD_SIGNATURE, /* signed, but not by the enrolled key */
	FG_DONGLE_PUBKEY,        /* the dongle reported its public key */
};

/* Forgets a partly received line; call when (re)opening the dongle. */
void fg_dongle_reset(void);

/* Reads what the dongle sent. Consumes *bytes up to the first line that means
 * something for the request with digest[FG_DIGEST_LEN] and returns what it
 * means; call again until it returns FG_DONGLE_NONE. A signature counts only
 * if it is for that digest and verifies under pubkey[FG_PUBKEY_LEN]. digest
 * and pubkey may be NULL. A reported public key is stored in
 * pubkey_out[FG_PUBKEY_LEN] if that is not NULL. */
enum fg_dongle_event fg_dongle_feed(struct fg_str *bytes, const uint8_t *digest,
				    const uint8_t *pubkey, uint8_t *pubkey_out);

/* Reads a public key file (the key in hex) into out[FG_PUBKEY_LEN]. */
bool fg_parse_pubkey(struct fg_str text, uint8_t *out);

#endif
