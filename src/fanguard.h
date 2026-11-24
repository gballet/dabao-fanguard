/*
 * Interface between the Zig side of fanguard (src/main.zig and the modules it
 * names) and the C daemon core (src/daemon.c). build.zig translates this
 * header for Zig, so both sides share one definition of every type.
 *
 * Strings that come from outside (the command line, the configuration file,
 * /proc, readlink(), the kernel, the dongle, the control socket) cross this
 * interface as pointer+length pairs, and are parsed and formatted in Zig on
 * bounds-checked slices. Output buffers are passed with their capacity; the
 * Zig side never writes past it.
 */
#ifndef FANGUARD_H
#define FANGUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DEFAULT_APPROVER "/usr/local/lib/fanguard/approve-dialog.sh"
#define DEFAULT_CONFIG "/etc/fanguard/protected.json"
#define DEFAULT_KEY_DIR "/etc/fanguard"
#define DEFAULT_SOCKET "/run/fanguard.sock"

/* Protected files are grouped into profiles. With a dongle, each profile has
 * a key of its own on the dongle and only one profile is active at a time. */
#define FG_MAX_PROFILES 4
#define FG_PROFILE_MAX 16            /* longest profile name */
#define FG_DEFAULT_PROFILE "personal" /* for paths given on the command line */
#define FG_NO_PROFILE "none"          /* not a profile name: no profile is active */

/* A read-only byte string; not necessarily NUL-terminated. */
struct fg_str {
	const char *ptr;
	size_t len;
};

/* ------------------------------------------------ implemented in daemon.c */

struct fg_profile_config {
	const char *name;         /* checked by fg_valid_profile() */
	const char *const *paths; /* n_paths NUL-terminated paths to watch */
	size_t n_paths;
};

struct fg_config {
	const char *approver; /* absolute path, NUL-terminated */
	const char *run_as;   /* NULL: run the approver as root */
	int32_t timeout_s;    /* > 0 */
	int32_t cache_s;      /* >= 0 */
	bool recursive;
	const char *dongle;   /* serial device of the dongle; NULL: no dongle */
	const char *key_dir;  /* holds PROFILE.pub, each dongle key's public half */
	const char *enroll;   /* profile whose key to write there, then exit; or NULL */
	const char *socket;   /* control socket; see fg_control() */
	const struct fg_profile_config *profiles; /* at most FG_MAX_PROFILES */
	size_t n_profiles;
};

/* Runs the daemon until SIGINT/SIGTERM; returns the process exit status. */
int fg_run(const struct fg_config *cfg);

/* Sends a command line (see fg_parse_control()) to the daemon listening on
 * `socket`, prints its answer and returns the process exit status. */
int fg_control(const char *socket, const char *command);

/* Reads a file that fanguard takes its orders from (the list of protected
 * paths, a dongle public key) into buf. Whoever can write such a file can
 * switch the protection off, so it must be a regular file owned by root that
 * only root can write. `what` names the file in messages. Returns the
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
	struct fg_str profile;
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

/* ---------------------------------------------- implemented in control.zig */

/* A profile name: 1 to FG_PROFILE_MAX of a-z, 0-9, '-' and '_'; not "none". */
bool fg_valid_profile(struct fg_str name);

enum fg_control {
	FG_CONTROL_INVALID,
	FG_CONTROL_STATUS, /* "status": which profile is active? */
	FG_CONTROL_SWITCH, /* "switch NAME": activate NAME, or no profile for "none" */
};

/* Reads one command line received on the control socket. For
 * FG_CONTROL_SWITCH, *profile is the name: a valid profile name or "none". */
enum fg_control fg_parse_control(struct fg_str line, struct fg_str *profile);

/* ----------------------------------------------- implemented in dongle.zig */

#define FG_DIGEST_LEN 32 /* SHA-256 */
#define FG_PUBKEY_LEN 32 /* Ed25519 */

/* Commands without arguments; see dongle/fanguard-dongle-core. */
#define FG_DONGLE_STATUS "FG2 STATUS\n"
#define FG_DONGLE_CANCEL "FG2 CANCEL\n"
#define FG_DONGLE_CMD_MAX 128 /* room for any command */

/* SHA-256 of data into out[FG_DIGEST_LEN]. */
void fg_sha256(struct fg_str data, uint8_t *out);

/* Writes bytes as lowercase hex and a NUL into out. Returns the length
 * (without the NUL), or 0 if it does not fit. */
size_t fg_hex(struct fg_str bytes, char *out, size_t cap);

/* Writes "DIR/PROFILE.pub" and a NUL: where the public key of a profile is
 * kept. Returns the length (without the NUL), or 0 if it does not fit. */
size_t fg_key_path(struct fg_str dir, struct fg_str profile, char *out, size_t cap);

/* Each writes a command for the dongle into out and returns its length, or 0
 * if it does not fit: sign digest[FG_DIGEST_LEN] with the profile's key;
 * report the profile's public key; activate the profile (or "none"). */
size_t fg_dongle_sign_cmd(struct fg_str profile, const uint8_t *digest, char *out, size_t cap);
size_t fg_dongle_pubkey_cmd(struct fg_str profile, char *out, size_t cap);
size_t fg_dongle_switch_cmd(struct fg_str profile, char *out, size_t cap);

enum fg_dongle_event {
	FG_DONGLE_NONE,          /* nothing (more) of interest in the bytes */
	FG_DONGLE_ARMED,         /* waiting for a press to sign the request */
	FG_DONGLE_APPROVED,      /* button pressed, signature verified */
	FG_DONGLE_DENIED,        /* the dongle gave up on the request */
	FG_DONGLE_INACTIVE,      /* refused: the request's profile is not active */
	FG_DONGLE_BAD_SIGNATURE, /* signed, but not by the enrolled key */
	FG_DONGLE_PUBKEY,        /* the profile's public key was reported */
	FG_DONGLE_SWITCHING,     /* waiting for a long press to activate the profile */
	FG_DONGLE_PROFILE,       /* the active profile was reported */
	FG_DONGLE_KEPT,          /* the dongle gave up on activating a profile */
};

/* What the daemon is waiting to hear; lines about anything else are ignored. */
struct fg_dongle_expect {
	const uint8_t *digest;  /* the request to sign, [FG_DIGEST_LEN]; or NULL */
	const uint8_t *pubkey;  /* its signature must verify under this key */
	struct fg_str profile;  /* for PUBKEY and SWITCHING: the profile asked about */
};

/* What a line said, beyond the event itself. */
struct fg_dongle_said {
	uint8_t pubkey[FG_PUBKEY_LEN];    /* FG_DONGLE_PUBKEY */
	char active[FG_PROFILE_MAX + 1];  /* FG_DONGLE_PROFILE, FG_DONGLE_KEPT: the
					   * active profile or "none", NUL-terminated */
};

/* Forgets a partly received line; call when (re)opening the dongle. */
void fg_dongle_reset(void);

/* Reads what the dongle sent. Consumes *bytes up to the first line that means
 * something given *expect, and returns what it means; call again until it
 * returns FG_DONGLE_NONE. */
enum fg_dongle_event fg_dongle_feed(struct fg_str *bytes, const struct fg_dongle_expect *expect,
				    struct fg_dongle_said *said);

/* Reads a public key file (the key in hex) into out[FG_PUBKEY_LEN]. */
bool fg_parse_pubkey(struct fg_str text, uint8_t *out);

#endif
