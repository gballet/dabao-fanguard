/*
 * Interface between the Zig side of fanguard (src/main.zig and the modules it
 * names) and the C daemon core (src/daemon.c). build.zig translates this
 * header for Zig, so both sides share one definition of every type.
 *
 * Strings that come from outside (the command line, the configuration file,
 * /proc, readlink(), the kernel, the dongle) cross this interface as
 * pointer+length pairs, and are parsed and formatted in Zig on bounds-checked
 * slices. Output buffers are passed with their capacity; the Zig side never
 * writes past it.
 */
#ifndef FANGUARD_H
#define FANGUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __APPLE__
/* Not under /usr/local, which on a Mac is often the user's to write. */
#define DEFAULT_APPROVER "/Library/Fanguard/approve-dialog.sh"
#else
#define DEFAULT_APPROVER "/usr/local/lib/fanguard/approve-dialog.sh"
#endif
#define DEFAULT_CONFIG "/etc/fanguard/protected.json"
#define DEFAULT_KEY_DIR "/etc/fanguard"

/* Protected files are grouped into profiles, named in the configuration.
 * Every request names the profile of its file, and the dongle has a key of
 * its own for each profile that signs for it. */
#define FG_MAX_PROFILES 4
#define FG_PROFILE_MAX 16            /* longest profile name */
#define FG_DEFAULT_PROFILE "personal" /* for paths given on the command line */

/* A read-only byte string; not necessarily NUL-terminated. */
struct fg_str {
	const char *ptr;
	size_t len;
};

/* ------------------------------------------------ implemented in daemon.c */

struct fg_profile_config {
	const char *name;         /* 1 to FG_PROFILE_MAX of a-z, 0-9, '-' and '_' */
	const char *const *paths; /* n_paths NUL-terminated paths to watch */
	size_t n_paths;
};

struct fg_config {
	const char *approver; /* absolute path, NUL-terminated */
	const char *run_as;   /* NULL: run the approver as root */
	int32_t timeout_s;    /* > 0 */
	int32_t cache_s;      /* >= 0 */
	bool recursive;
	const char *dongle;   /* serial device of the dongle, the only approver */
	const char *key_dir;  /* holds PROFILE.pub, each dongle key's public half */
	const char *enroll;   /* profile whose key to write there, then exit; or NULL */
	const struct fg_profile_config *profiles; /* at most FG_MAX_PROFILES */
	size_t n_profiles;
};

/* Runs the daemon until SIGINT/SIGTERM; returns the process exit status. */
int fg_run(const struct fg_config *cfg);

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

/* Finds the next component of path after byte `from`, skipping slashes. On
 * success sets *start and *end: path[0..end] is the path up to and including
 * that component, path[0..start] the folder that holds it. False when only
 * slashes, or nothing, are left. */
bool fg_next_component(struct fg_str path, size_t from, size_t *start, size_t *end);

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

/* ------------------------------------------------ implemented in paths.zig */

/* The watched files on macOS. An event names its file by path, and by device
 * and inode number, and a file is watched if either says so: it is at a
 * watched path (those the user named, and those that what was there was
 * renamed or linked to since), or it is a file that was noted, which stays
 * watched wherever it turns up. A path is as the kernel spells it, which is
 * what fcntl(F_GETPATH) returns; dev and ino are st_dev and st_ino. Profiles
 * are numbered, and a set of them is a mask: bit i for profile i. Not safe
 * to call from two threads at once. */

/* Call first. With recursive, a folder covers the files in its subfolders
 * too, not only those directly inside it. */
void fg_paths_init(bool recursive);

/* Watches path for profile number `profile`: the file there, or with is_dir
 * the files in the folder there. False if it cannot be watched: no room, or
 * not an absolute path of a length that can be. */
bool fg_paths_add(uint32_t profile, struct fg_str path, bool is_dir);

/* Notes a file for `profiles`. False if there is no memory for it. */
bool fg_paths_note(uint64_t dev, uint64_t ino, uint32_t profiles);

/* Sets *profiles to those that watch the file, which is at path now: by its
 * path, or because it was noted. A file at a watched path is noted. False
 * if there is no memory for that: the caller must then keep the file shut. */
bool fg_paths_watching(struct fg_str path, uint64_t dev, uint64_t ino, uint32_t *profiles);

/* Is a noted file on this device? */
bool fg_paths_on_device(uint64_t dev);

/* What is at `from` (a folder, with from_is_dir; else the file dev, ino) is
 * about to be at to_dir/to_name, or at to_dir if to_name is empty: as well
 * (a hard link, a folder's clone), or with `gone` instead (a rename). What
 * is watched at `from` is then watched there too, and a file is noted for
 * the profiles that watch either path. False if it cannot be followed: the
 * caller must then keep it from happening. */
bool fg_paths_follow(struct fg_str from, bool from_is_dir, uint64_t dev, uint64_t ino,
		     struct fg_str to_dir, struct fg_str to_name, bool gone);

/* ----------------------------------------------- implemented in dongle.zig */

#define FG_DIGEST_LEN 32 /* SHA-256 */
#define FG_PUBKEY_LEN 64 /* Ed25519, then SLH-DSA-SHA2-128f */

/* The command without arguments; see dongle/fanguard-dongle-core. */
#define FG_DONGLE_CANCEL "FG2 CANCEL\n"
/* The most of a path that the dongle takes, to show on its screen; must
 * match MAX_PATH in the firmware. */
#define FG_DONGLE_PATH_MAX 200
/* Room for any command. The firmware drops a line longer than its MAX_LINE
 * (dongle/fanguard-dongle-core/src/lib.rs), and the request in it is never
 * answered: this must not be more than that. The firmware on the dongle has
 * to be as new as the daemon for the same reason, and because it does not
 * take a command it does not know; see "Flash the board" in README.md. */
#define FG_DONGLE_CMD_MAX 512

/* SHA-256 of data into out[FG_DIGEST_LEN]. */
void fg_sha256(struct fg_str data, uint8_t *out);

/* Writes bytes as lowercase hex and a NUL into out. Returns the length
 * (without the NUL), or 0 if it does not fit. */
size_t fg_hex(struct fg_str bytes, char *out, size_t cap);

/* Writes "DIR/PROFILE.pub" and a NUL: where the public key of a profile is
 * kept. Returns the length (without the NUL), or 0 if it does not fit. */
size_t fg_key_path(struct fg_str dir, struct fg_str profile, char *out, size_t cap);

/* Each writes a command for the dongle into out and returns its length, or 0
 * if it does not fit: sign digest[FG_DIGEST_LEN] and path with the profile's
 * key, showing path meanwhile (the end of it after "..." if it is longer
 * than FG_DONGLE_PATH_MAX; nothing if it is empty); report the profile's
 * public key. */
size_t fg_dongle_sign_cmd(struct fg_str profile, const uint8_t *digest, struct fg_str path, char *out,
			  size_t cap);
size_t fg_dongle_pubkey_cmd(struct fg_str profile, char *out, size_t cap);

enum fg_dongle_event {
	FG_DONGLE_NONE,          /* nothing (more) of interest in the bytes */
	FG_DONGLE_ARMED,         /* waiting for the button to answer the request */
	FG_DONGLE_APPROVED,      /* button held down, signature verified */
	FG_DONGLE_REFUSED,       /* button pressed briefly: the user says no */
	FG_DONGLE_DENIED,        /* the dongle gave up on the request */
	FG_DONGLE_BAD_SIGNATURE, /* signed, but not by the enrolled key */
	FG_DONGLE_INCOMPLETE,    /* signed, but the signature arrived garbled */
	FG_DONGLE_PUBKEY,        /* the profile's public key was reported */
	FG_DONGLE_ERROR,         /* the dongle did not take a command */
};

/* What the daemon is waiting to hear; lines about anything else are ignored. */
struct fg_dongle_expect {
	const uint8_t *digest;  /* the request to sign, [FG_DIGEST_LEN]; or NULL */
	const uint8_t *pubkey;  /* its signature must verify under this key */
	struct fg_str path;     /* and cover this path: the one that
				 * fg_dongle_sign_cmd() was given with digest */
	struct fg_str profile;  /* for PUBKEY: the profile asked about */
};

/* Forgets a partly received line or signature; call when (re)opening the
 * dongle. */
void fg_dongle_reset(void);

/* Reads what the dongle sent. Consumes *bytes up to the first line that means
 * something given *expect, and returns what it means; call again until it
 * returns FG_DONGLE_NONE. A reported public key is stored in
 * pubkey_out[FG_PUBKEY_LEN]; without one (NULL), such a line means nothing.
 * For FG_DONGLE_ERROR, *error_out is the reason that the dongle gives, to be
 * used before the next call. */
enum fg_dongle_event fg_dongle_feed(struct fg_str *bytes, const struct fg_dongle_expect *expect,
				    uint8_t *pubkey_out, struct fg_str *error_out);

/* Reads a public key file (the key in hex) into out[FG_PUBKEY_LEN]. */
bool fg_parse_pubkey(struct fg_str text, uint8_t *out);

#endif
