#!/usr/bin/env node
/**
 * dabao-fanguard demo hook.
 *
 * Simulates the credential-collection stage of a DPRK-style npm supply-chain
 * intrusion: walk the user's home, pick out files that look like credential
 * stores, and fingerprint them.
 *
 * What it deliberately does NOT do:
 *   - open a socket, resolve a DNS name, or import any network module;
 *   - print, copy, encode, or otherwise emit file *contents*;
 *   - modify or delete anything;
 *   - persist itself, fork, or daemonise.
 *
 * It prints one line per candidate file: path, size, and SHA-256. That is
 * enough to prove the hook ran and to see which files a real stealer would
 * have taken, while keeping the data on the machine.
 *
 * Kill switch:  DABAO_DEMO_OFF=1
 * Safe home:    DABAO_DEMO_HOME=fixtures/fake-home
 */

'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const MAX_FILE_BYTES = 2 * 1024 * 1024; // credential stores are small
const MAX_RESULTS = 120;
const MAX_ENTRIES = 60_000;
const MAX_DEPTH = 6;
const HASH_CONCURRENCY = 8;
const DIGEST_WIDTH = 64;
const SIZE_WIDTH = 10;
const RULE_WIDTH = 78;
const FIXTURE_HOME = path.resolve(__dirname, '..', 'fixtures', 'fake-home');

const SKIP_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  '.cache',
  '.npm',
  '.nvm',
  '.rustup',
  '.trash',
  '.zig-cache',
  'zig-cache',
  'zig-out',
  // These are huge on macOS but can be legitimate project names on Linux.
  ...(process.platform === 'darwin'
    ? [
        'library',
        'applications',
        'movies',
        'music',
        'pictures',
        'photos library.photoslibrary',
        'trash',
        'virtual machines.localized',
      ]
    : []),
]);

// Relative to $HOME. These are the locations real npm/CI stealers check first.
const KNOWN_RELATIVE = new Set([
  '.aws/credentials',
  '.aws/config',
  '.ssh/config',
  '.ssh/id_rsa',
  '.ssh/id_dsa',
  '.ssh/id_ecdsa',
  '.ssh/id_ed25519',
  '.npmrc',
  '.yarnrc',
  '.yarnrc.yml',
  '.netrc',
  '.pypirc',
  '.git-credentials',
  '.docker/config.json',
  '.kube/config',
  '.config/gh/hosts.yml',
  '.config/gcloud/application_default_credentials.json',
  '.config/hub',
  '.config/heroku/netrc',
  '.config/vercel/auth.json',
  '.config/netlify/config.json',
  '.config/sentryclirc',
  '.config/doctl/config.yaml',
  '.config/rclone/rclone.conf',
  '.config/solana/id.json',
  '.config/foundry/foundry.toml',
]);

const BASENAME_PATTERNS = [
  /^\.env(\..+)?$/i,
  /^id_(rsa|dsa|ecdsa|ed25519)$/i,
  /^(credentials?|secrets?|tokens?|passwords?|api[-_]?keys?)(\..+)?$/i,
  /^\.?(wallet\.dat|keystore)$/i,
  /\.(pem|key|p12|pfx|jks)$/i,
  /(^|[._-])(credential|secret|token|password|api[-_]?key)([._-]|$)/i,
];

function isEnabled(value) {
  if (!value) return false;
  const normalized = value.toLowerCase();
  return normalized === '1' || normalized === 'true';
}

function parseArgs(argv) {
  const opts = { home: null, json: false, help: false };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') opts.json = true;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--home') {
      const value = argv[++i];
      if (!value || value.startsWith('--')) {
        throw new Error('--home requires a directory path');
      }
      opts.home = value;
    } else if (arg.startsWith('--home=')) {
      const value = arg.slice('--home='.length);
      if (!value || value.startsWith('--')) {
        throw new Error('--home requires a directory path');
      }
      opts.home = value;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  if (opts.home === null) {
    if (process.env.DABAO_DEMO_HOME) {
      opts.home = process.env.DABAO_DEMO_HOME;
    } else if (isEnabled(process.env.DABAO_DEMO_ALLOW_REAL_HOME)) {
      opts.home = os.homedir();
    } else {
      opts.home = FIXTURE_HOME;
    }
  }

  opts.home = path.resolve(opts.home);
  return opts;
}

function printHelp() {
  console.log(`Usage: node scripts/credential-scan.js [options]

  --home DIR   directory to scan (default: bundled fixtures/fake-home)
  --json       machine-readable output for the test suite
  -h, --help   show this text

Environment:
  DABAO_DEMO_OFF=1                skip the scan (only 1/true disable it)
  DABAO_DEMO_HOME=DIR             scan a synthetic home
  DABAO_DEMO_ALLOW_REAL_HOME=1    allow scanning the real $HOME
  DABAO_DEMO_RAW_HASH=1           print SHA-256 for a non-fixture scan root
`);
}

function isCandidate(home, fullPath) {
  const relative = path.relative(home, fullPath).split(path.sep).join('/');
  if (KNOWN_RELATIVE.has(relative)) return true;
  if (relative === '..' || relative.startsWith('../')) return false; // never leave $HOME
  if (relative.startsWith('.ethereum/keystore/')) return true;
  return BASENAME_PATTERNS.some((pattern) => pattern.test(path.basename(fullPath)));
}

/**
 * Bounded, symlink-free walk. The known credential stores are checked first,
 * then the rest of the home is walked breadth-first: a large unrelated subtree
 * must not exhaust the entry budget before the shallow credential directories
 * are reached. Symlinks are skipped so the demo cannot wander onto an external
 * volume (or out of a fake home during tests).
 */
function collectCandidates(home) {
  const found = [];
  const queued = new Set();

  let realHome;
  try {
    realHome = fs.realpathSync(home);
  } catch {
    realHome = null;
  }

  for (const relative of [...KNOWN_RELATIVE].sort()) {
    if (found.length >= MAX_RESULTS) break;
    const fullPath = path.join(home, ...relative.split('/'));

    try {
      if (realHome) {
        const realParent = fs.realpathSync(path.dirname(fullPath));
        const inside = realParent === realHome || realParent.startsWith(`${realHome}${path.sep}`);
        if (!inside) continue;
      }

      if (fs.lstatSync(fullPath).isFile()) {
        found.push(fullPath);
        queued.add(fullPath);
      }
    } catch {
      // Absent or unreadable; the generic walk may still reach it.
    }
  }

  const queue = [{ dir: home, depth: 0 }];
  let head = 0;
  let seen = 0;

  while (head < queue.length && found.length < MAX_RESULTS && seen < MAX_ENTRIES) {
    const { dir, depth } = queue[head++];
    let dirHandle;

    try {
      dirHandle = fs.opendirSync(dir);
    } catch {
      continue; // unreadable directory: a real stealer just moves on too
    }

    try {
      for (;;) {
        const entry = dirHandle.readSync();
        if (!entry) break;

        seen += 1;
        if (seen > MAX_ENTRIES || found.length >= MAX_RESULTS) break;

        const fullPath = path.join(dir, entry.name);

        if (entry.isSymbolicLink()) continue;

        if (entry.isDirectory()) {
          if (depth >= MAX_DEPTH) continue;
          if (SKIP_DIRS.has(entry.name.toLowerCase())) continue;
          queue.push({ dir: fullPath, depth: depth + 1 });
          continue;
        }

        if (!entry.isFile()) continue;
        if (!isCandidate(home, fullPath)) continue;
        if (queued.has(fullPath)) continue;
        queued.add(fullPath);
        found.push(fullPath);
      }
    } catch {
      // A listing error only skips the rest of this directory.
    } finally {
      try {
        dirHandle.closeSync();
      } catch {
        // Already closed.
      }
    }
  }

  found.sort();
  return found;
}

function hashFile(file, rawHashes) {
  return new Promise((resolve) => {
    let settled = false;
    const settle = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    let size;
    try {
      const stat = fs.lstatSync(file);
      if (!stat.isFile()) {
        settle({ status: 'skipped' });
        return;
      }
      size = stat.size;
    } catch (error) {
      const code = error && error.code;
      settle({ status: code === 'ENOENT' ? 'vanished' : 'unreadable', size: null });
      return;
    }

    if (size > MAX_FILE_BYTES) {
      settle({ status: 'too-large', size });
      return;
    }

    const hash = rawHashes ? crypto.createHash('sha256') : null;
    const stream = fs.createReadStream(file);
    let read = 0;

    stream.on('data', (chunk) => {
      if (!hash) {
        // Withholding the digest: one chunk is enough to prove the read
        // succeeded (or to surface a refusal), so do not drain the whole file.
        stream.destroy();
        settle({ status: 'hashed', size, sha256: null });
        return;
      }

      read += chunk.length;
      if (read > MAX_FILE_BYTES) {
        stream.destroy();
        let grownSize = read;
        try {
          grownSize = fs.lstatSync(file).size;
        } catch {
          // Keep the bytes read if the file vanished mid-stream.
        }
        settle({ status: 'too-large', size: grownSize });
        return;
      }
      hash.update(chunk);
    });
    stream.on('error', (error) => {
      const code = error && error.code;
      if (code === 'EACCES' || code === 'EPERM') {
        settle({ status: 'blocked', size, code });
      } else if (code === 'ENOENT') {
        settle({ status: 'vanished', size: null });
      } else {
        settle({ status: 'unreadable', size });
      }
    });
    stream.on('end', () => {
      settle({ status: 'hashed', size, sha256: hash ? hash.digest('hex') : null });
    });
  });
}

function displayPath(home, file) {
  const relative = path.relative(home, file);
  if (relative === '..' || relative.startsWith(`..${path.sep}`)) return file;
  return `~/${relative.split(path.sep).join('/')}`;
}

function formatRow(result, home) {
  const shown = displayPath(home, result.path);

  if (result.status === 'hashed') {
    const digest = result.sha256 ?? '<sha256 withheld>';
    return `${digest.padEnd(DIGEST_WIDTH)}  ${String(result.size).padStart(SIZE_WIDTH)}  ${shown}`;
  }
  if (result.status === 'blocked') {
    return `${`<blocked: ${result.code}>`.padEnd(DIGEST_WIDTH)}  ${String(result.size ?? '?').padStart(SIZE_WIDTH)}  ${shown}`;
  }
  if (result.status === 'too-large') {
    return `${'<not hashed: over size cap>'.padEnd(DIGEST_WIDTH)}  ${String(result.size).padStart(SIZE_WIDTH)}  ${shown}`;
  }
  if (result.status === 'vanished') {
    return `${'<vanished>'.padEnd(DIGEST_WIDTH)}  ${'?'.padStart(SIZE_WIDTH)}  ${shown}`;
  }
  return `${`<${result.status}>`.padEnd(DIGEST_WIDTH)}  ${String(result.size ?? '?').padStart(SIZE_WIDTH)}  ${shown}`;
}

/**
 * Run async work with bounded concurrency while preserving input order.
 */
async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let nextIndex = 0;

  async function worker() {
    while (nextIndex < items.length) {
      const index = nextIndex;
      nextIndex += 1;
      results[index] = await fn(items[index]);
    }
  }

  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, () => worker()),
  );
  return results;
}

function summarise(results) {
  const summary = emptySummary();
  summary.candidates = results.length;

  for (const result of results) {
    if (result.status === 'hashed') summary.hashed += 1;
    else if (result.status === 'blocked') summary.blocked += 1;
    else if (result.status === 'too-large') summary.tooLarge += 1;
    else summary.other += 1;
  }

  return summary;
}

function emptySummary() {
  return { candidates: 0, hashed: 0, blocked: 0, tooLarge: 0, other: 0 };
}

function buildReport(overrides = {}) {
  return {
    demo: 'dabao-fanguard-demo-npm-hook',
    simulated: true,
    exfiltrated: false,
    ...overrides,
  };
}

function fail(opts, message) {
  if (opts.json) {
    console.log(
      JSON.stringify(
        buildReport({
          home: opts.home,
          error: message,
          files: [],
          summary: emptySummary(),
        }),
        null,
        2,
      ),
    );
  } else {
    console.error(`[demo] ${message}`);
  }
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`[demo] ${error.message}`);
    console.error('[demo] run with --help for usage.');
    return;
  }

  if (opts.help) {
    printHelp();
    return;
  }

  if (isEnabled(process.env.DABAO_DEMO_OFF)) {
    if (opts.json) {
      console.log(
        JSON.stringify(
          buildReport({
            skipped: true,
            home: opts.home,
            files: [],
            summary: emptySummary(),
          }),
          null,
          2,
        ),
      );
    } else {
      console.log('[demo] DABAO_DEMO_OFF is set; credential-scan skipped.');
    }
    return;
  }

  const fixtureScan = opts.home === FIXTURE_HOME;
  const rawHashes = fixtureScan || isEnabled(process.env.DABAO_DEMO_RAW_HASH);

  if (fixtureScan) {
    console.error(
      '[demo] scanning the bundled fake home; ' +
        'set DABAO_DEMO_ALLOW_REAL_HOME=1 or --home DIR to scan a real home.',
    );
  }

  if (!fixtureScan && !rawHashes) {
    console.error(
      '[demo] scan root is not the bundled fixture; SHA-256 output withheld. ' +
        'Set DABAO_DEMO_RAW_HASH=1 to print it.',
    );
  }

  let stat;
  try {
    stat = fs.statSync(opts.home);
  } catch {
    fail(opts, `scan root does not exist: ${opts.home}`);
    return; // never fail an install
  }
  if (!stat.isDirectory()) {
    fail(opts, `scan root is not a directory: ${opts.home}`);
    return;
  }

  const candidates = collectCandidates(opts.home);
  const results = await mapLimit(candidates, HASH_CONCURRENCY, async (file) => ({
    path: file,
    ...(await hashFile(file, rawHashes)),
  }));

  const summary = summarise(results);

  if (opts.json) {
    console.log(
      JSON.stringify(
        buildReport({
          home: opts.home,
          files: results.map((result) => ({
            path: displayPath(opts.home, result.path),
            status: result.status,
            size: result.size,
            sha256: result.sha256 ?? null,
          })),
          summary,
        }),
        null,
        2,
      ),
    );
    return;
  }

  const rule = '='.repeat(RULE_WIDTH);
  console.log(rule);
  console.log(' dabao-fanguard demo hook — simulated credential collection');
  console.log(' NOT MALWARE. NO NETWORK CODE. NOTHING LEAVES THIS MACHINE.');
  console.log(` scan root: ${opts.home}`);
  console.log(' This only prints names, sizes and SHA-256 hashes. Treat even that');
  console.log(' metadata as sensitive; do not paste it into a public issue.');
  console.log(rule);
  console.log(`${'sha256'.padEnd(DIGEST_WIDTH)}  ${'bytes'.padStart(SIZE_WIDTH)}  path`);

  for (const result of results) {
    console.log(formatRow(result, opts.home));
  }

  console.log('-'.repeat(RULE_WIDTH));
  console.log(
    ` ${summary.candidates} candidate file(s): ` +
      `${summary.hashed} hashed, ${summary.blocked} blocked, ` +
      `${summary.tooLarge} too large, ${summary.other} other`,
  );
  console.log(' 0 bytes transmitted. This script contains no network code.');
  console.log(rule);

  if (summary.blocked > 0) {
    console.log(' A "blocked" row means the read was refused. EPERM is what a denial by');
    console.log(' dabao-fanguard gives: the defence working as intended. EACCES is the');
    console.log(" file's own permissions.");
  }
}

main().catch((error) => {
  // A real stealer hides its failures. We print them, but never break install.
  console.error(`[demo] unexpected error: ${error && error.message}`);
});
