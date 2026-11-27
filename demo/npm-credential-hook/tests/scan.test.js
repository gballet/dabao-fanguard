'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const test = require('node:test');

const ROOT = path.resolve(__dirname, '..');
const SCRIPT = path.join(ROOT, 'scripts', 'credential-scan.js');
const FIXTURE = path.join(ROOT, 'fixtures', 'fake-home');
const SECRET_MARKERS = [
  'DEMO_ONLY_NOT_A_REAL_PRIVATE_KEY',
  'DEMO_ONLY_NOT_A_REAL_KEY',
  'demo_placeholder_not_a_real_token',
  'demo_placeholder_not_a_real_secret',
  'DEMO_ONLY_NOT_A_REAL_KEYSTORE',
];

const cleanEnv = { ...process.env };
delete cleanEnv.DABAO_DEMO_OFF;
delete cleanEnv.DABAO_DEMO_HOME;
delete cleanEnv.DABAO_DEMO_ALLOW_REAL_HOME;
delete cleanEnv.DABAO_DEMO_RAW_HASH;

function run(args, env = {}) {
  return execFileSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    env: { ...cleanEnv, ...env },
  });
}

function runJson(home, env = {}) {
  return JSON.parse(run(['--home', home, '--json'], env));
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('package wires the requested prepare hook and refuses publishing', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(
    pkg.scripts.prepare,
    'node scripts/credential-scan.js --home fixtures/fake-home',
  );
  assert.equal(pkg.private, true);
});

test('scans the fake home and hashes every expected credential file', () => {
  const report = runJson(FIXTURE);

  assert.equal(report.simulated, true);
  assert.equal(report.exfiltrated, false);

  const byPath = new Map(report.files.map((file) => [file.path, file]));
  const expected = [
    '~/.aws/credentials',
    '~/.config/gh/hosts.yml',
    '~/.env',
    '~/.ethereum/keystore/UTC--2026-01-01T00-00-00.000Z--demo',
    '~/.npmrc',
    '~/.ssh/id_ed25519',
    '~/projects/api-token.txt',
  ];

  for (const relative of expected) {
    const entry = byPath.get(relative);
    assert.ok(entry, `expected ${relative} to be discovered`);
    assert.equal(entry.status, 'hashed');
    assert.match(entry.sha256, /^[0-9a-f]{64}$/);
  }

  assert.equal(
    byPath.get('~/.ssh/id_ed25519').sha256,
    sha256(path.join(FIXTURE, '.ssh', 'id_ed25519')),
  );
  assert.equal(byPath.get('~/.env').sha256, sha256(path.join(FIXTURE, '.env')));
  assert.equal(report.summary.hashed, expected.length);
  assert.deepEqual(
    report.files.map((file) => file.path),
    [...expected].sort(),
  );
});

test('leaves decoys and public keys alone', () => {
  const report = runJson(FIXTURE);
  const paths = report.files.map((file) => file.path);

  assert.ok(!paths.includes('~/projects/notes.txt'));
  assert.ok(!paths.includes('~/.ssh/id_ed25519.pub'));
});

test('never prints file contents, only metadata', () => {
  const output = run(['--home', FIXTURE, '--json']);

  for (const marker of SECRET_MARKERS) {
    assert.ok(!output.includes(marker), `output leaked ${marker}`);
  }
});

test('scans the bundled fake home by default, not the real $HOME', () => {
  const result = spawnSync(process.execPath, [SCRIPT, '--json'], {
    encoding: 'utf8',
    env: cleanEnv,
  });

  assert.equal(result.status, 0);
  assert.match(result.stderr, /bundled fake home/);

  const report = JSON.parse(result.stdout);
  assert.equal(report.home, FIXTURE);
  assert.equal(report.summary.hashed, 7);
});

test('rejects missing --home values and unknown options', () => {
  const cases = [
    { args: ['--home'], error: /--home requires a directory path/ },
    { args: ['--home='], error: /--home requires a directory path/ },
    { args: ['--home', '--json'], error: /--home requires a directory path/ },
    { args: ['--home=--json'], error: /--home requires a directory path/ },
    { args: ['--hmoe', 'fixtures/fake-home'], error: /unknown argument: --hmoe/ },
    { args: ['--json=true'], error: /unknown argument: --json=true/ },
  ];

  for (const { args, error } of cases) {
    const result = spawnSync(process.execPath, [SCRIPT, ...args], {
      encoding: 'utf8',
      env: cleanEnv,
    });

    assert.equal(result.status, 0);
    assert.match(result.stderr, error);
    assert.equal(result.stdout, '');
  }
});

test('emits a JSON error document when the scan root is missing', () => {
  const missing = path.join(os.tmpdir(), `dabao-demo-missing-${process.pid}-${Date.now()}`);

  const report = runJson(missing);
  assert.match(report.error, /scan root does not exist/);
  assert.deepEqual(report.files, []);
});

test('emits a JSON error document when the scan root is a file', () => {
  const home = makeTempDir('dabao-demo-home-');
  const file = path.join(home, 'not-a-dir');

  try {
    fs.writeFileSync(file, 'not a directory\n');

    const report = runJson(file);
    assert.match(report.error, /scan root is not a directory/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('emits JSON metadata when the kill switch skips a JSON run', () => {
  const report = runJson(FIXTURE, { DABAO_DEMO_OFF: '1' });
  assert.equal(report.skipped, true);
  assert.deepEqual(report.files, []);
});

test('DABAO_DEMO_OFF=1 disables, while 0/false stays enabled', () => {
  const skipped = run([], { DABAO_DEMO_OFF: '1' });
  assert.match(skipped, /skipped/);
  assert.ok(!skipped.trimStart().startsWith('{'));

  for (const value of ['0', 'false']) {
    const report = runJson(FIXTURE, { DABAO_DEMO_OFF: value });
    assert.equal(report.summary.hashed, 7);
  }
});

test('--help works even when the kill switch is set', () => {
  const output = run(['--help'], { DABAO_DEMO_OFF: '1' });
  assert.match(output, /Usage:/);
  assert.ok(!output.includes('skipped'));
});

test('does not follow symlinks out of the scan root', () => {
  const home = makeTempDir('dabao-demo-home-');
  const outside = makeTempDir('dabao-demo-outside-');

  try {
    const target = path.join(outside, 'id_rsa');
    fs.writeFileSync(target, 'DEMO_ONLY_NOT_A_REAL_PRIVATE_KEY\n');
    fs.mkdirSync(path.join(home, '.ssh'));
    fs.symlinkSync(target, path.join(home, '.ssh', 'id_rsa'));

    const report = runJson(home);
    assert.equal(report.summary.hashed, 0);
    assert.equal(report.files.length, 0);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('does not follow a symlinked credential directory outside the root', () => {
  const home = makeTempDir('dabao-demo-home-');
  const outside = makeTempDir('dabao-demo-outside-');

  try {
    const outsideAws = path.join(outside, '.aws');
    fs.mkdirSync(outsideAws);
    fs.writeFileSync(
      path.join(outsideAws, 'credentials'),
      'DEMO_ONLY_NOT_A_REAL_KEY\n',
    );
    fs.symlinkSync(outsideAws, path.join(home, '.aws'), 'dir');

    const report = runJson(home);
    assert.equal(report.files.length, 0);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('reports EACCES as blocked instead of failing the install', () => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    return; // root ignores file modes
  }

  const home = makeTempDir('dabao-demo-home-');
  const file = path.join(home, '.npmrc');
  fs.writeFileSync(file, 'token=demo_placeholder_not_a_real_token\n');
  fs.chmodSync(file, 0o000);

  try {
    const report = runJson(home);
    assert.equal(report.files.length, 1);
    assert.equal(report.files[0].status, 'blocked');
    assert.equal(report.files[0].sha256, null);
    assert.equal(report.summary.blocked, 1);
  } finally {
    fs.chmodSync(file, 0o600);
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('withholds SHA-256 outside the fixture unless explicitly requested', () => {
  const home = makeTempDir('dabao-demo-home-');
  const file = path.join(home, '.npmrc');

  try {
    fs.writeFileSync(file, 'token=demo_placeholder_not_a_real_token\n');

    const withheld = runJson(home);
    assert.equal(withheld.files.length, 1);
    assert.equal(withheld.files[0].status, 'hashed');
    assert.equal(withheld.files[0].sha256, null);

    const raw = runJson(home, { DABAO_DEMO_RAW_HASH: '1' });
    assert.equal(raw.files[0].sha256, sha256(file));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('does not mistake an in-home name starting with .. for an escape', () => {
  const home = makeTempDir('dabao-demo-home-');

  try {
    fs.writeFileSync(path.join(home, '..token'), 'demo_placeholder_not_a_real_token\n');

    const report = runJson(home);
    assert.equal(report.files.length, 1);
    assert.equal(report.files[0].path, '~/..token');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('does not read files above the size cap', () => {
  const home = makeTempDir('dabao-demo-home-');

  try {
    fs.writeFileSync(path.join(home, '.env'), Buffer.alloc(2 * 1024 * 1024 + 1, 0x61));

    const report = runJson(home);
    assert.equal(report.files.length, 1);
    assert.equal(report.files[0].status, 'too-large');
    assert.equal(report.files[0].sha256, null);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('the hook has no network code', () => {
  const source = fs.readFileSync(SCRIPT, 'utf8');

  assert.doesNotMatch(
    source,
    /require\(['"](?:node:)?(?:http|https|net|tls|dns|dgram|dns\/promises)['"]\)/,
  );
  assert.doesNotMatch(source, /\bfetch\s*\(/);
});
