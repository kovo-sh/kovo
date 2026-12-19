/**
 * scripts/pool-join.sh: declarative, idempotent compute-pool node enrollment.
 * Hermetic: a fake ssh runs every remote step locally under a fake $HOME (deps + warm-farm are answered by the shim,
 * docker is a PATH stub), the guardian/foundry sources are tiny temp repos, and scratch lives under ~/.cache/kovo/tmp.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const POOL_JOIN_SH = join(REPO_ROOT, 'scripts/pool-join.sh')
const SCRATCH_ROOT = process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp')
const WORKER_HASH = 'a'.repeat(40)

const BASE_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pool-join-test',
  GIT_AUTHOR_EMAIL: 'pool-join@test.local',
  GIT_COMMITTER_NAME: 'pool-join-test',
  GIT_COMMITTER_EMAIL: 'pool-join@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
for (const k of [
  'KOVO_COMPUTE_POOL',
  'KOVO_STATE_DIR',
  'KOVO_WARM_FARM_HOST',
  'KOVO_REMOTE_REPO_DIR',
])
  delete BASE_ENV[k]

function tempDir(t: TestContext): string {
  mkdirSync(SCRATCH_ROOT, { recursive: true })
  const d = mkdtempSync(join(SCRATCH_ROOT, 'pool-join-test-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function writeExec(path: string, body: string[]) {
  writeFileSync(path, `${body.join('\n')}\n`)
  chmodSync(path, 0o755)
}

function gitRepo(dir: string, file: string): string {
  mkdirSync(dir, { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: dir, encoding: 'utf8', env: BASE_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(dir, file), `${file}\n`)
  git('add', '.')
  git('commit', '-q', '-m', file)
  return git('rev-parse', 'HEAD')
}

/** Canned all-green step-1 probe (the real probe reads this box's kvm/linger/cpus; covered separately). */
const PREFLIGHT_OK = [
  'cpus=32',
  'ram_kb=97000000',
  'docker=ok',
  'node=v99.0.0',
  'git=2.50.0',
  'fstype=btrfs',
  'cow=reflink',
  'rsync=ok',
  'claude=ok',
  'qemu=ok',
  'user=ops',
  'linger=yes',
  'kvm=rw',
  'npmrc=ok',
  'uvtoml=ok',
  'pkg=pacman',
].join(' ')

/** A local "remote": fake ssh logs each step marker and runs the command under FAKE_HOME with a stub docker. */
function lab(t: TestContext, preflight = PREFLIGHT_OK) {
  const root = tempDir(t)
  const bin = join(root, 'bin')
  const home = join(root, 'home')
  const sshLog = join(root, 'ssh.log')
  mkdirSync(bin, { recursive: true })
  mkdirSync(home, { recursive: true })
  writeExec(join(bin, 'ssh'), [
    '#!/usr/bin/env bash',
    // The runtime smoke (kovo-runtime-smoke --host) ssh-es without `--`: answer its verdict first.
    `case "$*" in *kovo-runtime-smoke.mts*) echo '{"ok":true,"runtime":"podman","image":"kovo-worker:v4","elapsedMs":1}'; exit 0 ;; esac`,
    'while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done; shift; host="$1"; shift',
    'printf "%s\\t%s\\n" "$host" "$(printf %s "$1" | tr "\\n" " ")" >>"$SSH_LOG"',
    '[[ "$host" == offline ]] && exit 255',
    'case "$1" in',
    `  *pool-join:preflight*) printf '%s\\n' ${preflight}; exit 0 ;;`,
    '  *ms-playwright*) echo "$FAKE_HOME/.cache/ms-playwright/x/chrome-headless-shell"; exit 0 ;;',
    `  *preflight-node-capabilities.ts*) echo '{"ok":true,"codes":[]}'; exit 0 ;;`,
    `  *pool-join:deps*) printf 'npm=skip\\nimage=fresh\\nworker_hash=%s\\n' "$FAKE_WORKER_HASH"; exit 0 ;;`,
    '  *pool-join:warm-farm*) echo warm=up; exit 0 ;;',
    'esac',
    'HOME="$FAKE_HOME" PATH="$FAKE_BIN:$PATH" exec bash -c "$1"',
  ])
  writeExec(join(bin, 'docker'), [
    '#!/usr/bin/env bash',
    'case "$1" in info) exit 0 ;; image) printf "%s\\n" "$FAKE_WORKER_HASH"; exit 0 ;; esac',
    'exit 1',
  ])
  const guardian = join(root, 'guardian')
  const foundry = join(root, 'foundry')
  const guardianSha = gitRepo(guardian, 'guardian.txt')
  const foundrySha = gitRepo(foundry, 'foundry.txt')
  const poolConfig = join(root, 'state', 'compute-pool.json')
  const env: NodeJS.ProcessEnv = {
    ...BASE_ENV,
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_TMPDIR: join(root, 'scratch'),
    KOVO_STATE_DIR: join(root, 'smoke-state'),
    SSH_LOG: sshLog,
    FAKE_HOME: home,
    FAKE_BIN: bin,
    FAKE_WORKER_HASH: WORKER_HASH,
  }
  const run = (...args: string[]) =>
    spawnSync('bash', [POOL_JOIN_SH, ...args], {
      cwd: REPO_ROOT,
      env,
      encoding: 'utf8',
      timeout: 30_000,
    })
  const live = (...args: string[]) =>
    run(
      'kovo-worker-4',
      '--repo-dir',
      guardian,
      '--foundry-dir',
      foundry,
      '--pool-config',
      poolConfig,
      ...args,
    )
  const sshCalls = () =>
    existsSync(sshLog) ? readFileSync(sshLog, 'utf8').trim().split('\n').filter(Boolean) : []
  return { root, home, guardian, foundry, guardianSha, foundrySha, poolConfig, run, live, sshCalls }
}

const readPool = (path: string) => JSON.parse(readFileSync(path, 'utf8'))
const entryLine = (stdout: string) => {
  const line = stdout.split('\n').find(l => l.startsWith('pool-join: ENTRY '))
  assert.ok(line, stdout)
  return JSON.parse(line.slice('pool-join: ENTRY '.length))
}

describe('pool-join.sh usage', () => {
  test('missing, invalid, or duplicated <ssh-target> exits 2 with usage help', t => {
    const l = lab(t)
    for (const args of [
      [],
      ['ops@kovo-worker-4'],
      ['kovo-worker-4', 'kovo-worker-5'],
      ['kovo-worker-4', '--name'],
    ]) {
      const r = l.run(...args)
      assert.equal(r.status, 2, `${args.join(' ')}: ${r.stdout}${r.stderr}`)
      assert.ok(r.stderr.includes('Usage:'), r.stderr)
    }
    const reserved = l.run('kovo-worker-4', '--name', 'local', '--dry-run')
    assert.equal(reserved.status, 2)
    assert.deepEqual(l.sshCalls(), [])
  })
})

describe('pool-join.sh --dry-run', () => {
  test('prints the ordered eight-step plan and generated entry with zero SSH and zero local writes', t => {
    const l = lab(t)
    const r = l.live('--targets', 'graphapp,chatapp', '--dry-run')
    assert.equal(r.status, 0, r.stderr)
    const steps = r.stdout
      .split('\n')
      .map(line => /^pool-join: {3}(\d)\. (\w[\w-]*)/.exec(line))
      .filter(m => m !== null)
      .map(m => `${m[1]}.${m[2]}`)
    assert.deepEqual(steps, [
      '1.preflight',
      '2.bootstrap',
      '3.deps',
      '4.node-check',
      '5.creds',
      '6.register',
      '7.warm-farm',
      '8.verify',
    ])
    assert.ok(r.stdout.includes(`guardian main@${l.guardianSha.slice(0, 12)}`), r.stdout)
    assert.ok(r.stdout.includes('warm-oss-farm.sh up --targets graphapp,chatapp'), r.stdout)
    const plan = entryLine(r.stdout)
    assert.equal(plan.status, 'added')
    assert.equal(plan.written, false)
    assert.deepEqual(plan.entry, {
      name: 'kovo-worker-4',
      host: 'kovo-worker-4',
      interactive: false,
      repoDir: '~/guardian-lab/repo',
    })
    assert.deepEqual(l.sshCalls(), [])
    assert.equal(existsSync(dirname(l.poolConfig)), false)
    assert.deepEqual(readdirSync(l.home), [])
  })
})

describe('pool-join.sh registration (--register-only)', () => {
  test('missing registry is seeded from DEFAULT_POOL so enrollment never drops implicit nodes; re-run is a no-op', t => {
    const l = lab(t)
    const first = l.live('--register-only')
    assert.equal(first.status, 0, first.stderr)
    assert.equal(entryLine(first.stdout).status, 'added')
    const names = readPool(l.poolConfig).nodes.map((n: { name: string }) => n.name)
    assert.deepEqual(names, [
      'local',
      'kovo-worker-1',
      'kovo-worker-2',
      'kovo-worker-3',
      'kovo-worker-4',
    ])
    assert.equal(statSync(l.poolConfig).mode & 0o777, 0o600)
    const before = readFileSync(l.poolConfig, 'utf8')
    const again = l.live('--register-only')
    assert.equal(again.status, 0, again.stderr)
    assert.equal(entryLine(again.stdout).status, 'unchanged')
    assert.equal(entryLine(again.stdout).written, false)
    assert.equal(readFileSync(l.poolConfig, 'utf8'), before)
    assert.deepEqual(l.sshCalls(), [])
  })

  test('updates an existing node in place, keeps operator keys and sibling nodes, preserves the array shape', t => {
    const l = lab(t)
    mkdirSync(dirname(l.poolConfig), { recursive: true })
    const existing = [
      'local',
      { name: 'kovo-worker-1', reserveRamGb: 8 },
      { name: 'kovo-worker-4', host: 'old-alias', reserveRamGb: 4, disabled: true },
    ]
    writeFileSync(l.poolConfig, JSON.stringify(existing))
    const r = l.live('--register-only')
    assert.equal(r.status, 0, r.stderr)
    assert.equal(entryLine(r.stdout).status, 'updated')
    assert.equal(entryLine(r.stdout).reenabled, true)
    assert.deepEqual(readPool(l.poolConfig), [
      'local',
      { name: 'kovo-worker-1', reserveRamGb: 8 },
      {
        name: 'kovo-worker-4',
        host: 'kovo-worker-4',
        reserveRamGb: 4,
        interactive: false,
        repoDir: '~/guardian-lab/repo',
      },
    ])
    assert.deepEqual(
      readdirSync(dirname(l.poolConfig)).filter(f => f.includes('.tmp')),
      [],
      'no temp file left behind',
    )
  })

  test('refuses to rewrite a corrupt or scheduler-invalid registry', t => {
    const l = lab(t)
    mkdirSync(dirname(l.poolConfig), { recursive: true })
    for (const bad of ['{"nodes": [', '{"nodes": ["local", "local"]}', '{"workers": []}']) {
      writeFileSync(l.poolConfig, bad)
      const r = l.live('--register-only')
      assert.equal(r.status, 1, `${bad}: ${r.stdout}`)
      assert.ok(r.stderr.includes('step=register'), r.stderr)
      assert.equal(readFileSync(l.poolConfig, 'utf8'), bad)
    }
  })
})

describe('pool-join.sh live enrollment (fake ssh)', () => {
  test('converges a fresh box in step order, secret-free, and a re-run is idempotent', t => {
    const l = lab(t)
    const first = l.live('--targets', 'graphapp')
    assert.equal(first.status, 0, `${first.stdout}\n${first.stderr}`)
    assert.ok(
      first.stdout.includes('pool-join: SYNC guardian node=kovo-worker-4 status=SYNCED'),
      first.stdout,
    )
    assert.ok(
      first.stdout.includes('pool-join: SYNC foundry node=kovo-worker-4 status=SYNCED'),
      first.stdout,
    )
    assert.ok(first.stdout.includes('pool-join: READY node=kovo-worker-4'), first.stdout)
    assert.ok(
      /^NODE +CPUS +RAM +DOCKER +GUARDIAN +FOUNDRY +REGISTERED$/m.test(first.stdout),
      first.stdout,
    )
    assert.ok(
      new RegExp(
        `^kovo-worker-4 .* ${l.guardianSha.slice(0, 12)} +${l.foundrySha.slice(0, 12)} +added$`,
        'm',
      ).test(first.stdout),
    )

    const markers = l.sshCalls().map(line => /pool-join:([\w-]+)/.exec(line)?.[1] ?? 'sync')
    assert.deepEqual(markers.slice(0, 2), ['preflight', 'bootstrap'])
    assert.deepEqual(markers.slice(-2), ['warm-farm', 'verify'])
    const deps = markers.indexOf('deps')
    assert.ok(deps > 2 && markers.slice(2, deps).every(m => m === 'sync'), markers.join(','))
    assert.ok(
      markers.slice(deps + 1, -2).every(m => m === 'sync'),
      'node-check runs through sync-warm-farm.sh',
    )
    assert.ok(
      first.stdout.includes('pool-join: NODE_CHECK node=kovo-worker-4 status=PREFLIGHT_OK rc=0'),
      first.stdout,
    )
    for (const call of l.sshCalls()) {
      assert.ok(call.startsWith('kovo-worker-4\t'))
      assert.ok(
        !call.includes('github.pat') && !call.includes('guardian-git'),
        'never ships the push credential',
      )
    }

    const remoteGit = (dir: string) =>
      spawnSync('git', ['-C', join(l.home, 'guardian-lab', dir), 'rev-parse', 'HEAD'], {
        encoding: 'utf8',
        env: BASE_ENV,
      }).stdout.trim()
    assert.equal(remoteGit('repo'), l.guardianSha)
    assert.equal(remoteGit('foundry'), l.foundrySha)
    for (const d of [
      'guardian-lab/repo',
      'guardian-lab/foundry',
      'guardian-data',
      'guardian-data/credentials',
    ]) {
      assert.equal(statSync(join(l.home, d)).mode & 0o777, 0o700, d)
    }
    assert.deepEqual(readdirSync(join(l.home, 'guardian-data', 'credentials')), [])
    assert.ok(
      readPool(l.poolConfig).nodes.some((n: { name: string }) => n.name === 'kovo-worker-4'),
    )

    const again = l.live()
    assert.equal(again.status, 0, `${again.stdout}\n${again.stderr}`)
    assert.ok(
      again.stdout.includes('SYNC guardian node=kovo-worker-4 status=ALREADY_SYNCED'),
      again.stdout,
    )
    assert.ok(
      again.stdout.includes('SYNC foundry node=kovo-worker-4 status=ALREADY_SYNCED'),
      again.stdout,
    )
    assert.ok(
      again.stdout.includes('BOOTSTRAP node=kovo-worker-4 repo=existing foundry=existing'),
      again.stdout,
    )
    assert.equal(entryLine(again.stdout).status, 'unchanged')
    assert.ok(again.stdout.includes('pool-join: READY node=kovo-worker-4'), again.stdout)
  })

  test('an unreachable box exits 75 before any registration', t => {
    const l = lab(t)
    const r = l.run(
      'offline',
      '--repo-dir',
      l.guardian,
      '--foundry-dir',
      l.foundry,
      '--pool-config',
      l.poolConfig,
    )
    assert.equal(r.status, 75, r.stdout)
    assert.ok(
      r.stdout.includes('pool-join: UNREACHABLE node=offline host=offline step=preflight'),
      r.stdout,
    )
    assert.equal(existsSync(l.poolConfig), false)
  })
})

describe('pool-join.sh git floor (one floor with preflight-node-capabilities --print-git-min)', () => {
  const gitMin = spawnSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts/preflight-node-capabilities.ts'), '--print-git-min'],
    { encoding: 'utf8' },
  ).stdout.trim()

  test('--dry-run names the shared git floor', t => {
    const r = lab(t).live('--dry-run')
    assert.equal(r.status, 0, r.stderr)
    assert.ok(r.stdout.includes(`git>=${gitMin}`), r.stdout)
  })

  test('a remote git below the floor (or absent) fails preflight before registration; 2-part floor versions pass', t => {
    for (const [git, reason] of [
      ['git=2.47.1', 'git-2.47.1-below-'],
      ['git=', 'git-missing'],
    ] as const) {
      const l = lab(t, PREFLIGHT_OK.replace('git=2.50.0', git))
      const r = l.live()
      assert.notEqual(r.status, 0, r.stdout)
      assert.match(r.stdout + r.stderr, new RegExp(`step=preflight reason=[^\\n]*${reason}`))
      assert.equal(existsSync(l.poolConfig), false)
    }
    const [maj, min] = gitMin.split('.')
    const atFloor = lab(t, PREFLIGHT_OK.replace('git=2.50.0', `git=${maj}.${min}`)).live()
    assert.equal(atFloor.status, 0, atFloor.stdout + atFloor.stderr)
    assert.doesNotMatch(atFloor.stdout + atFloor.stderr, /git-\S*below/)
  })
})

describe('pool-join.sh secret + scratch hygiene', () => {
  test('the script never names the push credential and keeps scratch off bare /tmp', () => {
    const text = readFileSync(POOL_JOIN_SH, 'utf8')
    assert.ok(!text.includes('github.pat') && !text.includes('guardian-git'))
    assert.ok(!/(?<!kovo)\/tmp\b/.test(text))
  })
})
