/**
 * merge-batch postGateChecks: the lease it holds can lapse mid-check (QA bug-hunt 5f6f7f95e P2).
 *
 * The one lease held across merge-batch.mjs `postGateChecks` is the early Layer-1 pool placement lease
 * (merge-batch-landing.mts `runEarlyLayer1OnPool`, under `landingChecks`). Its heartbeat only logs a lapse; another
 * holder may then own the slot. The runner re-verifies ownership after the legs and BEFORE reading their result: a
 * lapsed or unverifiable lease is `unavailable` (CLI exit 75 -> landing `GATE_UNAVAILABLE`, `fault: 'infra'`),
 * never a verdict.
 *
 * Hermetic: injected-io runner cases, plus the real `early-layer1-pool` CLI over a real `pool-scheduler pick`, a real
 * lease ledger file and loopback ssh / scp shims, whose stand-in remote legs prune the lease mid-run.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  EARLY_L1_ARTIFACTS_FRAME,
  type PoolLayer1Io,
  runEarlyLayer1OnPool,
} from '../scripts/lib/merge-batch-landing.mts'
import { probeFixture, IDLE_PROBE, HALF_LOADED_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LANDING_CLI = join(REPO_ROOT, 'scripts', 'lib', 'merge-batch-landing.mts')
const NODE = 'kovo-worker-1'
const PLACED = JSON.stringify({
  action: 'place',
  local: false,
  host: 'kw-1',
  node: 'kw-1',
  leaseId: 'lease-1',
})

function tmp(t: TestContext, tag: string): string {
  const d = mkdtempSync(join(tmpdir(), `kovo-postgate-lease-${tag}-`))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** A real artifacts frame line (exit-codes only), as the remote command prints it. */
function frameLine(t: TestContext): string {
  const src = tmp(t, 'frame')
  writeFileSync(join(src, 'exit-codes'), 'L1_LEG_RC=0\n')
  const tar = spawnSync('tar', ['-czf', '-', '-C', src, 'exit-codes'])
  assert.equal(tar.status, 0, String(tar.stderr))
  return `${EARLY_L1_ARTIFACTS_FRAME}${tar.stdout.toString('base64')}\n`
}

/** Injected pool io: `renew` decides whether the lease is still ours; the remote job may lapse it mid-run. */
function fakeIo(t: TestContext, renew: () => unknown, duringJob: () => void = () => {}) {
  const calls: string[][] = []
  const said: string[] = []
  const frame = frameLine(t)
  const io: PoolLayer1Io = {
    scheduler: args => {
      calls.push([...args])
      return { status: 0, stdout: args[0] === 'pick' ? PLACED : '{}', stderr: '' }
    },
    runRemoteJob: async job => {
      duringJob()
      job.stdout.write(frame)
      return { ok: true, exitCode: 0 }
    },
    renewLease: renew,
    say: line => void said.push(line),
  }
  return { io, calls, said }
}

describe('early Layer-1 pool lease re-verified before its result is read', () => {
  test('lease still held: the legs ran, artifacts extracted, lease released', async t => {
    const artDir = join(tmp(t, 'art'), 'artifacts')
    const { io, calls } = fakeIo(t, () => ({ id: 'lease-1' }))
    const run = await runEarlyLayer1OnPool({ repo: artDir, tipSha: 'a'.repeat(40), artDir }, io)
    assert.deepEqual(run, { kind: 'ran', node: 'kw-1' })
    assert.ok(existsSync(join(artDir, 'exit-codes')))
    assert.deepEqual(calls.at(-1), ['release', '--lease-id', 'lease-1', '--json'])
  })

  test('lease lapsed while the legs ran: unavailable, nothing extracted, release still attempted', async t => {
    const artDir = join(tmp(t, 'art'), 'artifacts')
    let held = true
    const { io, calls, said } = fakeIo(
      t,
      () => (held ? { id: 'lease-1' } : null),
      () => void (held = false),
    )
    const run = await runEarlyLayer1OnPool({ repo: artDir, tipSha: 'b'.repeat(40), artDir }, io)
    assert.equal(run.kind, 'unavailable')
    assert.ok(
      run.kind === 'unavailable' && run.reason.includes('pool lease lease-1 expired or pruned'),
      JSON.stringify(run),
    )
    assert.equal(
      existsSync(join(artDir, 'exit-codes')),
      false,
      'a lapsed lease must not yield a verdict',
    )
    assert.ok(
      said.some(l => l.startsWith('early-layer1: LEASE_LOST lease=lease-1 node=kw-1')),
      said.join('\n'),
    )
    assert.deepEqual(calls.at(-1), ['release', '--lease-id', 'lease-1', '--json'])
  })

  test('ownership unverifiable (ledger renew throws): unavailable, never a pass', async t => {
    const artDir = join(tmp(t, 'art'), 'artifacts')
    const { io } = fakeIo(t, () => {
      throw new Error('ledger lock busy')
    })
    const run = await runEarlyLayer1OnPool({ repo: artDir, tipSha: 'c'.repeat(40), artDir }, io)
    assert.equal(run.kind, 'unavailable')
    assert.ok(
      run.kind === 'unavailable' &&
        run.reason.includes('ownership unverifiable (ledger lock busy)'),
      JSON.stringify(run),
    )
    assert.equal(existsSync(join(artDir, 'exit-codes')), false)
  })
})

/** Fixture repo whose stand-in flip gate writes Layer-1 artifacts and, with E2E_LAPSE=1, prunes every lease. */
function fixtureRepo(t: TestContext, env: NodeJS.ProcessEnv) {
  const root = tmp(t, 'e2e')
  const repo = join(root, 'repo')
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const prune =
    `const f=process.env.KOVO_POOL_LEASES_PATH;const l=JSON.parse(require('fs').readFileSync(f,'utf8'));` +
    `l.leases=[];require('fs').writeFileSync(f,JSON.stringify(l))`
  const gate = [
    '#!/bin/bash',
    'art=""; while [ $# -gt 0 ]; do [ "$1" = --artifacts ] && art="$2"; shift; done',
    'mkdir -p "$art/layer1"',
    'printf "L1_LEG_RC=0\\n" >"$art/exit-codes"',
    'printf "TAP version 13\\n# pass 1\\n# fail 0\\n" >"$art/layer1/unit0.tap"',
    `[ "\${E2E_LAPSE:-0}" = 1 ] && node -e ${JSON.stringify(prune)}`,
    'exit 0',
  ].join('\n')
  writeFileSync(join(repo, 'scripts', 'verify-flip-gates.sh'), `${gate}\n`)
  chmodSync(join(repo, 'scripts', 'verify-flip-gates.sh'), 0o755)
  git(root, 'init', '-q', '-b', 'main', repo)
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const tip = git(repo, 'rev-parse', 'HEAD')
  const remoteHome = join(root, 'remote-home')
  mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
  git(root, 'clone', '-q', repo, join(remoteHome, 'guardian-lab', 'repo'))
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const strip =
    'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const shims = {
    ssh: `#!/usr/bin/env bash\nset -euo pipefail\n${strip}\nshift; SCRIPT="$*"
HOME=${JSON.stringify(remoteHome)} /bin/sh -c "$SCRIPT"\n`,
    scp: `#!/usr/bin/env bash\nset -euo pipefail\n${strip}\ncp "\${1#*:}" "\${2#*:}"\n`,
  }
  for (const [name, body] of Object.entries(shims)) {
    writeFileSync(join(bin, name), body)
    chmodSync(join(bin, name), 0o755)
  }
  const ledger = join(root, 'pool-leases.json')
  const cliEnv: NodeJS.ProcessEnv = {
    ...env,
    KOVO_COMPUTE_POOL: `local,${NODE}`,
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: HALF_LOADED_PROBE, [NODE]: IDLE_PROBE }),
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_GATE_STATE_DIR: join(root, 'state'),
  }
  return { root, repo, tip, ledger, cliEnv }
}

function baseEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'postgate-lease-e2e',
    GIT_AUTHOR_EMAIL: 'postgate-lease@test.local',
    GIT_COMMITTER_NAME: 'postgate-lease-e2e',
    GIT_COMMITTER_EMAIL: 'postgate-lease@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    CI: '',
  }
  for (const k of [
    'GIT_DIR',
    'GIT_WORK_TREE',
    'GIT_INDEX_FILE',
    'NODE_TEST_CONTEXT',
    'KOVO_POOL_OFF',
  ])
    delete env[k]
  return env
}

function runCli(f: ReturnType<typeof fixtureRepo>, artDir: string, lapse: boolean) {
  return spawnSync(process.execPath, [LANDING_CLI, 'early-layer1-pool', f.repo, f.tip, artDir], {
    cwd: f.repo,
    encoding: 'utf8',
    env: { ...f.cliEnv, E2E_LAPSE: lapse ? '1' : '0' },
    timeout: 30_000,
  })
}

describe(
  'early-layer1-pool CLI over a real pool pick + lease ledger',
  { concurrency: true },
  () => {
    test('lease held through the legs: exit 0, artifacts pulled back, lease released', t => {
      const f = fixtureRepo(t, baseEnv())
      const artDir = join(f.root, 'art')
      const r = runCli(f, artDir, false)
      assert.equal(r.status, 0, r.stderr)
      assert.match(readFileSync(join(artDir, 'exit-codes'), 'utf8'), /L1_LEG_RC=0/)
      const ledger = JSON.parse(readFileSync(f.ledger, 'utf8')) as { leases: unknown[] }
      assert.deepEqual(ledger.leases, [], 'the placement lease is released')
    })

    test('lease pruned while the legs ran: exit 75 EARLY_L1_UNAVAILABLE, no artifacts (no verdict)', t => {
      const f = fixtureRepo(t, baseEnv())
      const artDir = join(f.root, 'art')
      const r = runCli(f, artDir, true)
      assert.equal(r.status, 75, r.stderr)
      assert.ok(/EARLY_L1_UNAVAILABLE .*pool lease \S+ expired or pruned/.test(r.stderr), r.stderr)
      assert.ok(/early-layer1: LEASE_LOST lease=\S+ node=/.test(r.stderr), r.stderr)
      assert.equal(
        existsSync(join(artDir, 'exit-codes')),
        false,
        'a lapsed lease must not yield a verdict',
      )
    })
  },
)
