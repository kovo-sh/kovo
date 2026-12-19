/**
 * ci-auto-heal verification placement: when the pool registry disables this host's `local` node, the CI_ONLY
 * merge-gate re-runs and the GHA-timeout file re-runs run on a pool remote (`pool-scheduler.mjs pick --exclude-node
 * local` + `remote-exec` at the run's headSha), never here; with no remote available the tick is VERIFY_UNPLACED
 * (no main-red.lock, nothing cached, retried next tick). Injected exec (scheduler answers) + a real process over
 * loopback ssh / scp shims and a PATH `npx` shim.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { healVerifyPlacement } from '../scripts/lib/ci-heal-local-verify.mts'
import { formatToolchainAttestation } from '../scripts/lib/gate-toolchain-attestation.mts'
import { probeFixture, IDLE_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const mod = (await import(pathToFileURL(CLI).href)) as { main: (...a: any[]) => number }

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const HEAD = 'c'.repeat(40)
const FILE = 'tests/widget.test.ts'
const NODE = 'kovo-worker-1'
const POOL_LOCAL_DISABLED = JSON.stringify([{ name: 'local', disabled: true }, { name: NODE }])
const TS = '2026-12-13T00:00:00.0000000Z'
const JOB = 'fast-tests (1)'
const STEP = 'Run fast hermetic unit suites (shard 1/4, quarantine & orphan enforced)'
const TOOLCHAIN = { node: 'v26.14.0', ts: '5.9.3' }
const attested = { kind: 'attested' as const, toolchain: TOOLCHAIN }

const failedRun = (head = HEAD) => ({
  databaseId: 900,
  headSha: head,
  status: 'completed',
  conclusion: 'failure',
  createdAt: '2026-12-13T00:00:00Z',
  url: 'https://github.com/kovo-sh/kovo/actions/runs/900',
  attempt: 1,
})
const jobsJson = JSON.stringify({
  jobs: [{ name: JOB, conclusion: 'failure', steps: [{ name: STEP, conclusion: 'failure' }] }],
})
const ciOnlyLog = [
  formatToolchainAttestation(attested),
  'Fast-test summary (12.3s): 40/41 files passed, 1 failed (2/3 cases passed)',
  `  FAIL ${FILE} (1 unlisted / 3 cases, 120ms) — 1 failing case`,
  '      AssertionError [ERR_ASSERTION]: Expected values to be strictly equal',
]
  .map(msg => `${JOB}\t${STEP}\t${TS} ${msg}`)
  .join('\n')
const timeoutLog = `${JOB}\t${STEP}\t${TS} FAIL ${FILE} (1 unlisted / 0 cases) — <timeout> — TIMEOUT (>110s)`

const gateReport = (ok: boolean) =>
  JSON.stringify({
    ok,
    toolchain: attested,
    files: [{ file: FILE, tests: 3, pass: ok ? 3 : 0, ok }],
    failedFiles: ok ? [] : [{ file: FILE }],
  })

function sandbox(extraEnv: Record<string, string> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-placement-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(join(root, 'tests'), { recursive: true })
  writeFileSync(join(root, 'scripts', 'kernel-manifest.json'), '{"version":1,"files":[]}')
  writeFileSync(join(root, FILE), '')
  const state = join(dir, 'state')
  const env: Record<string, string> = {
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
    KOVO_COMPUTE_POOL: POOL_LOCAL_DISABLED,
    ...extraEnv,
  }
  return {
    dir,
    root,
    env,
    lockFile: join(state, 'main-red.lock'),
    stateFile: join(state, 'ci-heal-state.json'),
  }
}

type Reply = { code: number; stdout: string; stderr?: string }
type Remote = (cmd: string) => Reply
/** The node-side result line for the nonce the remote command carries (what remoteTestCommand prints). */
const resultLine = (cmd: string, rc: number, stdout: string) => {
  const nonce = /KOVO_HEAL_VERIFY_RESULT ([0-9a-f]{16}) /.exec(cmd)![1]
  const b64 = Buffer.from(stdout).toString('base64')
  return `remote noise\nKOVO_HEAL_VERIFY_RESULT ${nonce} rc=${rc} stdout=${b64}\n`
}
const remoteReply =
  (rc: number, stdout: string): Remote =>
  cmd => ({
    code: 0,
    stdout: JSON.stringify({ ok: true, exitCode: 0, reason: 'pass' }),
    stderr: resultLine(cmd, rc, stdout),
  })
const placed = { action: 'place', node: NODE, host: NODE, leaseId: 'lease-1' }

/** One `main` tick with an injected exec: gh replies, scheduler answers (`pick`, `remote`), local runs recorded. */
function tick(
  argv: string[],
  o: { log: string; pick?: object; remote?: Remote; local?: Reply; env?: Record<string, string> },
) {
  const sb = sandbox(o.env)
  const calls: { cmd: string; args: string[] }[] = []
  const exec = (cmd: string, args: string[]): Reply => {
    calls.push({ cmd, args })
    if (cmd === 'gh' && args[1] === 'list')
      return { code: 0, stdout: JSON.stringify([failedRun()]) }
    if (cmd === 'gh' && args.includes('jobs')) return { code: 0, stdout: jobsJson }
    if (cmd === 'gh' && args.includes('--log-failed')) return { code: 0, stdout: o.log }
    if (cmd === process.execPath && args[0]?.endsWith('pool-scheduler.mjs')) {
      if (args[1] === 'pick') return { code: 0, stdout: `${JSON.stringify(o.pick ?? placed)}\n` }
      if (args[1] === 'release')
        return { code: 0, stdout: JSON.stringify({ leaseId: args[3], released: true }) }
      return o.remote!(args[args.indexOf('--cmd') + 1]!)
    }
    if (cmd === 'bash' || cmd === 'npx') return o.local ?? { code: 0, stdout: gateReport(true) }
    return { code: 0, stdout: '' }
  }
  const out: string[] = []
  const err: string[] = []
  const code = mod.main([...argv, '--json', '--root', sb.root], {
    exec,
    env: sb.env,
    now: () => '2026-12-13T00:00:00.000Z',
    stdout: (s: string) => out.push(s),
    stderr: (s: string) => err.push(s),
  })
  const sched = (sub: string) =>
    calls.filter(
      c =>
        c.cmd === process.execPath &&
        c.args[0]?.endsWith('pool-scheduler.mjs') &&
        c.args[1] === sub,
    )
  return {
    code,
    json: JSON.parse(out.join('').trim().split('\n').pop()!),
    locked: existsSync(sb.lockFile),
    state: existsSync(sb.stateFile) ? JSON.parse(readFileSync(sb.stateFile, 'utf8')) : null,
    localRuns: calls.filter(c => c.cmd === 'bash' || c.cmd === 'npx').length,
    worktreeAdds: calls.filter(c => c.cmd === 'git' && c.args.includes('worktree')).length,
    picks: sched('pick'),
    remoteExecs: sched('remote-exec'),
    releases: sched('release'),
    dispatches: calls.filter(c => c.cmd === 'node' && c.args[0] === 'scripts/kovo-dispatch.mjs'),
    stderr: err.join(''),
  }
}
const flag = (args: string[], f: string) => args[args.indexOf(f) + 1]

describe('ci-auto-heal with `local` disabled: verification runs on a pool remote', () => {
  it('CI_ONLY: 3 merge-gate re-runs via remote-exec at the run head, none here, lease released', () => {
    const t = tick(['--check'], { log: ciOnlyLog, remote: remoteReply(0, gateReport(true)) })
    assert.equal(t.json.status, 'CI_ONLY_NO_LOCK', JSON.stringify(t.json))
    assert.equal(t.locked, false)
    assert.equal(t.localRuns, 0, 'no test command ran on the merge host')
    assert.equal(t.worktreeAdds, 0, 'no scratch worktree on the merge host')
    assert.equal(t.picks.length, 1)
    assert.equal(flag(t.picks[0]!.args, '--exclude-node'), 'local')
    assert.equal(t.remoteExecs.length, 3)
    for (const { args } of t.remoteExecs) {
      assert.equal(flag(args, '--base-ref'), HEAD)
      assert.equal(flag(args, '--host'), NODE)
      const cmd = flag(args, '--cmd')!
      assert.ok(cmd.includes("'scripts/run-fast-tests.sh' '--suites-only'"), cmd)
      assert.ok(cmd.includes(`'--file' '${FILE}'`), cmd)
    }
    assert.deepEqual(
      t.releases.map(r => flag(r.args, '--lease-id')),
      ['lease-1'],
    )
    assert.deepEqual(t.state.runs['900'].workerVerify.ranOn, {
      node: NODE,
      host: NODE,
      leaseReleased: true,
    })
  })

  it('a failure the remote reproduces locks (same verdict rules as a local re-run)', () => {
    const t = tick(['--check'], { log: ciOnlyLog, remote: remoteReply(1, gateReport(false)) })
    assert.equal(t.json.status, 'FAILED')
    assert.equal(t.locked, true)
    assert.equal(t.remoteExecs.length, 1)
    assert.equal(t.state.runs['900'].workerVerify.verdict, 'reproduced')
  })

  it('a remote transport fault (no result line) is inconclusive and locks, never green', () => {
    const remote: Remote = () => ({
      code: 1,
      stdout: JSON.stringify({ ok: false, reason: 'job_failed' }),
    })
    const t = tick(['--check'], { log: ciOnlyLog, remote })
    assert.equal(t.json.status, 'FAILED')
    assert.equal(t.locked, true)
    assert.equal(t.state.runs['900'].workerVerify.verdict, 'inconclusive')
  })

  it('GHA-timeout files re-run remotely at the local budgets: a counted pass is LOCAL_GREEN_CI_TIMEOUT', () => {
    const t = tick(['--check'], {
      log: timeoutLog,
      remote: remoteReply(0, 'ℹ tests 1\nℹ pass 1\n'),
    })
    assert.equal(t.json.status, 'LOCAL_GREEN_CI_TIMEOUT', t.stderr)
    assert.equal(t.localRuns, 0)
    assert.equal(t.remoteExecs.length, 1)
    const cmd = flag(t.remoteExecs[0]!.args, '--cmd')!
    assert.ok(
      cmd.includes(
        `timeout -k 1 55 'bash' '-c' '. "$1" && prefer_mise_node && shift && exec "$@"' ` +
          `'ci-heal-pinned-node' 'scripts/lib/prefer-mise-node.sh' ` +
          `'npx' 'tsx' '--test' '--test-timeout=25000' '${FILE}'`,
      ),
      cmd,
    )
  })

  it('a remote run hitting the file budget (rc 124) reproduces the GHA timeout and locks', () => {
    const t = tick(['--check'], { log: timeoutLog, remote: remoteReply(124, '') })
    assert.equal(t.json.status, 'FAILED')
    assert.equal(t.locked, true)
    assert.equal(t.state.runs['900'].localVerify.verdict, 'local_fail')
  })
})

describe('ci-auto-heal with `local` disabled and no remote: VERIFY_UNPLACED', () => {
  const noRemote = { action: 'wait', reason: 'nodes_unavailable' }

  for (const [rung, log] of [
    ['CI_ONLY', ciOnlyLog],
    ['GHA timeout', timeoutLog],
  ] as const)
    it(`${rung}: no lock, nothing cached, nothing run here; the next tick with a remote verifies`, () => {
      const t = tick(['--check'], { log, pick: noRemote })
      assert.equal(t.json.status, 'VERIFY_UNPLACED')
      assert.equal(t.code, 1, '--check still reports main red')
      assert.equal(t.locked, false)
      assert.equal(t.localRuns, 0)
      assert.equal(t.remoteExecs.length, 0)
      assert.equal(t.state, null, 'no verdict / classification cached')
      assert.ok(
        t.stderr.includes('VERIFY_UNPLACED run=900 detail=pick: nodes_unavailable'),
        t.stderr,
      )
    })

  it('--heal dispatches nothing and exits 0 (retried next tick)', () => {
    const t = tick(['--heal', '--max-attempts', '1'], { log: ciOnlyLog, pick: noRemote })
    assert.equal(t.json.status, 'VERIFY_UNPLACED')
    assert.equal(t.code, 0)
    assert.equal(t.dispatches.length, 0)
    assert.equal(t.locked, false)
  })

  it('a node the scheduler reports unreachable (fallbackLocal) is unplaced, never a local re-run', () => {
    const remote: Remote = () => ({
      code: 75,
      stdout: JSON.stringify({
        ok: false,
        exitCode: 75,
        fallbackLocal: true,
        reason: 'ssh_unreachable',
      }),
    })
    const t = tick(['--check'], { log: ciOnlyLog, remote })
    assert.equal(t.json.status, 'VERIFY_UNPLACED')
    assert.equal(t.locked, false)
    assert.equal(t.localRuns, 0)
    assert.equal(t.releases.length, 1, 'the picked lease is still released')
  })

  it('pool off (KOVO_POOL_OFF=1) keeps the verification on this host', () => {
    const t = tick(['--check'], { log: ciOnlyLog, env: { KOVO_POOL_OFF: '1' } })
    assert.equal(t.json.status, 'CI_ONLY_NO_LOCK')
    assert.equal(t.localRuns, 3)
    assert.equal(t.picks.length, 0)
  })

  it('placement: registry decides; a malformed registry is unplaced (fail closed)', () => {
    const disabled = { KOVO_COMPUTE_POOL: POOL_LOCAL_DISABLED }
    assert.deepEqual(healVerifyPlacement(disabled, 9), {
      kind: 'remote',
      transportTimeoutMs: 9,
      env: disabled,
    })
    assert.deepEqual(healVerifyPlacement({ KOVO_COMPUTE_POOL: `local,${NODE}` }, 9), {
      kind: 'local',
    })
    assert.equal(healVerifyPlacement({ KOVO_COMPUTE_POOL: '{"nodes": 3}' }, 9).kind, 'unplaced')
  })
})

describe('ci-auto-heal real process: pool-scheduler pick + remote-exec over loopback ssh / scp shims', () => {
  /** A git repo at the run head, its clone as the node's checkout, gh / ssh / scp / npx shims. */
  function realSetup(probeOk: boolean) {
    const sb = sandbox()
    const git = (cwd: string, ...args: string[]) =>
      execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
        cwd,
        encoding: 'utf8',
      }).trim()
    // The run head's node selector: the remote re-run sources it from the node's checkout before running the file.
    const selectorLog = join(sb.dir, 'selector-cwd.log')
    mkdirSync(join(sb.root, 'scripts', 'lib'), { recursive: true })
    writeFileSync(
      join(sb.root, 'scripts', 'lib', 'prefer-mise-node.sh'),
      `prefer_mise_node() { echo "$PWD" >> ${JSON.stringify(selectorLog)}; }\n`,
    )
    git(sb.root, 'init', '-q', '-b', 'main')
    git(sb.root, 'add', '-A')
    git(sb.root, 'commit', '-q', '-m', 'run head')
    const head = git(sb.root, 'rev-parse', 'HEAD')
    const remoteHome = join(sb.dir, 'remote-home') // the node's HOME: its checkout of the repo
    mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
    git(sb.dir, 'clone', '-q', sb.root, join(remoteHome, 'guardian-lab', 'repo'))
    const bin = join(sb.dir, 'bin')
    mkdirSync(bin)
    const npxLog = join(sb.dir, 'npx-cwd.log')
    const strip =
      'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
    const replies = {
      list: JSON.stringify([failedRun(head)]),
      jobs: jobsJson,
      '--log-failed': timeoutLog,
    }
    const shims: Record<string, string> = {
      gh: [
        `#!${process.execPath}`,
        `const replies = ${JSON.stringify(replies)}`,
        "process.stdout.write(replies[process.argv[3] === 'list' ? 'list' : process.argv.at(-1)])",
      ].join('\n'),
      ssh: `#!/usr/bin/env bash
set -euo pipefail
${strip}
shift; SCRIPT="$*"
HOME=${JSON.stringify(remoteHome)} /bin/sh -c "$SCRIPT"
`,
      scp: `#!/usr/bin/env bash
set -euo pipefail
${strip}
cp "\${1#*:}" "\${2#*:}"
`,
      npx: `#!/bin/sh\necho "$PWD $(git rev-parse HEAD)" >> ${JSON.stringify(npxLog)}\nprintf 'ℹ tests 1\\nℹ pass 1\\n'\n`,
    }
    for (const [name, body] of Object.entries(shims)) {
      writeFileSync(join(bin, name), body)
      chmodSync(join(bin, name), 0o755)
    }
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      ...sb.env,
      KOVO_GH_BIN: join(bin, 'gh'),
      KOVO_SSH_BIN: join(bin, 'ssh'),
      KOVO_SCP_BIN: join(bin, 'scp'),
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: probeOk ? IDLE_PROBE : null }),
      KOVO_STATE_DIR: join(sb.dir, 'kovo-state'),
      KOVO_POOL_LEASES_PATH: join(sb.dir, 'pool-leases.json'),
      KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
      PATH: `${bin}:${process.env.PATH}`,
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
    }
    for (const k of ['CI', 'KOVO_POOL_OFF', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE'])
      delete env[k]
    const r = spawnSync(process.execPath, [CLI, '--root', sb.root, '--check', '--json'], {
      env,
      encoding: 'utf8',
      timeout: 60_000,
    })
    const lines = (f: string) => (existsSync(f) ? readFileSync(f, 'utf8').trim().split('\n') : [])
    const ran = lines(npxLog)
    const selected = lines(selectorLog)
    const status = JSON.parse(r.stdout.trim().split('\n').pop()!).status
    return { sb, r, ran, selected, head, status }
  }

  it('the timed-out file runs in the node worktree at the run head; this host runs no test', () => {
    const { sb, r, ran, selected, head, status } = realSetup(true)
    assert.equal(status, 'LOCAL_GREEN_CI_TIMEOUT', r.stderr)
    assert.equal(r.status, 0)
    assert.equal(existsSync(sb.lockFile), false)
    assert.equal(ran.length, 1, r.stderr)
    const [cwd, at] = ran[0]!.split(' ')
    assert.notEqual(cwd, sb.root, 'npx ran in the merge host checkout')
    assert.ok(cwd!.includes('kovo-remote-'), `npx ran outside a remote-exec worktree: ${cwd}`)
    assert.equal(at, head, 'the node worktree is checked out at the run head')
    assert.deepEqual(selected, [cwd], 'the node checkout selects the pinned node before the run')
    const v = JSON.parse(readFileSync(sb.stateFile, 'utf8')).runs['900'].localVerify
    assert.equal(v.ranOn.node, NODE)
    assert.equal(v.ranOn.leaseReleased, true)
  })

  it('no reachable remote: VERIFY_UNPLACED, no lock, and no test ran anywhere', () => {
    const { sb, r, ran, status } = realSetup(false)
    assert.equal(status, 'VERIFY_UNPLACED', r.stderr)
    assert.equal(r.status, 1)
    assert.equal(existsSync(sb.lockFile), false)
    assert.deepEqual(ran, [])
  })
})
