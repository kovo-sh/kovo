/**
 * Post-merge kernel FP fuzz subscriber (scripts/post-merge-kernel-fp-fuzz.mts): the TAP classifier against real
 * `node --test --test-reporter=tap` output, the remote-only run / receipt / p0 filing through an injected scheduler,
 * and the real CLI end to end driving the real pool-scheduler.mjs pick + remote-exec over loopback ssh / scp shims
 * (the "node" is a clone under a fake HOME; this host never runs a suite).
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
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
import { generatedBrief, readBacklog } from '../scripts/lib/coord-backlog.mts'
import { closeExit, shellExit } from '../scripts/lib/merge-infra-verdict.mts'
import type { RunResult, SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'
import {
  KERNEL_FP_FUZZ_SCHEMA,
  KERNEL_FP_FUZZ_SUITES,
  backlogIdFor,
  classifyFuzzRun,
  exitCodeOf,
  runKernelFpFuzz,
} from '../scripts/post-merge-kernel-fp-fuzz.mts'
import { probeFixture, IDLE_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'post-merge-kernel-fp-fuzz.mts')
const { lintDispatchJobs } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as {
  lintDispatchJobs: (
    jobs: { stream: string; promptFile: string }[],
    o: { isClaudeJob: () => boolean; readFile: () => string },
  ) => { jobs: { status: string }[] }
}
const SHA = 'a'.repeat(12) + 'b'.repeat(28)

/** A child env outside the node --test context (an inherited NODE_TEST_CONTEXT turns `node --test` into a reporter). */
function childEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, ...extra }
  for (const k of [
    'NODE_TEST_CONTEXT',
    'GIT_DIR',
    'GIT_WORK_TREE',
    'GIT_INDEX_FILE',
    'CI',
    'KOVO_POOL_OFF',
  ])
    delete env[k]
  return env
}

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const PASSING_FUZZER = `import { describe, it } from 'node:test'
describe('kernel property fuzzer v2, Part A: soundness (0 FP)', () => {
  it('oracle_a: 3 clean twins x 20 seeds', () => {})
  it('oracle_b: 2 clean twins x 20 seeds', () => {})
})
`
const FAILING_FUZZER = `import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
describe('kernel property fuzzer v2, Part A: soundness (0 FP)', () => {
  it('oracle_a: 3 clean twins x 20 seeds', () => {})
  it('oracle_b # pinned: 2 clean twins x 20 seeds', () => { assert.equal(1, 2) })
})
it('known gap', { todo: true }, () => { throw new Error('todo') })
`
const PARITY = `import { it } from 'node:test'
it('parity pin replays the corpus', () => {})
`

/** Real node:test TAP output for the two suites (exit status + stdout + stderr). */
function realTap(t: TestContext, fuzzer: string, parity = PARITY) {
  const dir = tmp(t, 'kfz-tap-')
  writeFileSync(join(dir, 'fuzzer.test.ts'), fuzzer)
  writeFileSync(join(dir, 'parity.test.ts'), parity)
  const r = spawnSync(
    process.execPath,
    ['--test', '--test-reporter=tap', 'fuzzer.test.ts', 'parity.test.ts'],
    { cwd: dir, env: childEnv(), encoding: 'utf8', timeout: 30_000 },
  )
  return {
    status: r.status,
    exit: closeExit(r.status, r.signal, ''),
    stdout: r.stdout,
    stderr: r.stderr,
  }
}

describe('classifyFuzzRun over real node --test TAP output', () => {
  it('a green run: pass, counts, seed cases, runner duration', t => {
    const r = realTap(t, PASSING_FUZZER)
    const c = classifyFuzzRun(r.exit, r.stdout, r.stderr)
    assert.equal(c.verdict, 'pass', c.detail)
    assert.equal(c.passedTests, 3)
    assert.equal(c.failedTests, 0)
    assert.deepEqual(c.failedNames, [])
    assert.equal(c.seedCases, 3 * 20 + 2 * 20)
    assert.ok(c.durationMs !== null && c.durationMs > 0)
  })

  it('a failing run names the failing leaf (unescaped), never its suite or a TODO', t => {
    const r = realTap(t, FAILING_FUZZER)
    const c = classifyFuzzRun(r.exit, r.stdout, r.stderr)
    assert.equal(c.verdict, 'fail')
    assert.equal(c.failedTests, 1)
    assert.deepEqual(c.failedNames, ['oracle_b # pinned: 2 clean twins x 20 seeds'])
  })

  it('no summary, a killed run, or zero tests are inconclusive, never pass', t => {
    assert.equal(classifyFuzzRun(shellExit(0), '', '').verdict, 'inconclusive')
    const green = realTap(t, PASSING_FUZZER)
    assert.equal(classifyFuzzRun(shellExit(124), green.stdout, 'timeout').verdict, 'inconclusive')
    // A killed run is an infra fault (merge-infra-verdict), even when its partial TAP already names a failure.
    const red = realTap(t, FAILING_FUZZER)
    const killed = classifyFuzzRun(shellExit(137), red.stdout, '')
    assert.deepEqual([killed.verdict, killed.failedTests], ['inconclusive', 1])
    assert.match(killed.detail, /killed by SIG#9/)
    const empty = realTap(t, "import 'node:test'\n", "import 'node:test'\n")
    const c = classifyFuzzRun(empty.exit, empty.stdout, empty.stderr)
    // node:test reports each empty file as a passing test point: only the seed sweep tells it apart from a green.
    assert.equal(c.passedTests, 2)
    assert.deepEqual([c.verdict, c.detail], ['inconclusive', 'no fuzzer seed swept'])
  })

  it('the seed-count grammar matches the real fuzzer test names', () => {
    const src = readFileSync(join(REPO_ROOT, KERNEL_FP_FUZZ_SUITES[0]), 'utf8')
    assert.ok(src.includes('${o.oracle}: ${o.keys[kind].length} ${what} x ${reps} seeds`'))
  })
})

type Call = readonly string[]
/** An injected scheduler: canned pick / remote-exec / release answers, every call recorded. */
function stubScheduler(
  remote: (cmd: string) => RunResult,
  pick: Record<string, unknown> = { action: 'place', node: 'kovo-worker-1', leaseId: 'L1' },
) {
  const calls: Call[] = []
  const scheduler: SchedulerSpawn = args => {
    calls.push(args)
    if (args[0] === 'pick')
      return {
        status: pick.action === 'place' ? 0 : 3,
        stdout: `${JSON.stringify(pick)}\n`,
        stderr: '',
      }
    if (args[0] === 'release') return { status: 0, stdout: '{"released":true}\n', stderr: '' }
    return remote(args[args.indexOf('--cmd') + 1]!)
  }
  return { scheduler, calls }
}
/** The node's framed result line for the nonce the remote command carries. */
const framed = (cmd: string, rc: number, stdout: string): RunResult => {
  const nonce = /KOVO_KERNEL_FP_FUZZ_RESULT ([0-9a-f]{16}) /.exec(cmd)![1]
  const b64 = Buffer.from(stdout).toString('base64')
  return {
    status: 0,
    stdout: '{"ok":true,"exitCode":0}\n',
    stderr: `noise\nKOVO_KERNEL_FP_FUZZ_RESULT ${nonce} rc=${rc} stdout=${b64}\n`,
  }
}

function inProcess(t: TestContext, scheduler: SchedulerSpawn, dryRun = false) {
  const dir = tmp(t, 'kfz-unit-')
  const lines: string[] = []
  const o = {
    sha: SHA,
    repoDir: dir,
    stateDir: join(dir, 'state'),
    receiptPath: join(dir, 'runs', 'kernel-fp-fuzz-latest.json'),
    dryRun,
    env: {},
    scheduler,
    now: () => new Date('2026-12-15T00:00:00Z'),
    say: (l: string) => void lines.push(l),
  }
  const backlog = () => readBacklog(join(o.stateDir, 'coord-backlog.jsonl'))
  const stamp = join(o.stateDir, 'drainer-wake.stamp')
  return { o, lines, backlog, stamp }
}

const lintClean = (id: string, text: string) =>
  lintDispatchJobs([{ stream: id, promptFile: `<${id}.md>` }], {
    isClaudeJob: () => true,
    readFile: () => text,
  }).jobs[0]!.status === 'pass'

describe('runKernelFpFuzz with an injected scheduler', () => {
  it('green: remote-only pick, atomic valid receipt, no backlog row, lease released', t => {
    const tap = realTap(t, PASSING_FUZZER)
    const s = stubScheduler(cmd => framed(cmd, tap.status!, tap.stdout))
    const f = inProcess(t, s.scheduler)
    const out = runKernelFpFuzz(f.o)
    assert.equal(out.action, 'ran')
    assert.equal(exitCodeOf(out), 0)
    const receipt = JSON.parse(readFileSync(f.o.receiptPath, 'utf8'))
    assert.deepEqual(Object.keys(receipt).sort(), [
      'detail',
      'durationMs',
      'failedNames',
      'failedTests',
      'generatedAt',
      'node',
      'ok',
      'passedTests',
      'schema',
      'seedCases',
      'sha',
      'verdict',
    ])
    assert.equal(receipt.schema, KERNEL_FP_FUZZ_SCHEMA)
    assert.equal(receipt.ok, true)
    assert.equal(receipt.sha, SHA)
    assert.equal(receipt.node, 'kovo-worker-1')
    assert.equal(receipt.passedTests, 3)
    assert.deepEqual(f.backlog(), [])
    assert.equal(existsSync(f.stamp), false)
    assert.deepEqual(s.calls[0]!.slice(0, 5), [
      'pick',
      '--job',
      'worker-gate',
      '--exclude-node',
      'local',
    ])
    const exec = s.calls[1]!
    assert.equal(exec[exec.indexOf('--base-ref') + 1], SHA)
    assert.ok(exec[exec.indexOf('--cmd') + 1]!.includes(KERNEL_FP_FUZZ_SUITES.join("' '")))
    assert.deepEqual(s.calls[2], ['release', '--lease-id', 'L1', '--json'])
  })

  it('failing: receipt + exactly one lint-clean p0 row (idempotent) + drainer wake stamp', t => {
    const tap = realTap(t, FAILING_FUZZER)
    const s = stubScheduler(cmd => framed(cmd, tap.status!, tap.stdout))
    const f = inProcess(t, s.scheduler)
    const first = runKernelFpFuzz(f.o)
    assert.equal(exitCodeOf(first), 1)
    assert.ok(first.action === 'ran' && first.backlog.kind === 'filed')
    assert.equal(first.backlog.action, 'added')
    assert.deepEqual(first.backlog.namesWithheld, [])
    const second = runKernelFpFuzz(f.o)
    assert.ok(second.action === 'ran' && second.backlog.kind === 'filed')
    assert.equal(second.backlog.action, 'exists')
    const rows = f.backlog()
    assert.equal(rows.length, 1)
    const row = rows[0]!
    assert.equal(row.id, backlogIdFor(SHA))
    assert.equal(row.id, 'kernel-fp-fuzz-aaaaaaaaaaaa')
    assert.deepEqual(
      [row.priority, row.track, row.urgency, row.status],
      ['p0', 'recall', 'interrupt', 'open'],
    )
    assert.ok(row.summary.includes('"oracle_b # pinned: 2 clean twins x 20 seeds"'), row.summary)
    assert.ok(row.summary.includes(SHA.slice(0, 12)))
    assert.ok(lintClean(row.id, generatedBrief(row)), generatedBrief(row))
    assert.ok(existsSync(f.stamp))
    const receipt = JSON.parse(readFileSync(f.o.receiptPath, 'utf8'))
    assert.equal(receipt.ok, false)
    assert.deepEqual(receipt.failedNames, ['oracle_b # pinned: 2 clean twins x 20 seeds'])
  })

  it('a failing name that trips the brief lint is withheld from the row, never dropping the alarm', t => {
    const tap = realTap(t, FAILING_FUZZER.replace('oracle_b # pinned', 'SQLi pin'))
    const s = stubScheduler(cmd => framed(cmd, tap.status!, tap.stdout))
    const f = inProcess(t, s.scheduler)
    const out = runKernelFpFuzz(f.o)
    assert.ok(out.action === 'ran' && out.backlog.kind === 'filed')
    assert.ok(out.backlog.namesWithheld.length > 0)
    const row = f.backlog()[0]!
    assert.equal(row.summary.includes('SQLi'), false)
    assert.ok(lintClean(row.id, generatedBrief(row)))
    assert.ok(f.lines.some(l => l.startsWith('KERNEL_FP_FUZZ_BRIEF_LINT ')))
  })

  it('no admissible node: deferred, no remote-exec, nothing written', t => {
    const s = stubScheduler(() => assert.fail('remote-exec must not run'), {
      action: 'wait',
      reason: 'pool_saturated',
    })
    const f = inProcess(t, s.scheduler)
    const out = runKernelFpFuzz(f.o)
    assert.deepEqual(out, {
      action: 'deferred',
      reason: 'no_admissible_node',
      sha: SHA,
      detail: 'pool_saturated',
    })
    assert.equal(exitCodeOf(out), 0)
    assert.deepEqual(
      s.calls.map(c => c[0]),
      ['pick'],
    )
    assert.equal(existsSync(f.o.receiptPath), false)
  })

  it('unreachable node defers; a missing result frame is an inconclusive receipt with no row', t => {
    const gone = stubScheduler(() => ({
      status: 75,
      stdout: '{"fallbackLocal":true,"reason":"ssh_unreachable"}\n',
      stderr: '',
    }))
    const a = inProcess(t, gone.scheduler)
    const deferred = runKernelFpFuzz(a.o)
    assert.ok(deferred.action === 'deferred' && deferred.reason === 'remote_unreachable')
    assert.equal(existsSync(a.o.receiptPath), false)
    assert.equal(gone.calls.at(-1)![0], 'release')

    const lost = stubScheduler(() => ({
      status: 1,
      stdout: '{"reason":"job_failed"}\n',
      stderr: 'ssh: broken pipe\n',
    }))
    const b = inProcess(t, lost.scheduler)
    const out = runKernelFpFuzz(b.o)
    assert.ok(out.action === 'ran')
    assert.equal(out.receipt.verdict, 'inconclusive')
    assert.equal(out.receipt.ok, false)
    assert.equal(exitCodeOf(out), 75)
    assert.deepEqual(b.backlog(), [])
  })

  it('--dry-run: a failing run writes no receipt, no row, no stamp', t => {
    const tap = realTap(t, FAILING_FUZZER)
    const s = stubScheduler(cmd => framed(cmd, tap.status!, tap.stdout))
    const f = inProcess(t, s.scheduler, true)
    const out = runKernelFpFuzz(f.o)
    assert.ok(out.action === 'ran' && out.backlog.kind === 'dry_run')
    assert.equal(out.receiptPath, null)
    assert.equal(existsSync(f.o.receiptPath), false)
    assert.deepEqual(f.backlog(), [])
    assert.equal(existsSync(f.stamp), false)
  })
})

describe('post-merge-kernel-fp-fuzz real process: pool-scheduler pick + remote-exec over loopback ssh / scp shims', () => {
  const NODE = 'kovo-worker-1'
  /** A repo whose two suites log their cwd, its clone as the node's checkout, and ssh / scp shims. */
  function realSetup(t: TestContext, { probeOk, fuzzer }: { probeOk: boolean; fuzzer: string }) {
    const dir = tmp(t, 'kfz-e2e-')
    const repo = join(dir, 'repo')
    const ranLog = join(dir, 'ran.log')
    const git = (cwd: string, ...args: string[]) =>
      execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
        cwd,
        encoding: 'utf8',
      }).trim()
    const log = `import { appendFileSync } from 'node:fs'\nappendFileSync(${JSON.stringify(ranLog)}, process.cwd() + '\\n')\n`
    mkdirSync(join(repo, 'tests'), { recursive: true })
    writeFileSync(join(repo, KERNEL_FP_FUZZ_SUITES[0]), `${log}${fuzzer}`)
    writeFileSync(join(repo, KERNEL_FP_FUZZ_SUITES[1]), `${log}${PARITY}`)
    git(dir, 'init', '-q', '-b', 'main', repo)
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'landed')
    const head = git(repo, 'rev-parse', 'HEAD')
    const remoteHome = join(dir, 'remote-home')
    mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
    git(dir, 'clone', '-q', repo, join(remoteHome, 'guardian-lab', 'repo'))
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const strip =
      'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
    const shims: Record<string, string> = {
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
    }
    for (const [name, body] of Object.entries(shims)) {
      writeFileSync(join(bin, name), body)
      chmodSync(join(bin, name), 0o755)
    }
    const state = join(dir, 'state')
    const env = childEnv({
      KOVO_SSH_BIN: join(bin, 'ssh'),
      KOVO_SCP_BIN: join(bin, 'scp'),
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: probeOk ? IDLE_PROBE : null }),
      KOVO_STATE_DIR: state,
      KOVO_TMPDIR: dir,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', disabled: true }, { name: NODE }]),
      KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
      PATH: `${bin}:${process.env.PATH}`,
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
    })
    const receipt = join(dir, 'runs', 'kernel-fp-fuzz-latest.json')
    const run = () => {
      const args = [CLI, '--repo-dir', repo, '--state-dir', state, '--receipt', receipt, '--json']
      const r = spawnSync(process.execPath, args, {
        cwd: repo,
        env,
        encoding: 'utf8',
        timeout: 60_000,
      })
      return { r, out: JSON.parse(r.stdout.trim().split('\n').at(-1)!) }
    }
    const ran = () => (existsSync(ranLog) ? readFileSync(ranLog, 'utf8').trim().split('\n') : [])
    return { repo, head, state, receipt, run, ran }
  }

  it('green: both suites run in a node worktree at the landed sha; receipt ok, no row, exit 0', t => {
    const s = realSetup(t, { probeOk: true, fuzzer: PASSING_FUZZER })
    const { r, out } = s.run()
    assert.equal(r.status, 0, r.stderr)
    assert.equal(out.action, 'ran')
    const receipt = JSON.parse(readFileSync(s.receipt, 'utf8'))
    assert.equal(receipt.ok, true, r.stderr)
    assert.equal(receipt.sha, s.head)
    assert.equal(receipt.node, NODE)
    assert.equal(receipt.passedTests, 3)
    assert.equal(receipt.seedCases, 100)
    const ran = s.ran()
    assert.equal(ran.length, 2, r.stderr)
    for (const cwd of ran) {
      assert.notEqual(cwd, s.repo, 'a suite ran in the merge host checkout')
      assert.ok(cwd.includes('kovo-remote-'), `a suite ran outside a remote-exec worktree: ${cwd}`)
    }
    assert.equal(existsSync(join(s.state, 'coord-backlog.jsonl')), false)
  })

  it('failing: exit 1, receipt names the failure, one p0 row even across two runs, wake stamp', t => {
    const s = realSetup(t, { probeOk: true, fuzzer: FAILING_FUZZER })
    const first = s.run()
    assert.equal(first.r.status, 1, first.r.stderr)
    assert.equal(first.out.backlog.action, 'added')
    const second = s.run()
    assert.equal(second.out.backlog.action, 'exists')
    const rows = readBacklog(join(s.state, 'coord-backlog.jsonl'))
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.id, `kernel-fp-fuzz-${s.head.slice(0, 12)}`)
    assert.equal(rows[0]!.priority, 'p0')
    assert.ok(lintClean(rows[0]!.id, generatedBrief(rows[0]!)))
    assert.ok(existsSync(join(s.state, 'drainer-wake.stamp')))
    const receipt = JSON.parse(readFileSync(s.receipt, 'utf8'))
    assert.deepEqual(receipt.failedNames, ['oracle_b # pinned: 2 clean twins x 20 seeds'])
  })

  it('no admissible node: deferred no_admissible_node, exit 0, no suite ran anywhere', t => {
    const s = realSetup(t, { probeOk: false, fuzzer: PASSING_FUZZER })
    const { r, out } = s.run()
    assert.equal(r.status, 0, r.stderr)
    assert.equal(out.action, 'deferred')
    assert.equal(out.reason, 'no_admissible_node')
    assert.deepEqual(s.ran(), [])
    assert.equal(existsSync(s.receipt), false)
  })
})
