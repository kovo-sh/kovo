/**
 * Real process: a merge-train registry row tool offloaded to a pool node (merge-train-manifest-conflict.mts
 * `runGeneratedJsonCheck` -> post-job-remote-offload.mts -> the real `pool-scheduler.mjs remote-exec` over PATH-shim
 * `ssh` / `scp` that run the "remote" side on this host) reads the caller's `KOVO_GATE_BASE_REF`, not the offload
 * snapshot the remote job script pins: a raised shrink-only baseline returns the check's real verdict (exit 1), a
 * clean twin passes, and the failing tool's stderr reaches the outcome detail. A base that does not resolve here
 * stays a fault (never a pass), and a generated-reset ledger line keeps every line of its reason. A Docker suite that
 * failed, ran out of time or was lost on its node (merge-docker-suite.mts) runs again on another one over the same route, which decides
 * for the check before queueing and the landing alike, and one whose landing
 * check is stopped, or fails on another suite, ends on its node. All that such a suite printed is kept (`thenDockerSuites`). So does the merge gate of a candidate the train dropped (merge-batch-default-gate.mts
 * over the real `remote-gate`), with its lease and without a strike against the node.
 *
 * The same reset's shrink-only fence (ratchet-regen-fence.mts `fenceRatchetRegen`): a regen that both prunes and adds
 * keeps only its prunes, and a raised count or a new key is the batch's growth. A carried copy that is not JSON is a
 * defect (the reset skips it).
 *
 * The reset's seed (`seedShrinkOnlyCopy`, in-process): members' new keys carried, prunes winning, stale forks ignored.
 * The real-process reset over it: tests/merge-train-shrink-only-reset.test.ts and
 * tests/merge-train-shrink-only-seed-delta.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { formatGeneratedResetFailedLine } from '../scripts/lib/merge-train-generated-reset.mts'
import {
  fenceRatchetRegen,
  ratchetCopyDefect,
  ratchetRegenVerdict,
  seedShrinkOnlyCopy,
} from '../scripts/lib/ratchet-regen-fence.mts'
import { INFRA_FAULT_EXIT, SUITE_TIMED_OUT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { unclassifiedBounceRepair } from '../scripts/lib/kovo-dispatch-gate-repair.mts'
import { preEnqueueMerge } from '../scripts/lib/kovo-dispatch-merge-failure.mts'
import type { LandingCheckResult } from '../scripts/lib/merge-batch-landing.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { spawnPoolScheduler } from '../scripts/lib/post-job-remote-offload.mts'
import { awaitsRecheck } from '../scripts/lib/merge-train-batch-size.mts'
import { recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'
import { thenDockerSuites } from '../scripts/lib/pre-enqueue-docker-suites.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from '../scripts/lib/merge-train-kernel-review.mts'
import {
  runTrainChild,
  TRAIN_CHILD_KILL_AFTER_MS,
} from '../scripts/lib/merge-train-kernel-review-child.mts'
import { fakeTool } from './helpers/fake-tool.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { processAlive } from './helpers/process-alive.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const queue = {
  ...(await import(pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue-store.mts')).href)),
  ...(await import(pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue.mjs')).href)),
}
const NODE = 'kovo-test-a'
const OTHER_NODE = 'kovo-test-b'
const lib = (rel: string) => pathToFileURL(join(ROOT, 'scripts/lib', rel)).href

const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
/** Both repositories, the row check and the `ssh` / `scp` shims: made once, copied by every case. */
const prepared = mkdtempSync(join(tmpdir(), 'row-tool-remote-base-'))
after(() => rmSync(prepared, { recursive: true, force: true }))
const mainSha = (() => {
  // main: the baseline at 1. The "remote" clone holds main only; the branch commit rides the offload bundle.
  const [local, remote] = [join(prepared, 'local'), join(prepared, 'remote-repo')]
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'baseline.json'), '{"n":1}\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'base')
  const sha = git(local, 'rev-parse', 'HEAD')
  git(prepared, 'clone', '-q', local, remote)
  git(local, 'checkout', '-qb', 'agents/feat')
  writeFileSync(join(local, 'a.txt'), 'feat\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'feat')
  // A handful of commits: no process per commit or fetch that finds nothing to do.
  for (const repo of [local, remote]) git(repo, 'config', 'maintenance.auto', 'false')

  // The row check: the shared base ratchet (ratchet-base-compare.ts) over `baseline.json`.
  const check = join(prepared, 'check.mts')
  writeFileSync(
    check,
    [
      `import { readFileSync } from 'node:fs'`,
      `const { enforceBaseRatchet } = await import(${JSON.stringify(lib('ratchet-base-compare.ts'))})`,
      `const r = enforceBaseRatchet({`,
      `  root: process.cwd(),`,
      `  baselineRel: 'baseline.json',`,
      `  candidate: JSON.parse(readFileSync('baseline.json', 'utf8')),`,
      `  parse: (text) => JSON.parse(text),`,
      `  compare: (b, c) => (c.n > b.n ? [\`n \${b.n} -> \${c.n}\`] : []),`,
      `})`,
      `if (r.messages.length) process.stderr.write(r.messages.join('\\n') + '\\n')`,
      `process.stdout.write('checked\\n')`,
      `process.exitCode = r.exitCode`,
    ].join('\n'),
  )

  const bin = join(prepared, 'bin')
  mkdirSync(bin)
  const toHost = 'while [ "$1" != -- ]; do shift; done\n'
  fakeTool(join(bin, 'ssh'), `${toHost}shift 2\nexec sh -c "$*"\n`)
  fakeTool(join(bin, 'scp'), `${toHost}shift\nexec cp "\${1#*:}" "\${2#*:}"\n`)
  return sha
})()

function sandbox(t: TestContext, tipCount: number) {
  const dir = mkdtempSync(join(tmpdir(), 'row-tool-remote-base-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  cpSync(prepared, dir, { recursive: true, preserveTimestamps: true, verbatimSymlinks: true })
  const [local, remote] = [join(dir, 'local'), join(dir, 'remote-repo')]
  const [check, ssh, scp] = [join(dir, 'check.mts'), join(dir, 'bin/ssh'), join(dir, 'bin/scp')]
  git(remote, 'remote', 'set-url', 'origin', local)
  for (const repo of [local, remote]) git(repo, 'update-index', '-q', '--refresh') // new inodes
  // The regenerated (uncommitted) baseline the row's check judges: the offload snapshots the working tree.
  writeFileSync(join(local, 'baseline.json'), `{"n":${tipCount}}\n`)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_STRICT_CACHE_FILE: join(dir, 'no-strict-seed'),
    KOVO_TSC_CACHE_FILE: join(dir, 'no-tsc-seed'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: NODE, repoDir: remote },
      ],
    }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [NODE]: IDLE_PROBE }),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: scp,
    KOVO_MANIFEST_UNWIRED_CHECK_CMD: JSON.stringify([process.execPath, check]),
    KOVO_GATE_BASE_REF: 'main',
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_CONTRACT_BASE
  delete env.KOVO_MERGE_STREAM_BASE
  delete env.KOVO_POOL_OFF

  const driver = join(dir, 'driver.mts')
  writeFileSync(
    driver,
    [
      `const m = await import(${JSON.stringify(lib('merge-train-manifest-conflict.mts'))})`,
      `const row = m.generatedJsonRegenCommands(process.env).find(r => r.path === 'scripts/unwired-baseline.json')`,
      `const say = line => void process.stderr.write(line + '\\n')`,
      `const out = m.runGeneratedJsonCheck(row, ${JSON.stringify(local)}, process.env, say)`,
      `process.stdout.write(JSON.stringify(out) + '\\n')`,
    ].join('\n'),
  )
  const run = (over: NodeJS.ProcessEnv = {}) => {
    const r = spawnSync(process.execPath, [driver], {
      cwd: local,
      env: { ...env, ...over },
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as {
      kind: string
      detail?: string
      exit?: { kind: string; code?: number }
    }
    return { out, stderr: r.stderr }
  }
  /** The Docker suite runner over the same route, on the pool of `nodes`; `cmd` stands in for its script. */
  const suiteRun = (nodes: readonly string[], cmd: string) => {
    const pool = nodes.map(name => ({ name, repoDir: remote }))
    const args = [
      '--root',
      local,
      '--lane',
      'landing',
      '--images',
      'x',
      '--test',
      'tests/x.test.ts',
    ]
    return {
      argv: [process.execPath, join(ROOT, 'scripts/lib/merge-docker-suite.mts'), ...args],
      cwd: local,
      env: {
        ...env,
        KOVO_COMPUTE_POOL: JSON.stringify({
          nodes: [{ name: 'local', disabled: true }, ...pool],
        }),
        KOVO_POOL_PROBE_FIXTURE: probeFixture({
          local: null,
          ...Object.fromEntries(nodes.map(name => [name, IDLE_PROBE])),
        }),
        KOVO_MERGE_DOCKER_SUITE_CMD: JSON.stringify(['sh', '-c', cmd]),
      },
    }
  }
  const suite = (nodes: readonly string[], cmd: string) => {
    const { argv, cwd, env } = suiteRun(nodes, cmd)
    const r = spawnSync(argv[0]!, argv.slice(1), { cwd, env, encoding: 'utf8' })
    const ranOn = [...r.stderr.matchAll(/^POST_JOB_OFFLOAD host=(\S+) /gm)].map(m => m[1])
    return { status: r.status, stderr: r.stderr, ranOn }
  }
  return { dir, run, suite, suiteRun, local, env }
}

/** The one line of a second run: suite, first node, second node, what each said and what decided. */
const RETRIED =
  /^\[docker-suite\] DOCKER_SUITE_CROSS_HOST_RETRY suite=(\S+) from=(\S+) to=(\S+) first=(\S+ outcome=\S+ decides=\S+)/gm

test('a stopped landing check ends its suite on the node, with the pool run that waits for it', async t => {
  const { dir, suiteRun } = sandbox(t, 1)
  const [pids, ended, runnerPid] = ['pids', 'ended', 'runner'].map(name => join(dir, name)) as [
    string,
    string,
    string,
  ]
  // The suite's own cleanup runs: it is told to end, not cut off with the transport.
  const suite = `trap 'echo yes >${ended}; exit 143' TERM; sleep 1000 & echo "$$ $!" >${pids}; wait`
  const ctl = new AbortController()
  const lines: string[] = []
  const call = suiteRun([NODE], suite)
  const say = (line: string) => void lines.push(line)
  // The landing shell outlives its suite runner, as it does while another suite runs, and says which process that is.
  const landing = '"$@" & echo $! >"$0"; wait; exec sleep 1000'
  const argv = ['bash', '-c', landing, runnerPid, ...call.argv]
  const run = runTrainChild({ ...call, argv, say, stop: ctl.signal })
  let over = false
  const ends = run.then(
    () => (over = true),
    () => (over = true),
  )
  // A failed assertion ends the run too, or its processes hold this file open to its limit.
  t.after(() => {
    ctl.abort()
    return ends
  })
  const written = (file: string) => existsSync(file) && readFileSync(file, 'utf8').endsWith('\n')
  while (!over && !(written(pids) && written(runnerPid))) await delay(25)
  assert.ok(!over, lines.join('\n'))
  const started = readFileSync(pids, 'utf8').trim().split(' ').map(Number)
  assert.deepEqual(started.map(processAlive), [true, true], lines.join('\n'))
  // The suite runner reads the pool run's output; it dies on the same SIGTERM, often before the pool run looks at its own.
  const runner = Number(readFileSync(runnerPid, 'utf8'))
  assert.ok(processAlive(runner), lines.join('\n'))
  process.kill(runner, 'SIGKILL')
  while (processAlive(runner)) await delay(1)
  const at = Date.now()
  ctl.abort()
  await assert.rejects(run, { name: 'AbortError' })
  assert.ok(Date.now() - at < TRAIN_CHILD_KILL_AFTER_MS, 'ended by SIGTERM, before SIGKILL was due')
  assert.equal(readFileSync(ended, 'utf8'), 'yes\n')
  assert.deepEqual(started.map(processAlive), [false, false])
  assert.ok(!lines.some(l => l.startsWith('merge-docker-suite: ')), lines.join('\n'))
})

test('a suite that fails on two nodes stops the one still running, which is not placed again', t => {
  const { dir, local, suiteRun } = sandbox(t, 1)
  const [pids, ended] = [join(dir, 'pids'), join(dir, 'ended')]
  const base = git(local, 'rev-parse', 'HEAD')
  mkdirSync(join(local, 'tests'))
  const suites = ['tests/a-docker.test.ts', 'tests/b-docker.test.ts']
  for (const suite of suites)
    writeFileSync(join(local, suite), '/**\n * @landing-docker-images x\n */\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'two suites')
  // Whichever starts first fails once the other runs, which never ends by itself, and fails again on its second node.
  const cmd = `if mkdir ${dir}/first; then while [ ! -s ${pids} ]; do sleep 0.05; done; exit 1; fi
[ ! -s ${pids} ] || exit 1
trap 'echo yes >${ended}; exit 143' TERM; sleep 1000 & echo "$$ $!" >${pids}; wait`
  const { env } = suiteRun([NODE, OTHER_NODE], cmd)
  const bin = join(dir, 'no-docker')
  mkdirSync(bin)
  fakeTool(join(bin, 'docker'), 'exit 1\n')
  const script = `set -u
ms='${join(ROOT, 'scripts/merge-stream.sh')}'; SCRIPT_DIR='${join(ROOT, 'scripts')}'
eval "$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$ms")"
rc=0; run_docker_fidelity '${local}' '${base}' "$(git -C '${local}' rev-parse HEAD)" landing || rc=$?
echo "rc=$rc failed=\${DOCKER_FAILED_SUITES[*]}"`
  const at = Date.now()
  const r = spawnSync('bash', ['-c', script], {
    env: { ...env, PATH: `${bin}:${process.env.PATH}` },
    encoding: 'utf8',
  })
  const failed = /^rc=1 failed=(\S+)$/m.exec(r.stdout)?.[1] ?? ''
  assert.ok(suites.includes(failed), `${r.stdout}\n${r.stderr}`)
  assert.ok(Date.now() - at < TRAIN_CHILD_KILL_AFTER_MS, 'ended by SIGTERM')
  assert.equal(readFileSync(ended, 'utf8'), 'yes\n', 'the suite was told to end on its node')
  const started = readFileSync(pids, 'utf8').trim().split(' ')
  assert.deepEqual(
    started.map(pid => processAlive(Number(pid))),
    [false, false],
  )
  assert.equal(r.stderr.match(/^POST_JOB_OFFLOAD host=kovo-test-/gm)?.length, 3, r.stderr)
  assert.deepEqual(
    [...r.stderr.matchAll(RETRIED)].map(m => [m[1], m[4]]),
    [[failed, 'failed outcome=failed decides=failed_again']],
  )
})

test('a dropped merge gate ends on its node at once, its lease with it, and the node gets no strike', async t => {
  const { dir, local, env } = sandbox(t, 1)
  const [pids, driver] = [join(dir, 'gate.pids'), join(dir, 'gate-driver.mts')]
  mkdirSync(join(local, 'scripts'))
  // The gate and a child in a session of its own, as a test runner's are.
  const gate = `#!/usr/bin/env bash\nsetsid sleep 1000 & echo "$$ $!" >${pids}\nwait\n`
  writeFileSync(join(local, 'scripts/worker-gate.sh'), gate)
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'gate')
  const at = { baseSha: mainSha, tipSha: git(local, 'rev-parse', 'HEAD'), label: 'merge-batch-1-x' }
  const lane = { priorityLane: 'speculative', shardRequest: { kind: 'default' } }
  const opts = { repo: local, base: 'main', remoteGate: 'force', stateDir: join(dir, 'state') }
  writeFileSync(
    driver,
    `import { existsSync, readFileSync } from 'node:fs'
const { makeDefaultGate } = await import(${JSON.stringify(lib('merge-batch-default-gate.mts'))})
const ctl = new AbortController()
const got = makeDefaultGate(${JSON.stringify(opts)})({ ...${JSON.stringify({ ...at, ...lane })}, dropped: ctl.signal })
let ended = false
void got.then(() => (ended = true))
while (!ended && !(existsSync('${pids}') && readFileSync('${pids}', 'utf8').endsWith('\\n')))
  await new Promise(r => setTimeout(r, 20))
const from = Date.now()
ctl.abort()
const r = await got
process.stdout.write(JSON.stringify({ ...r, ms: Date.now() - from }) + '\\n')
`,
  )
  const run = spawnSync(process.execPath, [driver], { cwd: local, env, encoding: 'utf8' })
  assert.equal(run.status, 0, run.stderr)
  const got = JSON.parse(run.stdout) as Record<string, unknown> & { logPath: string; ms: number }
  const log = readFileSync(got.logPath, 'utf8')
  assert.deepEqual([got.ok, got.unavailable, got.host], [false, true, 'dropped'], log)
  assert.match(log, new RegExp(`^GATE_PLACEMENT node=${NODE}`, 'm'))
  assert.match(log, /REMOTE_GATE_CEILING host=\S+ cancelled/)
  const started = readFileSync(pids, 'utf8').trim().split(' ')
  assert.deepEqual(
    started.map(pid => processAlive(Number(pid))),
    [false, false],
  )
  assert.doesNotMatch(run.stderr, /retrying .* on sibling/)
  const leases = JSON.parse(readFileSync(join(dir, 'leases.json'), 'utf8')) as { leases: unknown[] }
  assert.deepEqual(leases.leases, [])
  assert.ok(!existsSync(join(dir, 'state/gate-worker-health.jsonl')), 'no health row')
  t.diagnostic(`dropped to settled: ${got.ms} ms`)
  assert.ok(got.ms < TRAIN_CHILD_KILL_AFTER_MS, `${got.ms} ms`)
})

test('a Docker suite that timed out on its node runs once more on another; with no other node it is no verdict', t => {
  const { suite } = sandbox(t, 1)
  const before = Date.now()
  const hung = `echo "until=$KOVO_ROW_TOOL_DEADLINE_EPOCH_SEC" >&2; exit ${SUITE_TIMED_OUT_EXIT}`
  const twice = suite([NODE, OTHER_NODE], hung)
  assert.equal(twice.status, SUITE_TIMED_OUT_EXIT, twice.stderr)
  assert.deepEqual(twice.ranOn.toSorted(), [NODE, OTHER_NODE])
  // The node is told when the wait here ends, never a later moment.
  const until = [...twice.stderr.matchAll(/^until=(\d+)/gm)].map(m => Number(m[1]) * 1000)
  assert.equal(until.length, 2, twice.stderr)
  for (const at of until) {
    assert.ok(at > before)
    assert.ok(at - KERNEL_REVIEW_CHILD_TIMEOUT_MS <= Date.now())
  }
  const alone = suite([NODE], hung)
  assert.equal(alone.status, INFRA_FAULT_EXIT, alone.stderr)
  assert.deepEqual(alone.ranOn, [NODE, 'none'])
})

/** More lines than any summary of the suite keeps. */
const PRINTED = Array.from({ length: 40 }, (_, i) => `the suite printed line ${i}`)
const PRINTS = 'i=0; while [ $i -lt 40 ]; do echo "the suite printed line $i"; i=$((i+1)); done'

for (const [name, exit] of [
  ['fails', 1],
  ['times out', SUITE_TIMED_OUT_EXIT],
] as const)
  test(`a suite that ${name} on its node before the branch is queued leaves all it printed in the merge logs`, t => {
    const { dir, local, suiteRun } = sandbox(t, 1)
    // The two streams of a connection keep no common order: here all of stdout comes after all of stderr.
    fakeTool(
      join(dir, 'bin/ssh'),
      'while [ "$1" != -- ]; do shift; done\nshift 2\nout=$(mktemp)\nsh -c "$*" >"$out"\nrc=$?\ncat "$out"\nrm "$out"\nexit $rc\n',
    )
    const main = git(local, 'rev-parse', 'HEAD')
    const file = 'tests/a-docker.test.ts'
    mkdirSync(join(local, 'tests'))
    writeFileSync(join(local, file), '/**\n * @landing-docker-images x\n */\n')
    git(local, 'add', '-A')
    git(local, 'commit', '-qm', 'a suite')
    const bin = join(dir, 'no-docker')
    mkdirSync(bin)
    fakeTool(join(bin, 'docker'), 'exit 1\n')
    const call = suiteRun([NODE, OTHER_NODE], `${PRINTS}; exit ${exit}`)
    const gate = join(dir, 'gate')
    const env = { ...call.env, KOVO_GATE_STATE_DIR: gate, PATH: `${bin}:${process.env.PATH}` }
    mkdirSync(join(dir, 'tmp'), { recursive: true })
    const stats = { elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 'all' }
    const req = { repoRoot: local, main, merged: git(local, 'rev-parse', 'HEAD'), env }
    const got = thenDockerSuites({ ok: true, tsc: 'ok', ...stats }, req, () => {})
    assert.ok(!got.ok, JSON.stringify(got))
    assert.deepEqual([got.reason, got.failedFiles], ['docker-suite', [file]])
    const [log, ...more] = readdirSync(join(gate, 'merge-logs'))
    assert.deepEqual(more, [])
    assert.equal(got.log, `log=${join(gate, 'merge-logs', log!)}`)
    const kept = readFileSync(join(gate, 'merge-logs', log!), 'utf8').split('\n')
    assert.deepEqual(
      kept.filter(l => l.startsWith('the suite printed line ')),
      [...PRINTED, ...PRINTED], // it ran on two nodes: both runs are there
    )
  })

/**
 * Both callers of the Docker lane over a diff that runs `count` suites: the check before queueing is a function of the
 * environment it is given, the landing reads its own and gets a process.
 */
function lane(
  t: TestContext,
  nodes: readonly string[],
  count: number,
  cmd: (dir: string) => string,
) {
  const { dir, local, suiteRun } = sandbox(t, 1)
  const main = git(local, 'rev-parse', 'HEAD')
  mkdirSync(join(local, 'tests'))
  const files = ['tests/a-docker.test.ts', 'tests/b-docker.test.ts'].slice(0, count)
  for (const file of files)
    writeFileSync(join(local, file), '/**\n * @landing-docker-images x\n */\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'suites')
  const merged = git(local, 'rev-parse', 'HEAD')
  const bin = join(dir, 'no-docker')
  mkdirSync(bin)
  fakeTool(join(bin, 'docker'), 'exit 1\n')
  mkdirSync(join(dir, 'tmp'), { recursive: true })
  /** One call's own directory and environment. */
  const place = (name: string, over: NodeJS.ProcessEnv) => {
    const at = mkdtempSync(join(dir, `${name}-`))
    const own = { KOVO_GATE_STATE_DIR: at, PATH: `${bin}:${process.env.PATH}` }
    return { at, env: { ...suiteRun(nodes, cmd(at)).env, ...own, ...over } }
  }
  const retriesIn = (stderr: string) => [...stderr.matchAll(RETRIED)].map(m => m.slice(1))
  const checked: PreEnqueueResult = {
    ok: true,
    tsc: 'ok',
    elapsedMs: 1,
    selected: 1,
    deferredBuild: 0,
    selection: 'all',
  }
  return {
    files,
    /** The admission board the picks of both callers share. */
    board: join(dir, 'pool-admission-waiters'),
    beforeQueueing: (over: NodeJS.ProcessEnv = {}) => {
      const { at, env } = place('queue', over)
      const said: string[] = []
      const req = { repoRoot: local, main, merged, env }
      const got = thenDockerSuites(checked, req, line => void said.push(line))
      const stderr = said.join('\n')
      return { got, stderr, retries: retriesIn(stderr), at }
    },
    landing: (over: NodeJS.ProcessEnv = {}) => {
      const { at, env } = place('landing', over)
      const driver = join(at, 'driver.mts')
      writeFileSync(
        driver,
        `const { runLandingChecks } = await import(${JSON.stringify(lib('merge-batch-landing.mts'))})
const at = { repo: ${JSON.stringify(local)}, baseSha: '${main}', tipSha: '${merged}' }
const got = await runLandingChecks({ ...at, refs: [], integration: false, stateDir: process.env.KOVO_GATE_STATE_DIR, stop: null })
process.stdout.write(JSON.stringify(got))
`,
      )
      const r = spawnSync(process.execPath, [driver], { cwd: local, env, encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
      const got = JSON.parse(r.stdout) as LandingCheckResult
      return { got, stderr: r.stderr, retries: retriesIn(r.stderr), at }
    },
  }
}
const BOTH = [NODE, OTHER_NODE]
/** `first` on the suite's first node, `second` on the next one. */
const inTurn = (first: string, second: string) => (dir: string) =>
  `if mkdir ${dir}/ran 2>/dev/null; then ${first}; else ${second}; fi`

test('a suite that fails and then passes on another worker is cleared for both callers, with one line each', t => {
  const l = lane(t, BOTH, 1, inTurn('exit 1', 'exit 0'))
  for (const { got, retries, stderr } of [l.beforeQueueing(), l.landing()]) {
    assert.ok(got.ok, JSON.stringify(got))
    assert.equal(retries.length, 1, stderr)
    const [suite, from, to, what] = retries[0]!
    assert.deepEqual([suite, what], [l.files[0], 'failed outcome=passed decides=host_cleared'])
    assert.deepEqual([from, to].toSorted(), BOTH)
  }
})

test('a suite that fails on two workers rejects the branch with both and the second error, and auto-repair gets its file', t => {
  const l = lane(
    t,
    BOTH,
    1,
    inTurn('echo the slow one >&2; exit 1', 'echo the real one >&2; exit 1'),
  )
  const file = l.files[0]!
  const why = ({ retries: [r] }: { retries: string[][] }) =>
    new RegExp(`${file} failed: on ${r![1]} and ${r![2]}: .*the real one`)
  const repair = (merge: { line?: string; summary?: string; logPath?: string }) => {
    const verdict = unclassifiedBounceRepair({
      ...{ stream: 's', branch: 'agents/s', lease: ['src/a.ts'], merge, say: () => {} },
      ...{ isRedLock: false, touchesKernel: false, priorRepairRounds: 0 },
      deriveLease: () => assert.fail('the lease is declared'),
    })
    assert.ok(verdict.kind === 'bounded_repair', JSON.stringify(verdict))
    assert.deepEqual(verdict.decision.failingTests, [file])
  }
  const queue = l.beforeQueueing()
  assert.ok(!queue.got.ok, JSON.stringify(queue.got))
  assert.deepEqual([queue.got.reason, queue.got.failedFiles], ['docker-suite', [file]])
  assert.match(queue.got.firstError, why(queue))
  assert.equal(queue.retries.length, 1, queue.stderr)
  repair(preEnqueueMerge('s', queue.got))
  const landing = l.landing()
  assert.ok(!landing.got.ok && landing.got.fault === 'lane', JSON.stringify(landing.got))
  assert.match(landing.got.reason, why(landing))
  assert.equal(landing.retries.length, 1, landing.stderr)
  repair({ line: landing.got.reason, logPath: landing.got.logPath })
})

test('without a second worker the first failure stands, and the line says that none ran', t => {
  const l = lane(t, [NODE], 1, inTurn('echo the only one >&2; exit 1', 'exit 0'))
  for (const { got, retries, stderr } of [l.beforeQueueing(), l.landing()]) {
    assert.ok(!got.ok, JSON.stringify(got))
    const text = 'detail' in got ? got.detail : got.reason
    assert.match(text, /failed: on kovo-test-a, no result from a second worker: .*the only one/)
    assert.deepEqual(retries, [])
    assert.match(
      stderr,
      /^\[docker-suite\] DOCKER_SUITE_CROSS_HOST_RETRY_SKIPPED suite=\S+ from=kovo-test-a first=failed decides=first_failure reason="/m,
    )
  }
})

for (const [name, end] of [
  ['has no image or daemon', `exit ${INFRA_FAULT_EXIT}`],
  ['dies on its worker', 'kill -s KILL $$'],
  ['runs out of time', `exit ${SUITE_TIMED_OUT_EXIT}`],
] as const)
  test(`a second run that ${name} gives no result: the first failure stands`, t => {
    const l = lane(t, BOTH, 1, inTurn('echo the first one >&2; exit 1', end))
    for (const { got, retries } of [l.beforeQueueing(), l.landing()]) {
      assert.ok(!got.ok, JSON.stringify(got))
      const text = 'detail' in got ? got.detail : got.reason
      assert.match(text, /failed: on \S+, no result from a second worker: .*the first one/)
      assert.match(retries[0]![3]!, / decides=first_failure$/)
    }
  })

for (const [name, cmd, down] of [
  ['becomes unreachable', () => 'exit 0', true],
  ['gives exit 75', inTurn(`exit ${INFRA_FAULT_EXIT}`, 'exit 0'), false],
] as const)
  test(`a suite whose worker ${name} runs on another one, whose pass is the verdict of both callers`, t => {
    const l = lane(t, BOTH, 1, cmd)
    const bin = mkdtempSync(join(dirname(l.board), 'ssh-'))
    const ssh = join(bin, 'ssh')
    // The first node it is asked for never answers.
    const dead = `[ -e ${bin}/down ] || echo "$2" >${bin}/down\n[ "$(cat ${bin}/down)" != "$2" ] || exit 255\n`
    fakeTool(ssh, `while [ "$1" != -- ]; do shift; done\n${dead}shift 2\nexec sh -c "$*"\n`)
    const over = down ? { KOVO_SSH_BIN: ssh } : {}
    for (const { got, retries, stderr } of [l.beforeQueueing(over), l.landing(over)]) {
      assert.ok(got.ok && !('skipped' in got && got.skipped), `${JSON.stringify(got)}\n${stderr}`)
      assert.equal(retries.length, 1, stderr)
      const [suite, from, to, what] = retries[0]!
      assert.deepEqual(
        [suite, what],
        [l.files[0], 'no_verdict outcome=passed decides=host_cleared'],
      )
      assert.deepEqual([from, to].toSorted(), BOTH)
      assert.match(stderr, down ? / first_reason=".*ssh_unreachable/ : / first_reason=".*exit 75/)
    }
  })

test('a suite whose pool run ends here without an exit is not run again', t => {
  const { suite } = sandbox(t, 1)
  // As the end of the wait does, it ends the transport: the pool run this suite's shell descends from.
  const cmd = `p=$$
until tr '\\0' ' ' </proc/$p/cmdline | grep -q 'pool-scheduler[.]mjs remote-exec'; do
  p=$(sed -n 's/^PPid:[^0-9]*//p' /proc/$p/status); [ "$p" -gt 1 ] || exit 1
done
kill -s KILL "$p"`
  const got = suite([NODE, OTHER_NODE], cmd)
  assert.equal(got.status, INFRA_FAULT_EXIT, got.stderr)
  assert.equal(got.ranOn.length, 1, got.stderr)
  assert.doesNotMatch(got.stderr, /CROSS_HOST_RETRY/)
})

test('a cleared failure lets the suite beside it run to its end', t => {
  // The first to start fails once the other runs; the other ends only after the second run has passed.
  const l = lane(
    t,
    BOTH,
    2,
    at => `if mkdir ${at}/one 2>/dev/null; then until [ -e ${at}/two ]; do sleep 0.05; done; exit 1; fi
if mkdir ${at}/two 2>/dev/null; then until [ -e ${at}/cleared ]; do sleep 0.05; done; echo yes >${at}/ended; exit 0; fi
echo yes >${at}/cleared`,
  )
  for (const { got, retries, stderr, at } of [l.beforeQueueing(), l.landing()]) {
    assert.ok(got.ok, stderr)
    assert.equal(retries.length, 1)
    assert.ok(existsSync(join(at, 'ended')), stderr)
    assert.doesNotMatch(stderr, /; stopping /)
  }
})

test('a landing suite that waits goes before a pre-queue one, even of a critical job; both waits name their caller', t => {
  const l = lane(t, [NODE], 1, () => 'exit 0')
  /** Idle, with 2 of its 256 GiB of memory free. */
  const full = '0.00 0.00 64 268435456 2097152 1 1 1 0'
  const noRoom = { KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [NODE]: full }) }
  const criticalJob = { KOVO_JOB_PRIORITY: 'critical' }
  const waiters = () =>
    existsSync(l.board)
      ? readdirSync(l.board).map(f => JSON.parse(readFileSync(join(l.board, f), 'utf8')))
      : []
  const waited = (log: string, why: string, caller: string) =>
    assert.match(
      log,
      new RegExp(
        `^POST_JOB_OFFLOAD host=none .*${why}.* caller=${caller} suite=${l.files[0]}$`,
        'm',
      ),
    )
  const preQueue = (over: NodeJS.ProcessEnv) => {
    const { got, at } = l.beforeQueueing(over)
    const logs = join(at, 'merge-logs')
    const kept = existsSync(logs) ? readdirSync(logs) : []
    return { got, log: kept.map(f => readFileSync(join(logs, f), 'utf8')).join('\n') }
  }
  // No room: neither is placed, and only the landing's suite is waited for.
  waited(preQueue({ ...noRoom, ...criticalJob }).log, 'pick: pool_saturated', 'pre-queue')
  assert.deepEqual(waiters(), [])
  // What stands on the board as a refused pick is reported: its wait is still open then.
  const seen = join(dirname(l.board), 'seen.json')
  const spy = join(dirname(l.board), 'spy.mjs')
  writeFileSync(
    spy,
    `import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
const [board, write] = [${JSON.stringify(l.board)}, process.stderr.write]
process.stderr.write = function (text, ...rest) {
  if (String(text).startsWith('POST_JOB_OFFLOAD host=none')) {
    const rows = readdirSync(board).map(f => JSON.parse(readFileSync(board + '/' + f, 'utf8')))
    writeFileSync(${JSON.stringify(seen)}, JSON.stringify(rows))
  }
  return write.call(this, text, ...rest)
}
`,
  )
  const landing = l.landing({ ...noRoom, NODE_OPTIONS: `--import=${spy}` })
  assert.ok(!landing.got.ok && landing.got.fault === 'infra', JSON.stringify(landing.got))
  waited(landing.stderr, 'pick: pool_saturated', 'landing')
  assert.deepEqual(waiters(), [], 'it gave up: nobody yields to it any more')
  const posted = JSON.parse(readFileSync(seen, 'utf8')) as Record<string, unknown>[]
  assert.deepEqual(
    posted.map(w => [w.priority, w.job, w.nodes]),
    [['critical', 'merge-train-check', [NODE]]],
  )
  // The node is free, and a landing that lives (this process) still waits for it.
  const live = join(l.board, 'live.json')
  writeFileSync(live, JSON.stringify({ ...posted[0], pid: process.pid, boot: undefined }))
  const held = preQueue(criticalJob)
  assert.ok(held.got.ok && held.got.skipped, JSON.stringify(held.got))
  waited(held.log, 'pick: priority_yield', 'pre-queue')
  // pmr-168550fa165c: yielding costs the critical branch no wait. The pool is asked once, and the branch, queued without
  // a verdict, is parked for no re-check and claimed ahead of a checked one.
  assert.equal(held.log.match(/^POST_JOB_OFFLOAD /gm)?.length, 1, held.log)
  assert.deepEqual(readdirSync(l.board), ['live.json'])
  const dir = dirname(l.board)
  const at = { file: join(dir, 'merge-train-queue.json'), env: hermeticHostEnv(join(dir, 'queue')) }
  const passed = { ...held.got, skipped: undefined }
  for (const [branch, sha, result] of [
    ['agents/checked', 'a'.repeat(40), passed],
    ['agents/urgent', 'b'.repeat(40), held.got],
  ] as const) {
    recordPreEnqueueVerdict(dir, { branch, sha, result })
    queue.enqueueBranch({ branch, sha, nonKernel: true }, at)
  }
  const urgent = queue.withQueue(at.file, (s: { entries: Record<string, unknown>[] }) =>
    Object.assign(
      s.entries.find(e => e.branch === 'agents/urgent')!,
      {
        ...{ priority: 'critical', laneAdmission: { kind: 'critical', via: { kind: 'main_red' } } },
      },
    ),
  )
  assert.deepEqual([urgent.preEnqueue.kind, awaitsRecheck(urgent)], ['unverified', false])
  assert.equal(queue.dequeueReadyBatch(at)[0]?.branch, 'agents/urgent')
  const next = l.landing()
  assert.ok(next.got.ok, next.stderr)
  // Nobody waits any more.
  rmSync(live)
  const free = preQueue(criticalJob)
  assert.ok(free.got.ok && !free.got.skipped, JSON.stringify(free.got))
})

test('a pool run whose wait ran out still returns what the job had printed', t => {
  const { local, env } = sandbox(t, 1)
  const job = ['--host', NODE, '--node-name', NODE, '--repo', local, '--base-ref', 'HEAD']
  const cmd = ['--branch', 'kovo-remote/x', '--cmd', 'echo printed so far >&2; sleep 1000']
  const opts = { cwd: local, env, timeoutMs: 4000 }
  const r = spawnPoolScheduler(['remote-exec', ...job, ...cmd, '--json'], opts)
  assert.equal(r.status, null)
  assert.match(r.stderr, /^printed so far$/m)
  assert.match(r.stderr.trim().split('\n').at(-1) ?? '', /^pool-scheduler remote-exec: .*ETIMEDOUT/)
})

test('offloaded row check compares against the caller base, not the snapshot: a raised baseline is exit 1', t => {
  const { run } = sandbox(t, 2)
  const { out, stderr } = run()
  assert.match(stderr, new RegExp(`POST_JOB_OFFLOAD host=${NODE} .*reason=local_disabled`))
  assert.equal(out.kind, 'failed', JSON.stringify(out))
  assert.deepEqual(out.exit, { kind: 'exited', code: 1 })
  // The tool's own stderr (not the transport's JSON or the attest line) names the cause.
  assert.match(out.detail ?? '', new RegExp(`stderr: baseline raised above ${mainSha}: n 1 -> 2`))
  assert.doesNotMatch(out.detail ?? '', /KOVO_ROW_TOOL_EXIT_/)
})

test('clean twin: the same offloaded check passes on an unraised baseline', t => {
  const { out } = sandbox(t, 1).run()
  assert.deepEqual(out, { kind: 'passed', node: NODE })
})

test('a gate base that does not resolve here stays a setup fault on the remote: the tool never runs, never a pass', t => {
  const { out, stderr } = sandbox(t, 1).run({ KOVO_GATE_BASE_REF: 'no-such-base' })
  assert.match(stderr, new RegExp(`POST_JOB_OFFLOAD host=${NODE} .*reason=local_disabled`))
  assert.equal(out.kind, 'failed')
  assert.deepEqual(out.exit, { kind: 'exited', code: 75 })
  assert.match(
    out.detail ?? '',
    /gate base unresolved: KOVO_GATE_BASE_REF no-such-base does not resolve/,
  )
  assert.doesNotMatch(out.detail ?? '', /checked/)
})

test('generated-reset ledger line keeps every line of a reason (the stderr tail after the exit)', () => {
  const line = formatGeneratedResetFailedLine(
    'x.json',
    'no_verdict: x check: exited 2\nbase unreadable\n',
  )
  assert.equal(
    line,
    'GENERATED_RESET_FAILED path=x.json reason=no_verdict: x check: exited 2 | base unreadable',
  )
})

test('a fenced regen that prunes and adds keeps only its prunes, and only when the row check passes', t => {
  const dir = mkdtempSync(join(tmpdir(), 'reset-fence-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'baseline.json')
  const doc = (keys: string[], cycles: string[]) =>
    `${JSON.stringify({ version: 1, allowedCycles: cycles, baselinedExports: keys }, null, 2)}\n`
  const pre = doc(['a', 'b', 'c'], ['x -> y -> x'])
  // The regen drops b, adds z, and writes the cycle from its other start node (the same member).
  const out = doc(['a', 'c', 'z'], ['y -> x -> y'])
  writeFileSync(file, out)
  const kept = fenceRatchetRegen(file, pre, pre, () => ({ kind: 'passed' }) as const)
  assert.deepEqual(kept, {
    kind: 'shrink-subset',
    growth: ['pre-regen: +baselinedExports ="z"', 'base: +baselinedExports ="z"'],
  })
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).baselinedExports, ['a', 'c'])
  writeFileSync(file, out)
  const failed = { kind: 'failed', detail: 'z is unwired' } as const
  const refused = fenceRatchetRegen(file, pre, pre, () => failed)
  assert.equal(refused.kind === 'growth' && refused.subsetCheck, failed)
  writeFileSync(file, doc(['a'], []))
  assert.deepEqual(
    fenceRatchetRegen(file, pre, pre, () => assert.fail('a pure prune needs no subset check')),
    { kind: 'shrink-only' },
  )
})

test('a carried copy that is not JSON is a defect; any JSON copy is not', () => {
  assert.match(ratchetCopyDefect('{') ?? '', /not JSON/)
  assert.equal(ratchetCopyDefect('{"allowed":["x"]}\n'), null)
})

test('seed: members new keys are carried, prunes win, stale forks and scalar rewrites are ignored', () => {
  const doc = (list: string[], name: string) => JSON.stringify({ list, name })
  const base = doc(['p', 'q', 's'], 'base')
  const members = [
    // m1 forked at base: adds r, prunes s, renames.
    { label: 'm1', fork: base, head: doc(['p', 'q', 'r'], 'x') },
    // m2 forked at an older main (o existed, q absent): prunes p only; main's own o / q changes stand.
    { label: 'm2', fork: doc(['o', 'p', 's'], 'base'), head: doc(['o', 's'], 'base') },
  ]
  const seeded = JSON.parse(seedShrinkOnlyCopy(base, members, () => true))
  assert.deepEqual(seeded, { list: ['q', 'r'], name: 'base' })
  // Admission refuses a new array member; nothing touched returns the base text verbatim.
  const refused = JSON.parse(seedShrinkOnlyCopy(base, members.slice(0, 1), () => false))
  assert.deepEqual(refused.list, ['p', 'q'])
  assert.equal(
    seedShrinkOnlyCopy(base, [{ label: 'm', fork: base, head: base }], () => true),
    base,
  )
})

test('a branch deleting a train-owned generated JSON is blamed (exit 1, ledgered on it alone), never a batch infra fault', t => {
  const dir = mkdtempSync(join(tmpdir(), 'generated-reset-one-sided-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const gate = join(dir, 'gate')
  const env = {
    ...hermeticHostEnv(join(dir, 'host'), { KOVO_POOL_OFF: '1' }),
    KOVO_GATE_STATE_DIR: gate,
  }
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: repo,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (msg: string) => (
    git('add', '-A'),
    git('commit', '-qm', msg),
    git('rev-parse', 'HEAD')
  )
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts/unwired-baseline.json'), '{}\n')
  writeFileSync(join(repo, 'other.txt'), 'a\n')
  const base = commit('base')
  git('checkout', '-qb', 'agents/ok')
  writeFileSync(join(repo, 'other.txt'), 'b\n')
  commit('unrelated edit')
  git('checkout', '-qb', 'agents/del', base)
  git('rm', '-q', 'scripts/unwired-baseline.json')
  commit('delete the train-owned baseline')
  git('checkout', '-q', '--detach', 'agents/ok') // the composed tip: agents/ok + agents/del, refs untouched
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/del', 'agents/del')
  const tip = git('rev-parse', 'HEAD')
  const reset = join(ROOT, 'scripts/lib/merge-train-generated-reset.mts')
  const args = ['--repo', repo, '--base', base, '--tip', tip, '--branch', 'agents/ok']
  const r = spawnSync(process.execPath, [reset, ...args, '--branch', 'agents/del'], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  assert.match(
    r.stderr,
    /GENERATED_RESET_FAILED path=scripts\/unwired-baseline\.json reason=tracked only at base: agents\/del deletes it/,
  )
  const rows = readFileSync(join(gate, 'dispatch-rejections.jsonl'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as { streams: string[] })
  assert.deepEqual(
    rows.map(x => x.streams),
    [['agents/del']],
  )
})

test('ratchetRegenVerdict: a new key or a raised count is growth over each copy it exceeds, a cut is not', () => {
  const doc = (files: Record<string, number>) => `${JSON.stringify({ files })}\n`
  const committed = doc({ 'core/x.ts': 5 })
  assert.deepEqual(ratchetRegenVerdict(doc({ 'core/x.ts': 3 }), committed, committed), {
    kind: 'shrink-only',
  })
  assert.deepEqual(
    ratchetRegenVerdict(
      doc({ 'core/x.ts': 6, 'core/z.ts': 1 }),
      committed,
      doc({ 'core/x.ts': 6 }),
    ),
    {
      kind: 'growth',
      growth: [
        'pre-regen: files core/x.ts 5 -> 6',
        'pre-regen: +files core/z.ts',
        'base: +files core/z.ts',
      ],
    },
  )
})
