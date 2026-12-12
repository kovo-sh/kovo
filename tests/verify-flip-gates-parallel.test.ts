/**
 * Leg-runner contract for `scripts/verify-flip-gates.sh` (Layer 1 Playwright E2E || Layer 2 docker-compose smoke):
 *   - `--sequential` parses, shows in `--help`, and both modes surface in the JSON `legs` block (also under --dry-run);
 *   - the shared `npm run build` prebuild runs exactly ONCE and finishes before either leg starts;
 *   - by default both legs overlap in time; `--sequential` runs Layer 1 to completion before Layer 2 starts;
 *   - each leg's pass/fail (and a crashed leg subshell) propagates into the combined JSON and the exit code;
 *   - SIGTERM tears down both legs' process groups (the org-sim runner's own teardown trap runs; no orphans).
 * Hermetic: a temp copy of the runner over fake suites, a fake org-sim runner, fake `npm`/`docker` on PATH and a
 * stub kernel-review checker, and the real post-merge review checker over a temp ledger. No Docker, no Playwright, no network. Fakes append `<name> <start|end> <ms>` events.
 */
import assert from 'node:assert/strict'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'verify-flip-gates.sh')
const FLAGS = ['KOVO_V10_LEAD_MARKET', 'KOVO_V10_MATRIX_SWEEP', 'KOVO_V9_BROWSER_DISCOVERY']

type Json = Record<string, any>

const scratch: string[] = []
test.after(async () => {
  await Promise.all([...liveChildren].map(teardownGroup))
  for (const d of scratch) rmSync(d, { recursive: true, force: true })
})

/** Real-process spawns run in their own process group (`detached`) so teardown reaps grandchildren too. */
const liveChildren = new Set<ChildProcess>()
const SPAWN_BOUND_MS = 60_000
const KILL_GRACE_MS = 2_000

function signalGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  if (child.pid === undefined) return
  try {
    process.kill(-child.pid, signal)
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ESRCH') throw e
  }
}

/** SIGTERM the child's process group, then SIGKILL whatever survives the grace window. */
async function teardownGroup(child: ChildProcess): Promise<void> {
  if (child.exitCode === null && child.signalCode === null) {
    signalGroup(child, 'SIGTERM')
    let grace: NodeJS.Timeout | undefined
    await Promise.race([
      once(child, 'exit'),
      new Promise(r => {
        grace = setTimeout(r, KILL_GRACE_MS)
      }),
    ])
    clearTimeout(grace)
  }
  signalGroup(child, 'SIGKILL')
}

/** Track a child until it closes and bound it: past `SPAWN_BOUND_MS` its whole process group is torn down. */
function boundChild(child: ChildProcess, onTimeout: () => void): void {
  liveChildren.add(child)
  const bound = setTimeout(() => {
    onTimeout()
    void teardownGroup(child)
  }, SPAWN_BOUND_MS)
  child.on('close', () => {
    clearTimeout(bound)
    liveChildren.delete(child)
  })
}
const tempDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-flip-legs-'))
  scratch.push(d)
  return d
}

const ORG_SIM_CHECKS = [
  'docker-proxy EXEC=0, NO docker.sock on kovo, DOCKER_HOST=docker-proxy, exec denied',
  'run reaches terminal complete',
  'phase0CompletedAt != null',
  'real kovo-worker containers spawned through docker-proxy (incl. swarm sandbox REPL)',
  'tarpit origin quarantined without stalling the run',
  'turnsUsed > 0 => durableTranscriptTurns > 0 (on disk)',
  '0 "no durable transcript was recorded" (events + Workflow UI)',
  'multi-origin coverage: every approved origin reached or quarantined',
]

const write = (path: string, body: string, mode = 0o644): void => {
  mkdirSync(resolve(path, '..'), { recursive: true })
  writeFileSync(path, body, { mode })
}

/** Bound on an overlap latch wait; a leg that never sees its peer start proceeds and the overlap check fails. */
const LATCH_BOUND_MS = 20_000

/**
 * Node test file that logs start/end events, optionally sleeps, diagnoses, and fails on demand. With
 * `latchOn` and FAKE_OVERLAP_LATCH=1 it holds after `start` until the peer's `start` event is logged and the
 * clock has passed it, so concurrent legs overlap by construction instead of by a fixed sleep.
 */
const fakeSuite = (
  name: string,
  opts: { sleepEnv?: string; diag?: string; failEnv?: string; latchOn?: string } = {},
): string => `
import { appendFileSync, readFileSync } from 'node:fs'
import test from 'node:test'
const ev = s => appendFileSync(process.env.FAKE_EVENTS, \`${name} \${s} \${Date.now()} \${process.pid}\\n\`)
const pause = ms => new Promise(r => setTimeout(r, ms))
const peerStart = peer => readFileSync(process.env.FAKE_EVENTS, 'utf8').split('\\n')
  .map(l => l.split(' ')).find(p => p[0] === peer && p[1] === 'start')?.[2]
test('${name}', async t => {
  ev('start')
  if (${JSON.stringify(opts.latchOn ?? '')} && process.env.FAKE_OVERLAP_LATCH === '1') {
    const deadline = Date.now() + ${LATCH_BOUND_MS}
    let peer
    while ((peer = peerStart(${JSON.stringify(opts.latchOn ?? '')})) === undefined && Date.now() < deadline) await pause(10)
    while (peer !== undefined && Date.now() <= Number(peer)) await pause(1)
  }
  await new Promise(r => setTimeout(r, Number(process.env.${opts.sleepEnv ?? 'FAKE_NONE'} ?? 0)))
  ${opts.diag ? `t.diagnostic(${JSON.stringify(opts.diag)})` : ''}
  ev('end')
  ${opts.failEnv ? `if (process.env.${opts.failEnv} === '1') throw new Error('fixture failure')` : ''}
})
`

/** Temp tree the copied runner re-roots on (ROOT = script dir/..). */
function fixture(): { dir: string; env: NodeJS.ProcessEnv; events: string } {
  const dir = tempDir()
  const events = join(dir, 'events.log')
  const bin = join(dir, 'fakebin')
  write(join(dir, 'scripts', 'verify-flip-gates.sh'), readFileSync(SCRIPT, 'utf8'), 0o755)
  // The shared node selection (prefer-mise-node.sh) and the pin it reads; pin = this test's own node.
  for (const rel of ['scripts/lib/prefer-mise-node.sh', 'scripts/lib/node-runtime-pin.mts'])
    write(join(dir, rel), readFileSync(join(ROOT, rel), 'utf8'))
  write(join(dir, 'mise.toml'), `[tools]\nnode = "${process.version.slice(1)}"\n`)
  write(join(dir, 'docker-compose.yml'), readFileSync(join(ROOT, 'docker-compose.yml'), 'utf8'))
  const orgCompose = 'scripts/org-in-a-box/compose.org-in-a-box.yml'
  write(join(dir, orgCompose), readFileSync(join(ROOT, orgCompose), 'utf8'))
  mkdirSync(join(dir, 'src', 'server'), { recursive: true })
  write(
    join(dir, 'scripts', 'check-kernel-review.ts'),
    `process.stdout.write(JSON.stringify({ ok: true, open: [], closed: [], violations: [], window: 'fixture' }) + '\\n')\n`,
  )
  for (const rel of [
    'check-post-merge-review.mts',
    'lib/post-merge-review-ledger.mts',
    'lib/kovo-state-dir.mts',
    'lib/pool-registry.mts',
    'lib/pool-profiles.mjs',
  ])
    write(join(dir, 'scripts', rel), readFileSync(join(ROOT, 'scripts', rel), 'utf8'))
  write(join(dir, 'tests', 'v9-phase0-and-multi-origin.test.ts'), fakeSuite('unit0'))
  write(join(dir, 'tests', 'v9-durable-transcript.test.ts'), fakeSuite('unit1'))
  write(
    join(dir, 'tests', 'ui', 'e2e-v9-realistic-blackbox.test.ts'),
    fakeSuite('e2e', {
      sleepEnv: 'FAKE_LEG_MS',
      diag: 'total wall 1s',
      failEnv: 'FAKE_E2E_FAIL',
      latchOn: 'l2',
    }),
  )
  const now = `$(date +%s%3N)`
  write(
    join(dir, 'scripts', 'org-in-a-box', 'run-org-in-a-box.sh'),
    `#!/usr/bin/env bash
set -u
ev() { printf 'l2 %s %s %s\\n' "$1" "${now}" "$$" >>"$FAKE_EVENTS"; }
trap 'ev teardown; exit 143' INT TERM
ev start
if [[ "\${FAKE_OVERLAP_LATCH:-}" == 1 ]]; then
  deadline=$(( ${now} + ${LATCH_BOUND_MS} ))
  peer=''
  while :; do
    [[ -n "$peer" ]] || peer=$(awk '$1 == "e2e" && $2 == "start" { print $3; exit }' "$FAKE_EVENTS")
    t=${now}
    { [[ -n "$peer" ]] && (( t > peer )); } || (( t >= deadline )) && break
    sleep 0.01
  done
fi
out="$ORG_SIM_OUT_DIR"
printf '%s' '{"noDockerSockOnKovo":true,"dockerHostIsProxy":true,"proxyExecDisabled":true,"execDeniedThroughProxy":true}' \\
  >"$out/topology.json"
printf '%s' '${JSON.stringify({ ok: true, checks: ORG_SIM_CHECKS.map(name => ({ name, pass: true })) })}' >"$out/scorecard.json"
echo '{}' >"$out/setup.json"; echo '{}' >"$out/start.json"
sleep "$(node -p "$FAKE_LEG_MS / 1000")" & wait $!
ev end
exit "\${FAKE_L2_RC:-0}"
`,
    0o755,
  )
  write(
    join(bin, 'npm'),
    `#!/usr/bin/env bash
printf 'build start %s\\n' "${now}" >>"$FAKE_EVENTS"
mkdir -p build/server && echo '// fixture' >build/server/server.js
sleep 0.3
printf 'build end %s\\n' "${now}" >>"$FAKE_EVENTS"
`,
    0o755,
  )
  write(
    join(bin, 'docker'),
    `#!/usr/bin/env bash
case "$1" in info|compose) exit 0 ;; image) exit 1 ;; *) echo "fake docker: unexpected $*" >&2; exit 9 ;; esac
`,
    0o755,
  )
  const git = (args: string[]): void => {
    const r = spawnSync(
      'git',
      [
        '-c',
        'commit.gpgsign=false',
        '-c',
        'user.name=fixture',
        '-c',
        'user.email=fixture@example.invalid',
        ...args,
      ],
      { cwd: dir, env: hermeticEnv(), encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
  }
  git(['init', '-q'])
  git(['commit', '-q', '--allow-empty', '-m', 'chore: fixture root'])
  const env: NodeJS.ProcessEnv = {
    ...hermeticEnv(),
    PATH: `${bin}:${process.env.PATH}`,
    FAKE_EVENTS: events,
    FAKE_LEG_MS: '0',
    KOVO_GATE_STATE_DIR: join(dir, 'state'),
  }
  return { dir, env, events }
}

function hermeticEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
  }
  for (const k of Object.keys(env))
    if (k.startsWith('GIT_') && !k.startsWith('GIT_CONFIG')) delete env[k]
  for (const f of FLAGS) delete env[f]
  delete env.NODE_TEST_CONTEXT
  return env
}

function runFixture(
  f: { dir: string; env: NodeJS.ProcessEnv },
  args: string[],
  extra: Record<string, string> = {},
) {
  const r = spawnSync(
    'bash',
    [join(f.dir, 'scripts', 'verify-flip-gates.sh'), '--artifacts', join(f.dir, 'art'), ...args],
    { cwd: f.dir, env: { ...f.env, ...extra }, encoding: 'utf8', timeout: 60_000 },
  )
  const lines = r.stdout.split('\n').filter(Boolean)
  assert.equal(lines.length, 1, `exactly one JSON line on stdout: ${r.stdout}\n${r.stderr}`)
  return { status: r.status, json: JSON.parse(lines[0]!) as Json, stderr: r.stderr }
}

type Ev = { name: string; phase: string; ms: number; pid: number }
const readEvents = (path: string): Ev[] =>
  readFileSync(path, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => {
      const [name, phase, ms, pid] = l.split(' ')
      return { name: name!, phase: phase!, ms: Number(ms), pid: Number(pid ?? 0) }
    })
const at = (evs: Ev[], name: string, phase: string): number => {
  const hit = evs.filter(e => e.name === name && e.phase === phase)
  assert.equal(hit.length, 1, `exactly one ${name} ${phase} event`)
  return hit[0]!.ms
}

// ---- CLI parsing --------------------------------------------------------------------------------------------

test('--help documents --sequential; --dry-run reports the leg mode and the prebuild-once plan', () => {
  const help = spawnSync('bash', [SCRIPT, '--help'], { encoding: 'utf8' })
  assert.equal(help.status, 0)
  assert.match(help.stdout, /--sequential/)
  assert.match(help.stdout, /^Exit: /m)
  assert.doesNotMatch(help.stdout, /^set -euo/m, 'help stops at the end of the header comment')

  const f = fixture()
  const par = runFixture(f, ['--dry-run'])
  assert.equal(par.status, 0, par.stderr)
  assert.deepEqual(par.json.legs, {
    mode: 'parallel',
    prebuildOnce: true,
    layer1: { exit: null, log: null },
    layer2: { exit: null, log: null },
  })
  const seq = runFixture(f, ['--dry-run', '--sequential', '--skip-build'])
  assert.equal(seq.json.legs.mode, 'sequential')
  assert.equal(seq.json.legs.prebuildOnce, false)
  assert.ok(!existsSync(f.events), 'dry-run executes nothing')

  const bad = spawnSync('bash', [SCRIPT, '--sequentially'], { encoding: 'utf8' })
  assert.equal(bad.status, 2)
})

// ---- execution order ----------------------------------------------------------------------------------------

test('default: prebuild runs once and finishes, then Layer 1 and Layer 2 run concurrently; both pass -> exit 0', () => {
  const f = fixture()
  // Each leg holds until the other has logged `start`: overlap is a latch, not a fixed sleep.
  const r = runFixture(f, [], { FAKE_OVERLAP_LATCH: '1' })
  assert.equal(r.status, 0, r.stderr)
  const evs = readEvents(f.events)
  const buildEnd = at(evs, 'build', 'end')
  assert.ok(
    at(evs, 'unit0', 'start') >= buildEnd && at(evs, 'l2', 'start') >= buildEnd,
    'no leg starts before the prebuild ends',
  )
  const [e2eS, e2eE, l2S, l2E] = [
    at(evs, 'e2e', 'start'),
    at(evs, 'e2e', 'end'),
    at(evs, 'l2', 'start'),
    at(evs, 'l2', 'end'),
  ]
  assert.ok(
    e2eS < l2E && l2S < e2eE,
    `Layer 1 E2E [${e2eS},${e2eE}] overlaps Layer 2 [${l2S},${l2E}]`,
  )

  assert.equal(r.json.passed, true)
  assert.equal(r.json.layer1.passed, true)
  assert.equal(r.json.layer1.buildOk, true)
  assert.equal(r.json.layer2.passed, true)
  assert.equal(r.json.layer2.imageCache.decision, 'delegated_to_runner')
  assert.equal(r.json.legs.mode, 'parallel')
  assert.equal(r.json.legs.layer1.exit, 0)
  assert.equal(r.json.legs.layer2.exit, 0)
  for (const leg of ['layer1', 'layer2'])
    assert.ok(existsSync(r.json.legs[leg].log), `${leg} leg.log captured`)
  assert.match(r.stderr, /layer1: done \(leg exit 0; build=0 unit0=0 unit1=0 e2e=0\)/)
  assert.match(r.stderr, /layer2: done \(leg exit 0; runner exit 0; image delegated_to_runner\)/)
  assert.match(
    r.stderr,
    /^ {2}\[layer2\] .*Web-RPC smoke/m,
    'captured leg progress is replayed with a leg prefix',
  )
  const saved = readFileSync(join(f.dir, 'art', 'exit-codes'), 'utf8')
  assert.match(saved, /^LEG_MODE=parallel$/m)
  assert.match(saved, /^L1_RCS=build=0 unit0=0 unit1=0 e2e=0$/m)
})

test('--sequential: Layer 1 completes before Layer 2 starts', () => {
  const f = fixture()
  const r = runFixture(f, ['--sequential'], { FAKE_LEG_MS: '300' })
  assert.equal(r.status, 0, r.stderr)
  const evs = readEvents(f.events)
  assert.ok(at(evs, 'build', 'end') <= at(evs, 'unit0', 'start'))
  assert.ok(at(evs, 'e2e', 'end') <= at(evs, 'l2', 'start'), 'no overlap in sequential mode')
  assert.equal(r.json.legs.mode, 'sequential')
  assert.equal(r.json.passed, true)
})

// ---- combined pass/fail propagation -------------------------------------------------------------------------

test('a failing Layer 2 runner fails only layer2 and the combined verdict (exit 1)', () => {
  const r = runFixture(fixture(), [], { FAKE_L2_RC: '1' })
  assert.equal(r.status, 1)
  assert.equal(r.json.layer1.passed, true)
  assert.equal(r.json.layer2.passed, false)
  assert.equal(r.json.layer2.runnerExit, 1)
  assert.equal(r.json.passed, false)
})

test('an open post-merge Opus P0 fails the combined verdict closed until it is closed (exit 1)', () => {
  const f = fixture()
  const ledger = join(f.dir, 'state', 'post-merge-reviews.jsonl')
  const p0 = {
    kind: 'finding',
    id: 'pmr-abc',
    severity: 'P0',
    ruleId: 'R1',
    file: 'src/a.ts',
    line: 3,
    proof: 'p',
  }
  write(ledger, `${JSON.stringify({ ...p0, branch: 'agents/x', status: 'open', ts: 'now' })}\n`)
  const r = runFixture(f, [])
  assert.equal(r.status, 1)
  assert.equal(r.json.layer1.passed, true)
  assert.equal(r.json.layer2.passed, true)
  assert.equal(r.json.postMergeReview.passed, false)
  assert.deepEqual(r.json.postMergeReview.openP0, [
    { id: 'pmr-abc', ruleId: 'R1', branch: 'agents/x', file: 'src/a.ts', line: 3 },
  ])
  assert.equal(r.json.passed, false)
  write(
    ledger,
    `${readFileSync(ledger, 'utf8')}${JSON.stringify({ kind: 'close', id: 'pmr-abc', by: 'f00d', ts: 'later' })}\n`,
  )
  const closed = runFixture(f, ['--dry-run'])
  assert.equal(closed.json.postMergeReview.passed, true)
  assert.equal(closed.json.postMergeReview.openP0Count, 0)
})

test('a failing Layer 1 E2E fails only layer1 and the combined verdict (exit 1)', () => {
  const r = runFixture(fixture(), [], { FAKE_E2E_FAIL: '1' })
  assert.equal(r.status, 1)
  assert.equal(r.json.layer1.passed, false)
  assert.equal(r.json.layer1.e2e.ok, false)
  assert.equal(r.json.layer2.passed, true)
  assert.equal(r.json.passed, false)
})

test('rescore: a leg subshell that exited non-zero fails its layer closed even with green artifacts', () => {
  const f = fixture()
  const ok = runFixture(f, [])
  assert.equal(ok.status, 0, ok.stderr)
  const codes = join(f.dir, 'art', 'exit-codes')
  writeFileSync(codes, readFileSync(codes, 'utf8').replace(/^L2_LEG_RC=0$/m, 'L2_LEG_RC=137'))
  const r = runFixture(f, ['--rescore', join(f.dir, 'art')])
  assert.equal(r.status, 1)
  assert.equal(r.json.legs.layer2.exit, 137)
  assert.equal(r.json.layer2.passed, false)
  assert.equal(r.json.layer1.passed, true)
  assert.equal(r.json.legs.mode, 'parallel', 'the recorded leg mode wins on rescore')
})

// ---- interrupt teardown -------------------------------------------------------------------------------------

test('SIGTERM tears down both running legs (org-sim teardown trap runs, no orphaned E2E) and exits 143', async t => {
  const f = fixture()
  const child = spawn(
    'bash',
    [join(f.dir, 'scripts', 'verify-flip-gates.sh'), '--artifacts', join(f.dir, 'art')],
    {
      cwd: f.dir,
      env: { ...f.env, FAKE_LEG_MS: '30000' },
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true,
    },
  )
  let stderr = ''
  boundChild(
    child,
    () => (stderr += `\n[test] exceeded ${SPAWN_BOUND_MS}ms: process group torn down`),
  )
  // Whatever the assertions below do, the leg runner's whole process group never outlives this test.
  t.after(() => teardownGroup(child))
  child.stderr.on('data', (d: Buffer) => {
    stderr += d.toString()
  })
  const exited = new Promise<number | null>(res => child.on('exit', code => res(code)))
  const deadline = Date.now() + 30_000
  const started = (): boolean =>
    existsSync(f.events) &&
    ['e2e', 'l2'].every(n => readEvents(f.events).some(e => e.name === n && e.phase === 'start'))
  while (!started()) {
    assert.ok(Date.now() < deadline, `both legs start: ${stderr}`)
    await new Promise(r => setTimeout(r, 50))
  }
  child.kill('SIGTERM')
  const code = await exited
  assert.equal(code, 143, stderr)
  assert.match(stderr, /interrupted \(TERM\): tore down every running leg/)
  const evs = readEvents(f.events)
  assert.ok(
    evs.some(e => e.name === 'l2' && e.phase === 'teardown'),
    'org-sim runner teardown trap ran',
  )
  const e2ePid = evs.find(e => e.name === 'e2e' && e.phase === 'start')!.pid
  const alive = (pid: number): boolean => {
    try {
      process.kill(pid, 0)
      return true
    } catch {
      return false
    }
  }
  const reapBy = Date.now() + 5_000
  while (alive(e2ePid) && Date.now() < reapBy) await new Promise(r => setTimeout(r, 50))
  assert.equal(alive(e2ePid), false, 'Layer 1 E2E process torn down')
})
