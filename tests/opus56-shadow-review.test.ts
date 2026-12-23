/**
 * OPUS56-NONCYBER-PHASE-IN shadow reviews (scripts/lib/opus56-shadow-review.mts), end to end over real processes:
 *   - a record is one O_APPEND `kovo.opus56-shadow/v1` line in `<state>/opus56-shadow-reviews.jsonl`, nothing else;
 *   - `KOVO_OPUS56_SHADOW=0` makes the triggers and the child no-ops;
 *   - `summarizeShadowParity` passes only at 12 clean paired reviews with no missed P0 / FP-pin mismatch;
 *   - `opus-diff-review.mjs --model claude-opus-5-6 --shadow` pins that model on the `claude` argv, keys its own shard
 *     cache, and writes no review queue / delta state (a `--model` without `--shadow` is refused);
 *   - the PMR lane (pooled worktree + opus-diff-review) and the R3-05 lane (fake pool node + read-only dispatch-worker
 *     stand-in) each append one paired record, with zero commits and `KERNEL_REVIEW_MODEL` still `claude-opus-5-5`.
 * Outer edges only: a `claude` PATH shim, the `systemctl` unit shim, the fake pool scheduler and a dispatch stand-in.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { KERNEL_REVIEW_MODEL } from '../scripts/lib/kernel-review-spillover-fallback.mts'
import {
  PROMOTION_PAIRED_REVIEWS,
  SHADOW_LEDGER_FILE,
  SHADOW_MODEL,
  SHADOW_SCHEMA,
  type ShadowJob,
  type ShadowRecord,
  appendShadowRecord,
  readShadowRecords,
  shadowLedgerPath,
  shadowRecord,
  startPmrShadow,
  startR305Shadow,
  summarizeShadowParity,
} from '../scripts/lib/opus56-shadow-review.mts'
import type { LedgerRecord } from '../scripts/lib/post-merge-review-ledger.mts'
import { withReviewHostUnit } from './helpers/review-host-unit.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const LIB = join(ROOT, 'scripts/lib/opus56-shadow-review.mts')
const ODR = join(ROOT, 'scripts/opus-diff-review.mjs')
const FAKE_POOL = join(ROOT, 'tests/helpers/fake-pool-scheduler.mts')
const AUTH_MODEL = 'claude-opus-5-5'
const FIELDS = [
  ...[
    'schema',
    'ts',
    'lane',
    'reviewId',
    'base',
    'head',
    'authModel',
    'shadowModel',
    'authVerdict',
  ],
  ...['shadowVerdict', 'authP0', 'shadowP0', 'authP1', 'shadowP1', 'authFpPin', 'shadowFpPin'],
  ...['p0Parity', 'fpPinParity', 'shadowStatus', 'shadowError', 'elapsedMs'],
]

/** A temp dir with a git repo (`scripts/a.mjs` + `kernel.txt` change base..head), a `claude` shim and a state dir. */
function fixture(t: TestContext, verdict: Record<string, unknown>) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-opus56-shadow-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const bin = join(dir, 'bin')
  const state = join(dir, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(bin)
  const claudeArgv = join(dir, 'claude-argv')
  const frame = {
    type: 'result',
    subtype: 'success',
    is_error: false,
    result: JSON.stringify(verdict),
  }
  writeFileSync(join(dir, 'frame.json'), `${JSON.stringify(frame)}\n`)
  writeFileSync(
    join(bin, 'claude'),
    `#!/bin/sh\ncat >/dev/null\necho "$*" >> '${claudeArgv}'\ncat '${join(dir, 'frame.json')}'\n`,
  )
  chmodSync(join(bin, 'claude'), 0o755)
  const host = Object.fromEntries(
    Object.entries(process.env).filter(
      ([k]) => !k.startsWith('ANTHROPIC_') && k !== 'NODE_TEST_CONTEXT',
    ),
  )
  const env = withReviewHostUnit(t, {
    ...host,
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: state,
    KOVO_OPUS_REVIEW_CMD: '',
    KOVO_OPUS_REVIEW_LOCAL: '1',
    KOVO_OPUS_REVIEW_CACHE_DIR: join(dir, 'cache'),
    KOVO_REVIEW_QUEUE_FILE: join(dir, 'queue.json'),
    KOVO_R305_POOL_SCHEDULER_BIN: FAKE_POOL,
    KOVO_FAKE_POOL_LOG: join(dir, 'pool.jsonl'),
  })
  const git = (...a: string[]) => {
    const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      cwd: repo,
      encoding: 'utf8',
      env,
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'kernel.txt'), 'v0\n')
  git('add', '.')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'scripts', 'a.mjs'), 'export const a = 1\n')
  writeFileSync(join(repo, 'kernel.txt'), 'v1 kernel change\n')
  git('add', '.')
  git('commit', '-qm', 'head')
  const head = git('rev-parse', 'HEAD')
  const run = (args: readonly string[], extra: NodeJS.ProcessEnv = {}) =>
    spawnSync(process.execPath, args, { cwd: repo, env: { ...env, ...extra }, encoding: 'utf8' })
  const claudeCalls = () =>
    existsSync(claudeArgv) ? readFileSync(claudeArgv, 'utf8').trim().split('\n') : []
  const shards = () => {
    const d = join(dir, 'cache', 'shards')
    return existsSync(d) ? readdirSync(d).length : 0
  }
  return { dir, repo, state, env, base, head, git, run, claudeCalls, shards }
}

const job = (over: Partial<ShadowJob> & Pick<ShadowJob, 'stateDir'>): ShadowJob => ({
  lane: 'pmr',
  reviewId: 'rv-0001',
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  repoDir: '/nonexistent',
  authModel: AUTH_MODEL,
  auth: { verdict: 'BLOCK', p0: 1, p1: 0, fpPin: null },
  ...over,
})

const paired = (i: number, over: Partial<ShadowRecord> = {}): ShadowRecord => ({
  ...shadowRecord(
    job({
      stateDir: '/x',
      lane: 'r305',
      reviewId: `kernel-${i}`,
      auth: { verdict: 'R305_APPROVED', p0: 0, p1: 0, fpPin: true },
    }),
    { kind: 'ok', side: { verdict: 'R305_APPROVED', p0: 0, p1: 0, fpPin: true } },
    1000 + i,
    new Date(0),
  ),
  ...over,
})

test('a shadow record is one O_APPEND kovo.opus56-shadow/v1 line, isolated from every authoritative file', t => {
  const state = mkdtempSync(join(tmpdir(), 'kovo-opus56-append-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const ok = shadowRecord(
    job({ stateDir: state }),
    { kind: 'ok', side: { verdict: 'PASS', p0: 0, p1: 2, fpPin: null } },
    7,
    new Date(0),
  )
  const refused = shadowRecord(
    job({ stateDir: state }),
    { kind: 'refused', error: 'safety_stops:1' },
    9,
    new Date(0),
  )
  appendShadowRecord(state, ok)
  appendShadowRecord(state, refused)
  assert.deepEqual(
    readdirSync(state),
    [SHADOW_LEDGER_FILE],
    'no post-merge-reviews.jsonl / review-queue.json',
  )
  const lines = readFileSync(shadowLedgerPath(state), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l))
  assert.equal(lines.length, 2)
  for (const l of lines) assert.deepEqual(Object.keys(l), FIELDS)
  assert.equal(lines[0].schema, SHADOW_SCHEMA)
  assert.equal(lines[0].shadowModel, SHADOW_MODEL)
  assert.equal(lines[0].p0Parity, false, 'auth P0=1 vs shadow P0=0')
  assert.equal(lines[0].fpPinParity, null, 'PMR has no FP pin')
  assert.deepEqual(
    [lines[1].shadowStatus, lines[1].shadowError, lines[1].shadowP0, lines[1].p0Parity],
    ['refused', 'safety_stops:1', null, null],
  )
  assert.deepEqual(readShadowRecords(state).records.length, 2)
})

test('KOVO_OPUS56_SHADOW=0 disables both triggers and the child: no spawn, no record, no log', t => {
  const f = fixture(t, { verdict: 'PASS', findings: [] })
  const off = { ...f.env, KOVO_OPUS56_SHADOW: '0' }
  const said: string[] = []
  const done: LedgerRecord = {
    kind: 'review_done',
    ...{ reviewId: 'rv-x', base: f.base, head: f.head, landed: ['agents/x'], ts: '' },
    ...{ verdict: 'PASS', findings: 0, openP0: 0 },
  }
  const range = { repo: f.repo, stateDir: f.state, baseSha: f.base, headSha: f.head }
  startPmrShadow(range, [done], AUTH_MODEL, off, l => said.push(l))
  const r305 = {
    reviewId: 'kernel-x',
    repoDir: f.repo,
    stateDir: f.state,
    base: f.base,
    head: f.head,
  }
  const approved = {
    kind: 'approved',
    branch: 'b',
    source: { kind: 'reviewer', startedAt: 0 },
  } as const
  startR305Shadow({ ...r305, authModel: KERNEL_REVIEW_MODEL, result: approved }, off, l =>
    said.push(l),
  )
  const child = f.run(
    [LIB, 'run', '--job', JSON.stringify(job({ stateDir: f.state, repoDir: f.repo }))],
    {
      KOVO_OPUS56_SHADOW: '0',
    },
  )
  assert.equal(child.status, 0, child.stderr)
  assert.match(child.stdout, /OPUS56_SHADOW_DISABLED/)
  assert.deepEqual(said, [])
  assert.equal(existsSync(f.state), false, 'nothing written under the state dir')
  assert.deepEqual(f.claudeCalls(), [])
  assert.equal(existsSync(join(f.dir, 'pool.jsonl')), false, 'no pool pick')
})

test('summarizeShadowParity: pass at 12 clean paired reviews; hold below 12, on a missed P0 or an FP-pin mismatch', () => {
  const twelve = Array.from({ length: PROMOTION_PAIRED_REVIEWS }, (_, i) => paired(i))
  const pass = summarizeShadowParity(twelve)
  assert.equal(PROMOTION_PAIRED_REVIEWS, 12)
  assert.deepEqual([pass.status, pass.cleanPaired, pass.holdReasons], ['pass', 12, []])
  assert.equal(pass.medianLatencyMs, 1005.5)
  assert.equal(pass.errorRate, 0)
  const eleven = summarizeShadowParity(twelve.slice(1))
  assert.deepEqual([eleven.status, eleven.holdReasons], ['hold', ['clean_paired=11<12']])
  // A retry of the same review counts once (latest record wins): 12 records, 11 reviews.
  assert.equal(summarizeShadowParity([...twelve.slice(1), paired(1)]).reviews, 11)
  const missed = paired(99, {
    authVerdict: 'R305_REJECTED',
    authP0: 2,
    shadowP0: 0,
    p0Parity: false,
  })
  const m = summarizeShadowParity([...twelve, missed])
  assert.deepEqual([m.status, m.missedP0, m.holdReasons], ['hold', 1, ['missed_p0=1']])
  const unpinned = paired(98, { shadowFpPin: false, fpPinParity: false })
  const u = summarizeShadowParity([...twelve, unpinned])
  assert.deepEqual([u.status, u.fpPinMismatch, u.holdReasons], ['hold', 1, ['fp_pin_mismatch=1']])
  const failed = paired(97, {
    shadowStatus: 'error',
    shadowVerdict: null,
    p0Parity: null,
    fpPinParity: null,
  })
  const e = summarizeShadowParity([...twelve, failed])
  assert.deepEqual([e.status, e.errors, e.paired], ['pass', 1, 12])
  assert.equal(e.errorRate, 1 / 13)
  assert.deepEqual(summarizeShadowParity([]).status, 'hold')
})

test('--model claude-opus-5-6 --shadow pins the model, keys its own cache, and writes no queue / delta state', t => {
  const p1 = {
    severity: 'P1',
    ruleId: 'R8',
    file: 'scripts/a.mjs',
    line: 1,
    proof: 'god-file creep',
  }
  const f = fixture(t, { verdict: 'PASS', findings: [p1] })
  const cli = (extra: readonly string[]) =>
    f.run([ODR, '--base', f.base, '--head', f.head, '--cwd', f.repo, '--json', ...extra])
  const refused = cli(['--model', SHADOW_MODEL])
  assert.equal(refused.status, 2)
  assert.match(refused.stderr, /needs --shadow/)
  assert.deepEqual(f.claudeCalls(), [], 'a refused --model never reaches a reviewer')
  const shadow = cli(['--model', SHADOW_MODEL, '--shadow'])
  assert.equal(shadow.status, 0, shadow.stderr)
  assert.equal(JSON.parse(shadow.stdout).verdict, 'PASS')
  assert.match(f.claudeCalls()[0]!, new RegExp(`--model ${SHADOW_MODEL} `))
  assert.equal(existsSync(join(f.dir, 'queue.json')), false, 'shadow: no review-queue.json entry')
  assert.equal(f.shards(), 1)
  const auth = cli([])
  assert.equal(auth.status, 0, auth.stderr)
  assert.match(f.claudeCalls()[1]!, new RegExp(`--model ${AUTH_MODEL} `))
  assert.equal(f.shards(), 2, 'the authoritative review never reads the shadow verdict')
  const queue = JSON.parse(readFileSync(join(f.dir, 'queue.json'), 'utf8'))
  assert.deepEqual(
    queue.entries.map((e: { type: string }) => e.type),
    ['P1_FINDING'],
  )
  // A P0 BLOCK (fresh cache: the same diff's PASS shard verdicts would answer): the authoritative run anchors delta
  // state, the shadow run never does.
  rmSync(join(f.dir, 'cache'), { recursive: true, force: true })
  const p0 = { ...p1, severity: 'P0', ruleId: 'R1' }
  writeFileSync(
    join(f.dir, 'frame.json'),
    `${JSON.stringify({ type: 'result', result: JSON.stringify({ verdict: 'BLOCK', findings: [p0] }) })}\n`,
  )
  assert.equal(cli(['--model', SHADOW_MODEL, '--shadow']).status, 1)
  assert.equal(existsSync(join(f.dir, 'cache', 'delta')), false)
  assert.equal(JSON.parse(readFileSync(join(f.dir, 'queue.json'), 'utf8')).entries.length, 1)
  assert.equal(cli([]).status, 1)
  assert.equal(existsSync(join(f.dir, 'cache', 'delta')), true)
})

test('PMR lane: the real child reviews head in a pooled worktree on claude-opus-5-6 and appends one paired record', t => {
  const p0 = {
    severity: 'P0',
    ruleId: 'R1',
    file: 'scripts/a.mjs',
    line: 1,
    proof: 'hollow wiring',
  }
  const f = fixture(t, { verdict: 'BLOCK', findings: [p0] })
  const j = job({ stateDir: f.state, repoDir: f.repo, base: f.base, head: f.head })
  const r = f.run([LIB, 'run', '--job', JSON.stringify(j)])
  assert.equal(r.status, 0, r.stderr)
  const { records } = readShadowRecords(f.state)
  assert.equal(records.length, 1)
  const rec = records[0]!
  assert.deepEqual(
    [
      rec.lane,
      rec.authModel,
      rec.shadowModel,
      rec.shadowStatus,
      rec.shadowVerdict,
      rec.shadowP0,
      rec.p0Parity,
    ],
    ['pmr', AUTH_MODEL, SHADOW_MODEL, 'ok', 'BLOCK', 1, true],
    JSON.stringify(rec),
  )
  assert.match(f.claudeCalls()[0]!, new RegExp(`--model ${SHADOW_MODEL} `))
  assert.deepEqual(
    readdirSync(f.state),
    [SHADOW_LEDGER_FILE],
    'no post-merge-reviews.jsonl, outage or health state',
  )
  assert.equal(existsSync(join(f.dir, 'queue.json')), false)
  assert.equal(existsSync(join(f.dir, 'cache', 'delta')), false)
})

/** The R3-05 dispatch-worker stand-in: records its argv + prompt, prints a stream-json result frame, exits `code`. */
function standIn(f: ReturnType<typeof fixture>, verdict: Record<string, unknown>, code: number) {
  const file = join(f.dir, 'stand-in.mjs')
  const seen = join(f.dir, 'stand-in.json')
  const result = `VERDICT: ${verdict.verdict}\nKOVO_SHADOW_VERDICT ${JSON.stringify(verdict)}`
  writeFileSync(
    file,
    `import { readFileSync, writeFileSync } from 'node:fs'
const argv = process.argv.slice(2)
const prompt = readFileSync(argv[argv.indexOf('--prompt-file') + 1], 'utf8')
writeFileSync(${JSON.stringify(seen)}, JSON.stringify({ argv, prompt }))
process.stdout.write(JSON.stringify({ type: 'result', result: ${JSON.stringify(result)} }) + '\\n')
process.exitCode = ${code}
`,
  )
  return {
    file,
    seen: () => JSON.parse(readFileSync(seen, 'utf8')) as { argv: string[]; prompt: string },
  }
}

test('R3-05 lane: the trigger starts a detached pool-placed read-only claude-opus-5-6 session; zero commits', async t => {
  const f = fixture(t, { verdict: 'PASS', findings: [] })
  const s = standIn(
    f,
    { verdict: 'APPROVED', fpPin: 'fp case: variant transcript rebound to control', findings: [] },
    0,
  )
  const commits = f.git('rev-list', '--count', '--all')
  const said: string[] = []
  const approved = {
    kind: 'approved',
    branch: 'b',
    source: { kind: 'reviewer', startedAt: 0 },
  } as const
  const o = {
    reviewId: 'kernel-k1',
    repoDir: f.repo,
    stateDir: f.state,
    base: f.base,
    head: f.head,
  }
  const env = { ...f.env, KOVO_REDBLUE_DISPATCH_BIN: s.file }
  startR305Shadow({ ...o, authModel: KERNEL_REVIEW_MODEL, result: approved }, env, l =>
    said.push(l),
  )
  assert.match(
    said[0]!,
    /^OPUS56_SHADOW_STARTED lane=r305 id=kernel-k1 model=claude-opus-5-6 pid=\d+/,
  )
  const deadline = Date.now() + 20_000
  while (!existsSync(shadowLedgerPath(f.state)) && Date.now() < deadline)
    await new Promise(done => setTimeout(done, 25))
  const rec = readShadowRecords(f.state).records[0]
  assert.ok(
    rec,
    readFileSync(join(f.state, 'merge-logs', 'opus56-shadow-r305-kernel-k1.log'), 'utf8'),
  )
  assert.deepEqual(
    [
      rec.lane,
      rec.authModel,
      rec.authVerdict,
      rec.shadowVerdict,
      rec.authFpPin,
      rec.shadowFpPin,
      rec.fpPinParity,
    ],
    ['r305', 'claude-opus-5-5', 'R305_APPROVED', 'R305_APPROVED', true, true, true],
    JSON.stringify(rec),
  )
  const { argv, prompt } = s.seen()
  assert.deepEqual(argv.slice(0, 6), [
    '--mode',
    'review',
    '--expected-model',
    SHADOW_MODEL,
    '--no-preamble',
    '--stream',
  ])
  assert.match(prompt, /v1 kernel change/, 'the landed M^1..M diff is inline')
  assert.equal(f.git('rev-list', '--count', '--all'), commits, 'zero commits')
  assert.match(readFileSync(join(f.dir, 'pool.jsonl'), 'utf8'), /"remote-exec"/)
  assert.equal(KERNEL_REVIEW_MODEL, 'claude-opus-5-5')
  assert.deepEqual(readdirSync(f.state).sort(), ['merge-logs', SHADOW_LEDGER_FILE])
})

test('R3-05 lane: a landed diff far over MAX_ARG_STRLEN still reaches the node (the command rides a file)', async t => {
  const f = fixture(t, { verdict: 'PASS', findings: [] })
  const s = standIn(f, { verdict: 'APPROVED', fpPin: 'fp case', findings: [] }, 0)
  // Incompressible: its gzip+base64 stays far above the 128 KiB per-argument execve limit.
  const big = randomBytes(256 << 10).toString('hex')
  writeFileSync(join(f.repo, 'big.txt'), `${big}\n`)
  f.git('add', '.')
  f.git('commit', '-qm', 'large landing')
  const head = f.git('rev-parse', 'HEAD')
  const approved = {
    kind: 'approved',
    branch: 'b',
    source: { kind: 'reviewer', startedAt: 0 },
  } as const
  const o = { reviewId: 'kernel-big', repoDir: f.repo, stateDir: f.state, base: f.base, head }
  const env = { ...f.env, KOVO_REDBLUE_DISPATCH_BIN: s.file }
  startR305Shadow({ ...o, authModel: KERNEL_REVIEW_MODEL, result: approved }, env, () => {})
  const deadline = Date.now() + 20_000
  while (!existsSync(shadowLedgerPath(f.state)) && Date.now() < deadline)
    await new Promise(done => setTimeout(done, 25))
  const rec = readShadowRecords(f.state).records[0]
  assert.equal(rec?.shadowVerdict, 'R305_APPROVED', JSON.stringify(rec))
  assert.ok(s.seen().prompt.includes(big), 'the whole landed diff is inline')
  const exec = readFileSync(join(f.dir, 'pool.jsonl'), 'utf8')
    .split('\n')
    .filter(l => l.startsWith('["remote-exec"'))
    .map(l => JSON.parse(l) as string[])
  assert.equal(exec.length, 1)
  assert.ok(exec[0]!.includes('--cmd-file') && !exec[0]!.includes('--cmd'), exec[0]!.join(' '))
})

test('R3-05 lane: a session safety stop (exit 42) is a refused record, a missing verdict line an error', t => {
  const f = fixture(t, { verdict: 'PASS', findings: [] })
  const auth = { verdict: 'R305_REJECTED', p0: 1, p1: 0, fpPin: false }
  const j = job({
    stateDir: f.state,
    repoDir: f.repo,
    base: f.base,
    head: f.head,
    lane: 'r305',
    auth,
  })
  const stop = standIn(f, { verdict: 'REJECTED', fpPin: '', findings: [] }, 42)
  assert.equal(
    f.run([LIB, 'run', '--job', JSON.stringify(j)], { KOVO_REDBLUE_DISPATCH_BIN: stop.file })
      .status,
    0,
  )
  const hollow = standIn(f, { verdict: 'MAYBE', findings: [] }, 0)
  assert.equal(
    f.run([LIB, 'run', '--job', JSON.stringify(j)], { KOVO_REDBLUE_DISPATCH_BIN: hollow.file })
      .status,
    0,
  )
  const [refused, errored] = readShadowRecords(f.state).records
  assert.deepEqual([refused!.shadowStatus, refused!.p0Parity], ['refused', null])
  assert.match(String(refused!.shadowError), /safety stop \(exit 42\)/)
  assert.deepEqual([errored!.shadowStatus, errored!.shadowVerdict], ['error', null])
  assert.match(String(errored!.shadowError), /no KOVO_SHADOW_VERDICT line/)
  const summary = f.run([LIB, 'summary', '--state-dir', f.state])
  assert.equal(summary.status, 1, 'hold')
  // The retry of the same review counts once: the latest (errored) attempt.
  const { reviews, errors, refusals } = JSON.parse(summary.stdout)
  assert.deepEqual([reviews, errors, refusals], [1, 1, 0])
})
