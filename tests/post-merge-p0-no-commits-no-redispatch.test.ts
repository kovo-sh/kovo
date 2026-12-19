/**
 * A post-merge P0 fix-forward that ends with no commits is never re-dispatched unchanged (2026-12-16: two handshake
 * P0s were claimed + dispatched 30x after their deferral lapsed: every attempt exited no-commits, the widened retry
 * was skipped as "reclaim budget already spent", and each `p0_dispatched` reset the retry streak, so the next tick
 * reclaimed again). Now the attempt supervisor ledgers the terminal `p0_needs_owner` once (POST_MERGE_P0_UNOWNED with
 * the LEASE_WIDEN paths), later dispatch passes and the retry timer never claim it again, and the lapsed deferral
 * prints one POST_MERGE_P0_DEFERRAL_EXPIRED line.
 * Real process: `dispatchOpenP0s` spawns the real supervisor (post-merge-p0-widen.mts), which runs a repo-local stub
 * dispatcher; temp git repo + state dir, no network.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import { pidAlive } from '../scripts/lib/pid-claim.mts'
import { p0RetryRows } from '../scripts/lib/post-merge-p0-retry-timer.mts'
import { p0WidenedStream } from '../scripts/lib/post-merge-p0-superseded.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'

const ID = 'pmr-5b81d8b4db8b'
const HOUR = 3_600_000
const SUPERVISOR_WAIT_MS = 15_000

const gitEnv: NodeJS.ProcessEnv = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
)
function git(repo: string, ...args: string[]): string {
  const id = [
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@example.invalid',
    '-c',
    'commit.gpgsign=false',
  ]
  const r = spawnSync('git', [...id, ...args], { cwd: repo, encoding: 'utf8', env: gitEnv })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' })
  assert.ok(r.pid !== undefined && r.pid > 0)
  return r.pid
}

/** Stub kovo-dispatch: start marker, one no-commits job whose relayed result asks for one more file. */
const STUB_DISPATCHER = (resultMarker: string) =>
  [
    "import { appendFileSync, readFileSync, writeFileSync } from 'node:fs'",
    "const dag = process.argv[process.argv.indexOf('--dag') + 1]",
    "const [node] = JSON.parse(readFileSync(dag, 'utf8'))",
    `process.stdout.write(${JSON.stringify(p0.START_MARKER)} + 'jobs=1 pool=auto\\n')`,
    "appendFileSync(process.env.FAKE_CALLS, node.stream + '\\n')",
    "const jobLog = dag + '.job.log'",
    `const relay = ${JSON.stringify(resultMarker)} + Buffer.from('blocked\\nLEASE_WIDEN: src/other.ts').toString('base64')`,
    "writeFileSync(jobLog, '--- result ---\\n' + relay + '\\n')",
    "process.stdout.write(node.stream + ' | implement | opus | local | 1 | no-commits | ' + jobLog + '\\n')",
    'process.exit(1)',
  ].join('\n')

test('a no-commits attempt with the widened retry spent is dispatched exactly once, never looped', async t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-nocommit-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-nocommit-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const { RESULT_MARKER } = (await import(
    new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
  )) as { RESULT_MARKER: string }
  git(repo, 'init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  mkdirSync(join(repo, 'src'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), STUB_DISPATCHER(RESULT_MARKER))
  for (const f of ['src/feature.ts', 'src/other.ts']) writeFileSync(join(repo, f), '')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  git(repo, 'commit', '--allow-empty', '-q', '-m', 'finding lands')
  const head = git(repo, 'rev-parse', 'HEAD')
  const finding: ledger.FindingRecord = {
    kind: 'finding',
    id: ID,
    reviewId: 'r1',
    severity: 'P0',
    ruleId: 'R6',
    file: 'src/feature.ts',
    line: 1,
    edge: null,
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: git(repo, 'rev-parse', `${head}^`),
    head,
    status: 'open',
    ts: new Date().toISOString(),
  }
  // The incident's shape: an earlier attempt pair (widened retry already spent), its dead claimant's pid file left
  // behind, then a deferral whose rule has since lapsed (no defer file).
  const old = new Date(Date.now() - 2 * HOUR).toISOString()
  const dead = deadPid()
  const stream = p0.p0Stream(ID)
  const w = p0WidenedStream(ID)
  const log = p0.p0DispatchLogPath(stateDir, ID)
  ledger.appendLedger(ledger.ledgerPath(stateDir), [
    finding,
    { kind: 'p0_claimed', id: ID, stream, pid: dead, reclaim: false, ts: old },
    { kind: 'p0_dispatched', logOffset: 0, id: ID, stream, pid: dead, log, ts: old },
    { kind: 'p0_claimed', id: ID, stream: w, pid: dead, reclaim: true, ts: old },
    { kind: 'p0_dispatched', logOffset: 0, id: ID, stream: w, pid: dead, log, ts: old },
    { kind: 'p0_deferred', id: ID, ticket: 'T-9', reason: 'structural', ts: old },
  ])
  const claim = p0.p0ClaimPaths(stateDir, ID)
  mkdirSync(claim.stateDir, { recursive: true })
  writeFileSync(claim.pidFile, `${dead}\n`)
  const callsFile = join(stateDir, 'calls.txt')
  const env = {
    ...process.env,
    [p0.AUTODISPATCH_ENV]: '1',
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: stateDir,
    FAKE_CALLS: callsFile,
  }
  const pass = (now: number) =>
    p0.dispatchOpenP0s(
      { repo, stateDir, findings: [finding] },
      { env, startTimeoutMs: 10_000, pollMs: 10, say: () => {}, now: () => now },
    )
  const owner = () =>
    ledger.foldLedger(ledger.readLedger(ledger.ledgerPath(stateDir)).records).owners.get(ID)

  const [first] = await pass(Date.now())
  assert.equal(first!.status, 'dispatched', JSON.stringify(first))
  // Settled = the terminal row is ledgered AND the detached supervisor exited (no leaked child handle).
  const supervisor = first!.status === 'dispatched' ? first!.pid : 0
  const until = Date.now() + SUPERVISOR_WAIT_MS
  while (owner()?.state !== 'needs_owner' || pidAlive(supervisor))
    if (Date.now() > until) assert.fail(`supervisor never settled: ${readFileSync(log, 'utf8')}`)
    else await new Promise(r => setTimeout(r, 25))

  // Later passes (well past every retry backoff) and the retry timer never claim it again.
  for (const offset of [HOUR, 6 * HOUR]) {
    const [again] = await pass(Date.now() + offset)
    assert.equal(again!.status, 'error')
    assert.match(
      again!.status === 'error' ? again!.reason : '',
      /^needs owner: .* needs=src\/other\.ts$/,
    )
  }
  assert.deepEqual(
    p0RetryRows(stateDir, { now: Date.now() + 6 * HOUR, isAlive: pidAlive, env }),
    [],
  )
  assert.ok(existsSync(callsFile))
  assert.deepEqual(
    readFileSync(callsFile, 'utf8').trim().split('\n'),
    [stream],
    'exactly one dispatch',
  )
  const records = ledger.readLedger(ledger.ledgerPath(stateDir)).records
  const count = (kind: string) => records.filter(r => r.kind === kind).length
  assert.equal(count('p0_claimed'), 3, 'one new claim on top of the two seeded ones')
  assert.equal(count('p0_needs_owner'), 1)
  const terminal = records.find(r => r.kind === 'p0_needs_owner')
  assert.deepEqual(terminal?.kind === 'p0_needs_owner' && [terminal.stream, terminal.files], [
    stream,
    ['src/other.ts'],
  ])
  const p0Log = readFileSync(ledger.p0LogPath(stateDir), 'utf8')
  const lines = (re: RegExp) => p0Log.split('\n').filter(l => re.test(l))
  assert.equal(lines(/POST_MERGE_P0_UNOWNED /).length, 1, p0Log)
  assert.match(
    lines(/POST_MERGE_P0_UNOWNED /)[0]!,
    /widened retry already spent needs=src\/other\.ts$/,
  )
  assert.deepEqual(
    lines(/POST_MERGE_P0_DEFERRAL_EXPIRED /).map(l => l.replace(/^\S+ /, '')),
    [`POST_MERGE_P0_DEFERRAL_EXPIRED id=${ID} ticket=T-9 file=src/feature.ts`],
  )
  const status = p0.p0StatusLines(p0.collectP0Status(stateDir, { isAlive: pidAlive }))[0]!
  assert.match(status, /claim=needs_owner .*last_error=first attempt ended without commits/)
})

test("a fast attempt's needs-owner row ledgered before its parent's p0_dispatched stays terminal until a new claim", () => {
  const ts = new Date().toISOString()
  const stream = p0.p0Stream(ID)
  const rows: ledger.LedgerRecord[] = [
    { kind: 'p0_claimed', id: ID, stream, pid: 10, reclaim: false, ts },
    { kind: 'p0_needs_owner', id: ID, stream, reason: 'no commits', files: ['src/x.ts'], ts },
    { kind: 'p0_dispatched', logOffset: 0, id: ID, stream, pid: 11, log: '/l', ts },
  ]
  const folded = ledger.foldLedger(rows).owners.get(ID)!
  assert.deepEqual(
    [folded.state, folded.lastError?.reason],
    ['needs_owner', 'no commits needs=src/x.ts'],
  )
  const reclaimed = [
    ...rows,
    { kind: 'p0_claimed' as const, id: ID, stream, pid: 12, reclaim: true, ts },
  ]
  assert.equal(
    ledger.foldLedger(reclaimed).owners.get(ID)!.state,
    'claimed',
    'an operator claim ends it',
  )
})
