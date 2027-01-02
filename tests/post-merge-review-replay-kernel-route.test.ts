/**
 * `check-post-merge-review.mts --replay-errors` (post-merge-review-replay-child.mts) and the old kernel rows:
 *   (a) an old `kernel-*` review (kernel changes were once reviewed after landing) is never replayed: it stays errored and
 *       keeps blocking a release, and its old row shapes still read;
 *   (b) an `rv-` id still spawns the range review;
 *   (c) a child that exits 0 without ledgering an outcome is the typed REPLAY_CHILD_NO_OUTCOME fault (never
 *       `review_failed`), and the review stays errored;
 *   (d) an env with no reviewer route is refused up front (real process): the ledger is byte-identical.
 * Spawn is injected (no reviewer, pool or network).
 */
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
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
import { delimiter, join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main, scanLedger } from '../scripts/check-post-merge-review.mts'
import {
  type LedgerRecord,
  appendLedger,
  foldLedger,
  ledgerPath,
  readLedger,
  reviewIdFor,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { foldReviewStates } from '../scripts/lib/post-merge-review-state.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const CHECK = join(ROOT, 'scripts/check-post-merge-review.mts')
const RANGE_CHILD = join(ROOT, 'scripts/lib/post-merge-review.mts')
const [BASE, HEAD, PENDING] = ['a', 'b', 'c'].map(c => c.repeat(40)) as [string, string, string]
const KERNEL_ID = 'kernel-r305-x'
const ROUTE_ENV = [
  ...[
    'ANTHROPIC_API_KEY',
    'ANTHROPIC_AUTH_TOKEN',
    'CLAUDE_CODE_OAUTH_TOKEN',
    'CLAUDE_CODE_USE_BEDROCK',
  ],
  ...[
    'CLAUDE_CODE_USE_VERTEX',
    'CLAUDE_CODE_USE_FOUNDRY',
    'CLAUDE_CONFIG_DIR',
    'KOVO_COMPUTE_POOL',
  ],
  ...[
    'KOVO_CYBER_ENV_FILE',
    'KOVO_OPUS_REVIEW_LOCAL',
    'KOVO_REVIEW_QUEUE_FILE',
    'NODE_TEST_CONTEXT',
  ],
]

/** An errored review (start + orphaned error) the replay selects. */
function errored(reviewId: string, landed: string[], ts: string): LedgerRecord[] {
  const range = { reviewId, base: BASE, head: HEAD, landed }
  return [
    { kind: 'review_started', ...range, ts, backstopSec: 60 },
    {
      ...{ kind: 'review_error', ...range, ts, reason: 'orphaned' },
      ...{ errorClass: 'review_orphaned', gateFailures: [] },
    },
  ]
}

function fixture(t: TestContext, routed: boolean) {
  const dir = mkdtempSync(join(tmpdir(), 'pmr-replay-kroute-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const gate = join(dir, 'gate')
  const bin = join(dir, 'bin')
  mkdirSync(gate, { recursive: true })
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(gate, 'coord-backlog.jsonl'), '')
  const shim = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  shim('systemctl', `printf 'LoadState=loaded\\nEnvironment=PATH=${bin}\\n'`)
  shim('claude', 'exit 0')
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const k of ROUTE_ENV) delete env[k]
  Object.assign(env, {
    PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: gate,
  })
  // Presence only: the route check never reads the value.
  if (routed) env.ANTHROPIC_API_KEY = 'presence-only'
  const ledger = ledgerPath(gate)
  return { dir, gate, env, ledger, queue: join(dir, 'train-queue.json') }
}

/** A fake review child: records its argv, optionally ledgers an outcome, then closes with `code`. */
function fakeSpawn(onChild: (argv: string[]) => number) {
  const spawned: string[][] = []
  const spawnChild = ((_cmd: string, args: string[]) => {
    spawned.push(args)
    const child = Object.assign(new EventEmitter(), { unref: () => {}, pid: 4242 })
    const code = onChild(args)
    setImmediate(() => child.emit('close', code, null))
    return child
  }) as unknown as typeof spawn
  const scopeProbe = () => ({
    env: {},
    run: () => ({ status: 1, stdout: '', stderr: '' }),
    platform: 'darwin' as const,
  })
  return { spawned, deps: { spawnChild, scopeProbe } }
}

const replay = (f: ReturnType<typeof fixture>, deps: ReturnType<typeof fakeSpawn>['deps']) =>
  main(
    ['--replay-errors', '--state-dir', f.gate, '--queue', f.queue, '--concurrency', '1'],
    f.env,
    deps,
  )

const flag = (argv: readonly string[], name: string) => argv[argv.indexOf(name) + 1]

test('(a) an old kernel review is never replayed: it stays errored and still blocks a release', async t => {
  const f = fixture(t, true)
  const [started, error] = errored(KERNEL_ID, [PENDING], '2026-12-20T09:00:00.000Z')
  // The fields only the retired lane wrote are ignored, never a malformed row.
  const old = [
    { ...started, reviewer: { kind: 'cyber' } },
    { ...error, gateFailures: ['pin'] },
  ]
  appendLedger(f.ledger, old as LedgerRecord[])
  const before = readFileSync(f.ledger, 'utf8')
  const s = fakeSpawn(() => 0)
  assert.equal(await replay(f, s.deps), 1)
  assert.deepEqual(s.spawned, [])
  assert.equal(readFileSync(f.ledger, 'utf8'), before, 'never claimed')
  const scan = scanLedger(f.ledger)
  assert.deepEqual([scan.ok, scan.malformed], [false, 0])
  assert.deepEqual(
    scan.reviewErrors.map(r => r.reviewId),
    [KERNEL_ID],
  )
})

test('(b) an rv- id still replays through the range review', async t => {
  const f = fixture(t, true)
  const rid = reviewIdFor(BASE, HEAD)
  appendLedger(f.ledger, errored(rid, ['agents/b1'], '2026-12-20T09:00:00.000Z'))
  const s = fakeSpawn(() => 1)
  await replay(f, s.deps)
  assert.equal(s.spawned.length, 1)
  const argv = s.spawned[0]!
  assert.equal(argv[0], RANGE_CHILD)
  assert.equal(argv[1], 'run')
  assert.equal(flag(argv, '--base'), BASE)
  assert.equal(flag(argv, '--head'), HEAD)
  assert.equal(flag(argv, '--branch'), `agents/b1=${HEAD}`)
})

test('(c) a child exit 0 without an outcome is the typed no-outcome fault, never review_failed', async t => {
  const f = fixture(t, true)
  const rid = reviewIdFor(BASE, HEAD)
  appendLedger(f.ledger, errored(rid, ['agents/b1'], '2026-12-20T09:00:00.000Z'))
  const s = fakeSpawn(() => 0)
  assert.equal(await replay(f, s.deps), 1)
  const rv = foldLedger(readLedger(f.ledger).records).reviews.find(r => r.reviewId === rid)
  assert.equal(rv?.state, 'error', 'a replay fault never closes a review')
  assert.equal(rv?.errorClass, 'transport_failed')
  assert.match(rv?.reason ?? '', /^REPLAY_CHILD_NO_OUTCOME id=rv-/)
})

test('(d) no reviewer route in the env: refused up front (real process), ledger unchanged', t => {
  const f = fixture(t, false)
  appendLedger(f.ledger, errored(KERNEL_ID, [PENDING], '2026-12-20T09:00:00.000Z'))
  const before = readFileSync(f.ledger, 'utf8')
  // A Linux host: a Mac keeps its login in the keychain, so there nobody can say that the local route is missing.
  const linux = join(f.dir, 'linux.cjs')
  writeFileSync(linux, `Object.defineProperty(process, 'platform', { value: 'linux' })\n`)
  const r = spawnSync(
    process.execPath,
    ['-r', linux, CHECK, '--replay-errors', '--state-dir', f.gate, '--queue', f.queue],
    {
      cwd: f.dir,
      env: f.env,
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 1, r.stderr)
  const lines = r.stderr.trim().split('\n')
  assert.equal(lines.length, 1, r.stderr)
  assert.match(lines[0]!, /REPLAY_REFUSED no reviewer route configured/)
  assert.equal(readFileSync(f.ledger, 'utf8'), before)
  assert.ok(!existsSync(join(f.gate, 'review-proxy-outage.json')), 'no outage recorded')
  assert.ok(!existsSync(join(f.gate, 'merge-logs')), 'no review log written')
})

test('old rows: only a closed_on_main skip ends an errored review, and a new attempt still opens', () => {
  const [started, error] = errored(KERNEL_ID, [PENDING], '2026-12-20T10:00:00.000Z')
  const skip = (reason: 'closed_on_main' | 'range_settled'): LedgerRecord => ({
    ...{ kind: 'review_skipped', reviewId: KERNEL_ID, base: BASE, head: HEAD, landed: [PENDING] },
    ...{ reason, ts: '2026-12-20T10:02:00.000Z' },
  })
  const kind = (...rows: LedgerRecord[]) =>
    foldReviewStates([started!, error!, ...rows]).get(KERNEL_ID)?.attempt.kind
  assert.equal(kind(skip('range_settled')), 'orphaned')
  assert.equal(kind(skip('closed_on_main')), 'skipped')
  assert.equal(kind(skip('closed_on_main'), started!), 'started')
})
