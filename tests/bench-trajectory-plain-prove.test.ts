/**
 * PROVE-DX W1-digest pins (`<5s`):
 *   (1) render -> parse round trip: the W1-format plain-text `kovo-run --prove` verdict and its `--json` v2 document are
 *       read by the ONE header grammar (`parseProveHeader`) and staged `exchanges/p<N>.json` records (written by the
 *       real `WorkerScratch.stageProveRun`) parse as v1: `prove_result_unparsed === 0` on both;
 *   (2) `proveTransitions` (consecutive same-`(oracle, mode, opKey)` proves) end to end through the real digest and
 *       census processes: per-witness `fixRate` / `confirmRate` and `distinctOutcomeClasses`;
 *   (3) static guard: no `MISMATCH_*_RE` / hint-scraping regex survives in `bench-trajectory-friction.mts`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  renderProveRunPlainText,
  renderProveRunText,
  type ProveTextView,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { classifyKovoRunCall } from '../scripts/lib/bench-trajectory-classify.mts'
import { classifyBashCall } from '../scripts/lib/bench-trajectory-dispatch.mts'
import { createSdkFrictionCollector } from '../scripts/lib/bench-trajectory-friction.mts'
import { proveTransitionsOf, readProveRuns } from '../scripts/lib/bench-trajectory-prove-runs.mts'

const { sanitizeCode } = (await import('../scripts/lib/sqlite-funnel-reader.mjs' as string)) as {
  sanitizeCode: (value: unknown) => string | null
}

const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'btd-plain-prove-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const RUN_ID = 'run-plain-1'
const ORACLE = 'intra_tenant_rbac'
const OP_PATH = '/notes/7'
const ARGV = ['--prove', ORACLE, '--mode', 'role_write', '--op', `PATCH ${OP_PATH}`]

const rejected: ProofScriptOutcome = {
  confirmed: false,
  oracle: ORACLE,
  round: 2,
  reasonCode: 'probe_denied',
  failedStage: 'settlement',
  rejectionFacts: {
    witness: { kind: 'obligation', code: 'OBL_PROBE_EFFECT', cause: { kind: 'probe_denied' } } as {
      readonly kind: string
    },
    contractGaps: [],
    truncation: { truncated: false },
  },
}
const confirmed: ProofScriptOutcome = {
  confirmed: true,
  oracle: ORACLE,
  round: 2,
  receiptId: 'run:e1,e2',
}

const viewOf = (outcome: ProofScriptOutcome): ProveTextView => ({
  disposition: proveDispositionOf({ oracle: ORACLE, opId: `PATCH ${OP_PATH}` }, outcome),
  outcome,
  mode: 'role_write',
  script: 'await kovo.http()',
  exchanges: [{ exchangeId: 'x2-e1', method: 'PATCH', path: OP_PATH, status: 403 }],
  savedSeq: 1,
  errorCard: { kind: 'none' },
  recipe: null,
  repeatCount: null,
})

describe('(1) render -> parse round trip (prove_result_unparsed === 0)', () => {
  it('reads the plain-text verdict, its piped first line and the --json v2 document by the header grammar', () => {
    for (const outcome of [rejected, confirmed]) {
      const view = viewOf(outcome)
      const reasonCode = outcome.confirmed ? null : view.disposition.reasonCode
      const bodies = [
        { body: renderProveRunPlainText(view), pipe: null },
        { body: renderProveRunPlainText(view).split('\n')[0]!, pipe: ['head', '-1'] },
        { body: renderProveRunText(view, 'json'), pipe: null },
      ]
      for (const { body, pipe } of bodies) {
        const c = classifyKovoRunCall(ARGV, pipe, { exit: outcome.confirmed ? 0 : 1, body })
        assert.deepEqual(c, {
          kind: 'prove',
          confirmed: outcome.confirmed,
          oracle: ORACLE,
          reasonCode,
          settles: true,
        })
      }
    }
  })

  it('a relayed call counts every rendered header (plain text and v2) as one prove', () => {
    const body = [
      renderProveRunPlainText(viewOf(confirmed)),
      renderProveRunPlainText(viewOf(rejected)),
      renderProveRunText(viewOf(confirmed), 'json'),
    ].join('\n')
    const cmd = `for m in a b c; do kovo-run --prove ${ORACLE} --from r1; done`
    const d = classifyBashCall(cmd, undefined, { exit: 0, isError: false, body })
    assert.deepEqual(d.relayed, { kovoRun: 3, prove: 3, proveConfirmed: 2, proveNonSettling: 0 })
  })

  it('staged p<N>.json records parse as v1; only a record outside the shape is prove_result_unparsed', () => {
    const dataDir = join(ROOT, 'roundtrip')
    const worker = join(dataDir, 'scratch', RUN_ID, 'coordinator-x', 'w1')
    mkdirSync(worker, { recursive: true })
    const scratch = new WorkerScratch(worker, undefined)
    const stage = (seq: number, outcome: ProofScriptOutcome) =>
      scratch.stageProveRun(
        seq,
        {
          script: 'await kovo.http()',
          output: renderProveRunPlainText(viewOf(outcome)),
          exitCode: outcome.confirmed ? 0 : 1,
          outcome,
          confirmed: outcome.confirmed,
          mode: 'role_write',
          opKey: `PATCH ${OP_PATH}`,
          dryRun: false,
        },
        () => {},
      )
    stage(1, rejected)
    stage(2, confirmed)
    const unparsedCount = (): number => {
      const friction = createSdkFrictionCollector(sanitizeCode)
      friction.observeProveRuns(readProveRuns([join(dataDir, 'scratch')], RUN_ID))
      const cell = friction.summary().proveResult.byReason
      return cell.find(r => r.reason === 'prove_result_unparsed')?.count ?? 0
    }
    assert.equal(unparsedCount(), 0)
    const t = proveTransitionsOf(readProveRuns([join(dataDir, 'scratch')], RUN_ID), sanitizeCode)
    assert.equal(t.status, 'ok')
    assert.deepEqual(t.status === 'ok' && [t.records, t.unparsed, t.transitions.length], [2, 0, 1])
    writeFileSync(join(worker, 'exchanges', 'p3.json'), '{"version": 1, "id": "p3"')
    assert.equal(unparsedCount(), 1)
  })
})

// ---------------------------------------------------------------------------------------------
// (2) real-process digest -> census
// ---------------------------------------------------------------------------------------------

const DIGEST = fileURLToPath(new URL('../scripts/bench-trajectory-digest.mts', import.meta.url))
const CENSUS = fileURLToPath(new URL('../scripts/agent-friction-census.mts', import.meta.url))

interface RecordSpec {
  readonly worker: string
  readonly seq: number
  readonly opKey: string | null
  readonly mode?: string | null
  readonly disposition: 'confirmed' | 'rejected' | 'errored' | 'dry_run'
  readonly reasonCode?: string | null
  readonly witnessKind?: string | null
}

function writeRecord(scratchRun: string, r: RecordSpec): void {
  const dir = join(scratchRun, 'coordinator-abc', r.worker, 'exchanges')
  mkdirSync(dir, { recursive: true })
  const ok = r.disposition === 'confirmed'
  const record = {
    version: 1,
    id: `p${r.seq}`,
    round: 2,
    oracle: ORACLE,
    mode: r.mode ?? 'role_write',
    opKey: r.opKey,
    confirmed: ok,
    receiptId: ok ? 'run:e1' : null,
    reasonCode: ok ? null : (r.reasonCode ?? 'probe_denied'),
    disposition: r.disposition,
    witnessKind: r.witnessKind ?? null,
    facts: null,
    errorClass: r.disposition === 'errored' ? 'script_error' : null,
    failedStage: null,
    exitCode: ok ? 0 : 1,
  }
  writeFileSync(join(dir, `p${r.seq}.json`), `${JSON.stringify(record, null, 2)}\n`)
}

function writeDb(dataDir: string): string {
  mkdirSync(dataDir, { recursive: true })
  const path = join(dataDir, 'kovo.sqlite')
  const db = new DatabaseSync(path)
  db.exec(`CREATE TABLE runs (id TEXT PRIMARY KEY, status TEXT NOT NULL, spent_usd REAL NOT NULL,
    created_at INTEGER NOT NULL)`)
  db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?)').run(RUN_ID, 'complete', 0, 1)
  db.close()
  return path
}

describe('(2) proveTransitions through the real digest and census processes', () => {
  it('pairs consecutive same-(oracle, mode, opKey) proves and rates fixes / confirms per witness kind', () => {
    const dataDir = join(ROOT, 'runs', 'app-a', 'data')
    const scratchRun = join(dataDir, 'scratch', RUN_ID)
    const op = 'PATCH /notes/{id}'
    for (const r of [
      // w1 on op: obligation -> obligation (same class) -> confirmed; a dry run in between is no attempt.
      { worker: 'w1', seq: 1, opKey: op, disposition: 'rejected', witnessKind: 'obligation' },
      { worker: 'w1', seq: 2, opKey: op, disposition: 'dry_run' },
      {
        worker: 'w1',
        seq: 3,
        opKey: 'GET /other',
        disposition: 'rejected',
        witnessKind: 'obligation',
      },
      { worker: 'w1', seq: 4, opKey: op, disposition: 'rejected', witnessKind: 'obligation' },
      { worker: 'w1', seq: 5, opKey: op, disposition: 'confirmed' },
      // w2 on the same op is its own sequence: errored (no witness) -> contract_slot rejection (fixed, unconfirmed).
      { worker: 'w2', seq: 1, opKey: op, disposition: 'errored' },
      { worker: 'w2', seq: 2, opKey: op, disposition: 'rejected', witnessKind: 'contract_slot' },
      // another mode is another key: no transition.
      { worker: 'w2', seq: 3, opKey: op, mode: 'other_mode', disposition: 'rejected' },
    ] as const satisfies readonly RecordSpec[])
      writeRecord(scratchRun, r)
    const db = writeDb(dataDir)
    const out = join(ROOT, 'digest-out')
    const env = { ...process.env, NODE_TEST_CONTEXT: '' }
    const digest = spawnSync(process.execPath, [DIGEST, '--db', db, '--out-dir', out, '--json'], {
      encoding: 'utf8',
      timeout: 30_000,
      env,
    })
    assert.equal(digest.status, 0, digest.stderr)
    const overview = JSON.parse(readFileSync(join(out, 'overview.json'), 'utf8'))
    const t = overview.runs[0].proveTransitions
    assert.equal(t.status, 'ok')
    assert.deepEqual([t.records, t.unparsed, t.truncated], [8, 0, false])
    assert.deepEqual(
      t.transitions.map((x: Record<string, Record<string, unknown>>) => [
        x.actor,
        x.from!.id,
        x.to!.id,
        x.from!.witnessKind,
        x.fixed,
        x.to!.confirmed,
      ]),
      [
        ['w1', 'p1', 'p4', 'obligation', false, false],
        ['w1', 'p4', 'p5', 'obligation', true, true],
        ['w2', 'p1', 'p2', null, true, false],
      ],
    )
    assert.ok(!JSON.stringify(overview).includes('/notes'), 'opKey path leaked into the digest')

    const censusDir = join(ROOT, 'census')
    const [md, json] = [join(censusDir, 'c.md'), join(censusDir, 'c.json')]
    const census = spawnSync(
      process.execPath,
      [CENSUS, '--runs-dir', out, '--out-md', md, '--out-json', json, '--quiet'],
      { encoding: 'utf8', timeout: 30_000, env: { ...env, HOME: ROOT } },
    )
    assert.equal(census.status, 0, census.stderr)
    const c = JSON.parse(readFileSync(json, 'utf8'))
    assert.equal(c.uniqueOps, undefined)
    assert.equal(c.distinctOutcomeClasses, 0)
    assert.deepEqual(c.proveTransitions, {
      transitions: 3,
      byWitnessKind: [
        {
          witnessKind: 'obligation',
          transitions: 2,
          fixed: 1,
          confirmed: 1,
          fixRate: 0.5,
          confirmRate: 0.5,
        },
        { witnessKind: 'none', transitions: 1, fixed: 1, confirmed: 0, fixRate: 1, confirmRate: 0 },
      ],
    })
    assert.match(
      readFileSync(md, 'utf8'),
      /Prove transitions 3: `obligation` 2 \(fix 50\.0%, confirm 50\.0%\)/,
    )
  })
})

describe('(3) static guard: no hint-scraping regex in the friction digest', () => {
  it('MISMATCH_*_RE, the target-mismatch / grant hint readers and RegExp-over-hint calls are gone', () => {
    const src = readFileSync(
      fileURLToPath(new URL('../scripts/lib/bench-trajectory-friction.mts', import.meta.url)),
      'utf8',
    )
    for (const banned of [
      'MISMATCH_',
      'targetMismatchReasons',
      'tenancyAnchorFactsNote',
      'grantSourceReasons',
      'GRANT_REASON_RE',
      'GRANT_HOP_RE',
    ])
      assert.ok(!src.includes(banned), `${banned} survived in bench-trajectory-friction.mts`)
    assert.doesNotMatch(src, /\.(?:exec|test|match|matchAll|replace|split)\(\s*hint\b/)
    assert.doesNotMatch(src, /\(\s*hint\s*\)\s*\.\s*(?:match|matchAll|replace)\(/)
  })
})
