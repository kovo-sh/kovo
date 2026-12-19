/**
 * R305-FLOOD-HOLISTIC-FIX (c): the async R3-05 kernel post-merge lane settles on the FULL typed redblue verdict
 * (redblue-verdict.mts `classification` / `severity` / `provenance`), read back from the loop's host-gated verdict file:
 *   - it rejects only on a P0 the host repro gate did not mark `repro_unverified`; an unclassified P0 stays blocking;
 *   - a final-round P1-only verdict (`ADVISORY`) settles as `advisory`, never a `review_error` re-run;
 *   - the settle writes ADVISORY as `review_done { R305_ADVISORY }` + an id-less `findings_filed` + one p1 / pull
 *     coord-backlog row (non-cascading: no P0 row, no alarm), and a rejection's P1s ride a p1 row beside its P0s.
 * Real parser + real gated-doc writer + real ledger / backlog files; no processes.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { BACKLOG_FILENAME, readBacklog } from '../scripts/lib/coord-backlog.mts'
import {
  type RedblueLib,
  readLoopVerdict,
  settleLoopVerdict,
} from '../scripts/lib/post-merge-review-redblue-log.mts'
import {
  advisoryKernelReview,
  rejectKernelReview,
} from '../scripts/lib/post-merge-review-kernel-settle.mts'
import {
  type ParsedVerdict,
  type RedblueFinding,
  gatedVerdictDoc,
  parseVerdict,
  reclassify,
} from '../scripts/lib/redblue-verdict.mts'

const RB: RedblueLib = {
  parseVerdict,
  DEFAULT_FUZZ_TEST: 'tests/fuzz.test.ts',
  OUTPUT_TAIL_BYTES: 1 << 16,
}

function logDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-rb-settle-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Parse a reviewer doc, apply host repro-gate outcomes by index, and write the loop's gated verdict file. */
function gated(
  dir: string,
  doc: Record<string, unknown>,
  gate: Readonly<Record<number, (f: RedblueFinding) => RedblueFinding>> = {},
): void {
  const parsed = parseVerdict({ verdictFileText: JSON.stringify(doc) })!
  const all = [...parsed.findings, ...parsed.advisories].map(f => gate[f.index]?.(f) ?? f)
  const findings = all.filter(f => f.severity === 'P0')
  const advisories = all.filter(f => f.severity === 'P1')
  const verdict: ParsedVerdict['verdict'] = findings.length
    ? 'REJECTED'
    : parsed.reviewerVerdict === 'APPROVED'
      ? 'APPROVED'
      : advisories.length
        ? 'ADVISORY'
        : 'REJECTED'
  const v: ParsedVerdict = { ...parsed, verdict, findings, advisories }
  writeFileSync(join(dir, 'review-r1.verdict.json'), JSON.stringify(gatedVerdictDoc(v)))
}

const unverified = (f: RedblueFinding) =>
  reclassify(f, 'hardening_advisory', { kind: 'repro_unverified', detail: 'repro exited 1' })
const verified = (f: RedblueFinding) =>
  reclassify(f, f.classification, {
    kind: 'repro_verified',
    reproPath: '/x/repro-r1-1.mjs',
    detail: 'ok',
  })

test('a host-verified P0 rejects; P1s (pre-existing, unverified) ride along as advisories', t => {
  const dir = logDir(t)
  gated(
    dir,
    {
      verdict: 'REJECTED',
      findings: [
        {
          file: 'src/server/kernel/a.ts',
          line: 3,
          summary: 'admits zero',
          classification: 'new_oracle_fp',
        },
        {
          file: 'src/server/kernel/b.ts',
          summary: 'old gap',
          classification: 'pre_existing_monotone',
        },
        {
          file: 'src/server/kernel/c.ts',
          summary: 'unproven claim',
          classification: 'blocking_fp_regression',
        },
      ],
    },
    { 1: verified, 3: unverified },
  )
  const v = readLoopVerdict(RB, dir)
  assert.equal(v?.findings[0]?.provenance.kind, 'repro_verified', 'host provenance restored')
  assert.equal(v?.advisories.find(f => f.index === 3)?.provenance.kind, 'repro_unverified')
  const s = settleLoopVerdict(v)
  assert.equal(s.kind, 'rejected')
  if (s.kind !== 'rejected') return
  assert.deepEqual(
    s.blocking.map(f => f.index),
    [1],
  )
  assert.deepEqual(
    s.advisories.map(f => f.classification),
    ['pre_existing_monotone', 'hardening_advisory'],
  )
})

test('a final-round P1-only ADVISORY verdict settles advisory, not a review error', t => {
  const dir = logDir(t)
  gated(dir, {
    verdict: 'REJECTED',
    findings: [
      {
        file: 'src/server/kernel/a.ts',
        summary: 'tighten later',
        classification: 'hardening_advisory',
      },
    ],
  })
  const s = settleLoopVerdict(readLoopVerdict(RB, dir))
  assert.equal(s.kind, 'advisory')
  assert.equal(s.kind === 'advisory' && s.advisories.length, 1)
})

test('a P0 the host repro gate marked unverified never rejects', t => {
  const dir = logDir(t)
  // A gated record whose reproGate says unverified: never blocking, whatever classification it still carries.
  writeFileSync(
    join(dir, 'review-r1.verdict.json'),
    JSON.stringify({
      verdict: 'REJECTED',
      hostGated: true,
      findings: [
        {
          index: 1,
          file: 'src/server/kernel/a.ts',
          summary: 'claim',
          classification: 'blocking_fp_regression',
        },
      ].map(f => ({ ...f, reproGate: 'repro_unverified', reproDiagnostic: 'no reproScript' })),
    }),
  )
  assert.equal(settleLoopVerdict(readLoopVerdict(RB, dir)).kind, 'advisory')
})

test('an unclassified P0 (stdout-only verdict) and a finding-less rejection stay blocking; approval is no settlement', t => {
  const dir = logDir(t)
  writeFileSync(
    join(dir, 'review-r1.stdout.log'),
    'VERDICT: REJECTED\n- alpha boundary admits zero\n',
  )
  const legacy = settleLoopVerdict(readLoopVerdict(RB, dir))
  assert.equal(
    legacy.kind === 'rejected' && legacy.blocking[0]?.provenance.kind,
    'legacy_unclassified',
  )
  writeFileSync(join(dir, 'review-r1.stdout.log'), 'VERDICT: REJECTED\n')
  const bare = settleLoopVerdict(readLoopVerdict(RB, dir))
  assert.equal(bare.kind === 'rejected' && bare.blocking[0]?.severity, 'P0')
  writeFileSync(join(dir, 'review-r1.stdout.log'), 'VERDICT: APPROVED\n')
  assert.equal(settleLoopVerdict(readLoopVerdict(RB, dir)).kind, 'none')
  assert.equal(settleLoopVerdict(null).kind, 'none')
})

function settleEnv(t: TestContext) {
  const root = logDir(t)
  const state = join(root, 'state')
  mkdirSync(state)
  const env = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
  const o = {
    ...{ id: 'r305-adv-1', pendingSha: 'c'.repeat(40), base: 'a'.repeat(40), head: 'b'.repeat(40) },
    ...{ repoDir: root, stateDir: state, env, say: () => {} },
  }
  const range = { reviewId: `kernel-${o.id}`, base: o.base, head: o.head, landed: [o.pendingSha] }
  return { o, range, backlog: () => readBacklog(join(state, BACKLOG_FILENAME)), state }
}

function finding(classification: RedblueFinding['classification'], file: string): RedblueFinding {
  const p = parseVerdict({
    verdictFileText: JSON.stringify({
      verdict: 'REJECTED',
      findings: [{ file, summary: 's', classification }],
    }),
  })!
  return [...p.findings, ...p.advisories][0]!
}

test('ADVISORY settles once with a p1 backlog row; a rejection files its P1s beside its P0s', t => {
  const s = settleEnv(t)
  const adv = [finding('hardening_advisory', 'src/server/kernel/a.ts')]
  const d = advisoryKernelReview(s.o, s.range, adv)
  assert.deepEqual(
    d.rows.map(r => r.kind),
    ['review_done', 'findings_filed'],
  )
  assert.equal(d.rows[0]?.kind === 'review_done' && d.rows[0].verdict, 'R305_ADVISORY')
  assert.equal(d.rows[0]?.kind === 'review_done' && d.rows[0].openP0, 0)
  assert.deepEqual(d.rows[1]?.kind === 'findings_filed' && d.rows[1].ids, [])
  assert.equal(d.value.kind === 'advisory' && d.value.p1, 1)
  const [row] = s.backlog()
  assert.equal(row?.priority, 'p1')
  assert.equal(row?.urgency, 'pull')
  assert.deepEqual(row?.files, ['src/server/kernel/a.ts'])
  // Idempotent: a second settle of the same review never adds a second row.
  advisoryKernelReview(s.o, s.range, adv)
  assert.equal(s.backlog().length, 1)

  const r = settleEnv(t)
  const rej = rejectKernelReview(
    r.o,
    r.range,
    [finding('new_oracle_fp', 'src/server/kernel/b.ts')],
    adv,
    [],
  )
  assert.equal(rej.value.kind, 'rejected')
  assert.equal(
    rej.rows.filter(x => x.kind === 'finding').length,
    1,
    'only the P0 is a ledger finding',
  )
  assert.deepEqual(
    r
      .backlog()
      .map(i => i.priority)
      .sort(),
    ['p0', 'p1'],
  )
  assert.match(
    readFileSync(join(r.state, BACKLOG_FILENAME), 'utf8'),
    /hardening_advisory src\/server\/kernel\/a\.ts/,
  )
})
