/**
 * The pre-enqueue verdict ledger (scripts/lib/pre-enqueue-deferral.mts) keeps one row per branch + head. A torn row
 * never blocks another key, is logged + ledgered exactly once, and never turns its own key's FAIL into a pass: that
 * key re-checks as `unverified` (gates solo). Clean twin: a readable FAIL row still refuses its head.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  deferredResult,
  preEnqueueStanding,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { DISPATCH_REJECTIONS_FILE } from '../scripts/lib/dispatch-rejection-ledger.mts'

const sha = (c: string) => c.repeat(40)
const FAILED: PreEnqueueResult = {
  ok: false,
  reason: 'tsc',
  detail: 'error TS1',
  failedFiles: [],
  firstError: 'error TS1',
  elapsedMs: 1,
  selected: 1,
  deferredBuild: 0,
  selection: 'graph',
}

function stateDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-verdict-ledger-torn-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('a torn row is skipped for its own key only, logged once, and never admits as a pass', t => {
  const dir = stateDir(t)
  recordPreEnqueueVerdict(dir, { branch: 'agents/torn', sha: sha('a'), result: FAILED })
  recordPreEnqueueVerdict(dir, { branch: 'agents/red', sha: sha('b'), result: FAILED })
  const rows = join(dir, 'pre-enqueue-verdicts')
  const torn = readdirSync(rows).find(f => f.startsWith('agents%2Ftorn@'))
  assert.ok(torn, 'one row file per branch + head')
  writeFileSync(join(rows, torn), '{"at":"2026-12-18T00:00:00.000Z","branch":"agents/to')

  const first = preEnqueueStanding(dir, 'agents/torn', sha('a'))
  assert.equal(first.kind, 'admitted')
  assert.equal(
    first.kind === 'admitted' ? first.fact.kind : null,
    'unverified',
    'the key re-checks solo',
  )
  const again = preEnqueueStanding(dir, 'agents/torn', sha('a'))
  assert.deepEqual(again, first, 'the replacement row reads back the same fact')
  const ledger = readFileSync(join(dir, DISPATCH_REJECTIONS_FILE), 'utf8').trim().split('\n')
  assert.equal(ledger.length, 1, 'ledgered exactly once')
  assert.equal(JSON.parse(ledger[0]!).kind, 'PRE_ENQUEUE_VERDICT_UNREADABLE')

  // Clean twin: the readable FAIL row of another key still refuses its head.
  assert.equal(preEnqueueStanding(dir, 'agents/red', sha('b')).kind, 'refused')
})

test('a row that cannot be read never erases its FAIL and never admits the head', t => {
  if (process.getuid?.() === 0) return t.skip('root reads a mode-000 file: no read error to inject')
  const dir = stateDir(t)
  const head = { branch: 'agents/eacces', sha: sha('c') }
  recordPreEnqueueVerdict(dir, { ...head, result: FAILED })
  const rows = join(dir, 'pre-enqueue-verdicts')
  const file = join(
    rows,
    readdirSync(rows).find(f => f.startsWith('agents%2Feacces@'))!,
  )
  const before = readFileSync(file, 'utf8')
  chmodSync(file, 0o000) // EACCES on read (the dir stays writable: a blind rename would replace the row)

  const standing = preEnqueueStanding(dir, head.branch, head.sha)
  assert.equal(standing.kind, 'refused', 'a read error is no fact: the head is not admitted')
  assert.match(
    standing.kind === 'refused' ? standing.line : '',
    /^ENQUEUE_REFUSED_PRE_ENQUEUE_UNREADABLE branch=agents\/eacces .*error=.*EACCES/,
  )
  // An inconclusive re-check during the read error never overwrites the unknown (FAIL) row blind either.
  recordPreEnqueueVerdict(dir, { ...head, result: deferredResult('timeout', 'check timed out', 1) })

  chmodSync(file, 0o644)
  assert.equal(readFileSync(file, 'utf8'), before, 'the ledger row is untouched')
  assert.ok(!existsSync(join(dir, DISPATCH_REJECTIONS_FILE)), 'not ledgered as a torn row')
  const after = preEnqueueStanding(dir, head.branch, head.sha)
  assert.match(after.kind === 'refused' ? after.line : '', /^ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL /)
})
