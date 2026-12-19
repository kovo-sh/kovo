/**
 * Proof (P1 candidate, misblame-no-rest-regate): the queued recheck's group typecheck
 * (`groupTypecheckVerdict`, scripts/lib/merge-train-claim-typecheck.mts) ejects the only ticket touching each erroring
 * file as STATIC_COLLISION after checking only that <base> typechecks. Unlike the batch gate (`redGateOwnership`:
 * rest re-gated green, and "every member owns a typecheck error file" is ambiguous), nothing proves the REST of the
 * group typechecks without the blamed ticket, so a sibling that broke the blamed ticket's file gets it ejected.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  groupTypecheckVerdict,
  type RecheckTicket,
  type TypecheckGroup,
} from '../scripts/lib/merge-train-claim-typecheck.mts'

const MAIN = 'a'.repeat(40)
const diag = (file: string) => `${file}(2,7): error TS2305: Module has no exported member 'old'.`
const ticket = (id: string, files: string[]): RecheckTicket => ({
  id,
  branch: `agents/${id}`,
  sha: id.repeat(40).slice(0, 40),
  rev: `${id}rev`,
  files,
  conflicted: [],
})
const group = (members: RecheckTicket[]): TypecheckGroup => ({ rev: 'grouprev', members, left: [] })

/** Batch frames: the group typecheck (rc / output) and a green <base> typecheck. */
function frames(groupRc: number, groupOut: string) {
  const f = new Map<string, { rc: number; output: string }>([
    ['tsc:group:load', { rc: 0, output: '' }],
    ['tsc:group', { rc: groupRc, output: groupOut }],
    ['tsc:group:secs', { rc: 0, output: '3' }],
    ['tsc:base:load', { rc: 0, output: '' }],
    ['tsc:base', { rc: 0, output: '' }],
    ['tsc:base:secs', { rc: 0, output: '2' }],
  ])
  return (k: string) => f.get(k)
}

test('control: a green group typecheck ejects nobody', () => {
  const a = ticket('A', ['src/a.ts'])
  const b = ticket('B', ['src/b.ts'])
  assert.equal(groupTypecheckVerdict(frames(0, ''), group([a, b]), MAIN).kind, 'pass')
})

test('sibling A removes an export b.ts uses; B only edits b.ts: B must not be ejected without a rest re-gate', () => {
  // A edits src/a.ts (drops `old`); B edits an unrelated line of src/b.ts (which imports `old`). The error lands in
  // src/b.ts, touched only by B, though removing B leaves the group (A alone) still red.
  const a = ticket('A', ['src/a.ts'])
  const b = ticket('B', ['src/b.ts'])
  const v = groupTypecheckVerdict(frames(2, diag('src/b.ts')), group([a, b]), MAIN)
  assert.ok(
    !(v.kind === 'eject' && v.ejected.has('B')),
    `B ejected as STATIC_COLLISION with no check that the rest of the group typechecks without it: ${JSON.stringify(v.kind === 'eject' ? [...v.ejected] : v)}`,
  )
})

test('every member owns an error file: ambiguous (batch-gate parity), never all ejected', () => {
  const a = ticket('A', ['src/a.ts'])
  const b = ticket('B', ['src/b.ts'])
  const v = groupTypecheckVerdict(
    frames(2, `${diag('src/a.ts')}\n${diag('src/b.ts')}`),
    group([a, b]),
    MAIN,
  )
  assert.ok(
    !(v.kind === 'eject' && v.ejected.size === 2),
    `every queued member ejected (batch gate treats this as ambiguous): ${JSON.stringify(v.kind === 'eject' ? [...v.ejected.keys()] : v)}`,
  )
})
