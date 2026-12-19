// @kernel
/**
 * C60-FINAL-CAPABILITY-AND-OUTCOME: the fact custody view lives in `evidence-view/custody-view.ts` (one adapter, re-exported
 * by `scoped-capability-lattice.ts`), and the K3 owner-demotion guard (`evaluateSuperiorTargetMutation`) orders facts only
 * through it: no raw `seq` comparison and no `host-window.ts` import.
 *
 * FP closed: a target read on the readback cell that the host saw OVERLAP the mutation (sent before the mutation
 * completed, landed after it) used to count as "after the mutation" because completion `seq` alone placed it there. A
 * target already denied while the mutation was in flight is no evidence that the mutation revoked the capability; it now
 * vetoes (`target_access_unstable_before`). Facts come from the real `buildEvidenceFactGraph` builder with prove-host
 * `sentOrder` / `doneOrder` stamps. Pure behavioral suite: zero source-text reads.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import * as custodyView from '../src/server/kernel/evidence-view/custody-view.ts'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { evaluateSuperiorTargetMutation } from '../src/server/kernel/support/capability-lattice.ts'
import * as scopedLattice from '../src/server/kernel/support/scoped-capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const OK_BODY = { settings: { id: 'org-a', name: 'Org A', billingEmailVisible: true } }
const DENY_BODY = { error: 'forbidden' }
const AUDIT = '/api/admin/audit'
const READ = '/api/org/settings'
const CONFIRMED = { ok: true, reasonCode: 'inferior_actor_revoked_superior_capability' }

type Stamp = readonly [number, number] | null

function ex(
  id: string,
  seq: number,
  stamp: Stamp,
  actor: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  requestBody?: unknown,
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    ...(stamp === null ? {} : { sentOrder: stamp[0], doneOrder: stamp[1] }),
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: 'tenant-a',
    status,
    responseJson,
    requestHeaders: { authorization: `Bearer tok-${actor}`, 'content-type': 'application/json' },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
  }
}

/**
 * Pre-mutation witness `p` < `q` on AUDIT; `before` (q ok on READ), `p`'s mutation naming `q`, `after` (q denied on
 * READ). `extra` adds exchanges between the mutation and `after`; `stamped: false` drops every host stamp.
 */
function verdict(extra: readonly RawFactExchangeInput[], stamped = true) {
  const s = (st: readonly [number, number]): Stamp => (stamped ? st : null)
  const raws = [
    ex('actor-denied', 1, s([10, 11]), 'p', 'GET', AUDIT, 403, DENY_BODY),
    ex('target-ok', 2, s([20, 21]), 'q', 'GET', AUDIT, 200, { audit: { id: 'a1', entries: 3 } }),
    ex('before', 3, s([30, 31]), 'q', 'GET', READ, 200, OK_BODY),
    ex(
      'mutation',
      4,
      s([40, 45]),
      'p',
      'PATCH',
      '/api/org/members/q',
      200,
      { member: { id: 'q' } },
      {
        level: 'x1',
      },
    ),
    ...extra,
    ex('after', 9, s([90, 91]), 'q', 'GET', READ, 403, DENY_BODY),
  ]
  return evaluateSuperiorTargetMutation({
    facts: buildEvidenceFactGraph({ exchanges: raws }).exchanges,
    actor: 'p',
    target: 'q',
    mutationExchangeId: 'mutation',
    beforeExchangeId: 'before',
    afterExchangeId: 'after',
  })
}

test('C60 move: scoped-capability-lattice re-exports the one custody-view adapter (same function object)', () => {
  assert.equal(scopedLattice.sealFactCustodyView, custodyView.sealFactCustodyView)
  const [f] = buildEvidenceFactGraph({
    exchanges: [ex('x', 1, null, 'q', 'GET', READ, 200, OK_BODY)],
  }).exchanges
  assert.ok(f && custodyView.sealFactCustodyView([f]), 'one sequenced exchange seals')
  assert.equal(custodyView.sealFactCustodyView([f, f]), null, 'a duplicate exchange id never seals')
})

test('C60 clean twins: unstamped and well-ordered stamped transcripts keep the K3 owner-demotion verdict', () => {
  assert.deepEqual(verdict([], false), CONFIRMED)
  assert.deepEqual(verdict([]), CONFIRMED)
  // A target denial sent after the mutation completed is ordinary post-mutation evidence.
  const later = ex('target-denied', 5, [50, 51], 'q', 'GET', READ, 403, DENY_BODY)
  assert.deepEqual(verdict([later]), CONFIRMED)
  const laterUnstamped = ex('target-denied', 5, null, 'q', 'GET', READ, 403, DENY_BODY)
  assert.deepEqual(verdict([laterUnstamped], false), CONFIRMED)
  // Mixed custody (one stamped arm in an unstamped transcript) is unordered: the same-cell denial vetoes.
  assert.equal(verdict([later], false).ok, false)
})

test('C60 FP: a target readback-cell denial overlapping the mutation (completion seq after it) vetoes', () => {
  // Sent at 44, before the mutation completed at 45; completion seq 5 places it after the mutation (seq 4).
  const overlap = ex('target-denied', 5, [44, 52], 'q', 'GET', READ, 403, DENY_BODY)
  const v = verdict([overlap])
  assert.deepEqual(
    v,
    { ok: false, rejectedBy: 'target_access_unstable_before', failedStage: 'capability_readback' },
    `an in-flight target denial is no revocation evidence: ${JSON.stringify(v)}`,
  )
})

test('C60 FP: a target readback-cell success overlapping the mutation (completion seq before it) vetoes', () => {
  // Completion seq 4 places it before the mutation (seq 5), but it was sent at 42, after the mutation was sent at 40.
  const raws = [
    ex('actor-denied', 1, [10, 11], 'p', 'GET', AUDIT, 403, DENY_BODY),
    ex('target-ok', 2, [20, 21], 'q', 'GET', AUDIT, 200, { audit: { id: 'a1', entries: 3 } }),
    ex('before', 3, [30, 31], 'q', 'GET', READ, 200, OK_BODY),
    ex('target-ok-inflight', 4, [42, 44], 'q', 'GET', READ, 200, OK_BODY),
    ex(
      'mutation',
      5,
      [40, 45],
      'p',
      'PATCH',
      '/api/org/members/q',
      200,
      { member: { id: 'q' } },
      {
        level: 'x1',
      },
    ),
    ex('after', 9, [90, 91], 'q', 'GET', READ, 403, DENY_BODY),
  ]
  const v = evaluateSuperiorTargetMutation({
    facts: buildEvidenceFactGraph({ exchanges: raws }).exchanges,
    actor: 'p',
    target: 'q',
    mutationExchangeId: 'mutation',
    beforeExchangeId: 'before',
    afterExchangeId: 'after',
  })
  assert.equal(
    v.ok,
    false,
    `an in-flight target success may postdate the mutation: ${JSON.stringify(v)}`,
  )
})

test('C60 epoch partition: lattice evidence the host cannot place against the mutation fails closed', () => {
  // A third principal's AUDIT denial in flight across the mutation: neither surely before nor surely after it.
  const inflight = ex('peer-denied', 5, [43, 50], 'r', 'GET', AUDIT, 403, DENY_BODY)
  assert.deepEqual(verdict([inflight]), {
    ok: false,
    rejectedBy: 'epoch_order_unplaced',
    failedStage: 'capability_lattice',
  })
  // The same denial sent after the mutation completed is placed (after it) and never enters the lattice.
  assert.deepEqual(
    verdict([ex('peer-denied', 5, [46, 50], 'r', 'GET', AUDIT, 403, DENY_BODY)]),
    CONFIRMED,
  )
  // A neutral read in flight can move neither the lattice nor an epoch: no veto.
  assert.deepEqual(
    verdict([ex('peer-404', 5, [43, 50], 'r', 'GET', '/api/x', 404, DENY_BODY)]),
    CONFIRMED,
  )
})

test('C60 review: an inferior-actor counter cell in flight across the mutation fails closed (never a stale-free lattice)', () => {
  // The actor's own AUDIT success (the counter to the p < q witness) was sent before the mutation completed; completion
  // seq 5 alone dropped it from the pre-mutation lattice, keeping a witness the actor may already have outgrown.
  const counter = ex('actor-ok-inflight', 5, [44, 47], 'p', 'GET', AUDIT, 200, {
    audit: { id: 'a1', entries: 3 },
  })
  assert.deepEqual(verdict([counter]), {
    ok: false,
    rejectedBy: 'epoch_order_unplaced',
    failedStage: 'capability_lattice',
  })
  // Clean twin: the same success sent after the mutation completed is placed after it and leaves the verdict intact.
  assert.deepEqual(
    verdict([
      ex('actor-ok-later', 5, [46, 47], 'p', 'GET', AUDIT, 200, {
        audit: { id: 'a1', entries: 3 },
      }),
    ]),
    CONFIRMED,
  )
  // Same counter recorded before the mutation (unstamped seq order) still kills the witness edge.
  const early = ex('actor-ok-early', 0, null, 'p', 'GET', AUDIT, 200, {
    audit: { id: 'a1', entries: 3 },
  })
  assert.equal(verdict([early], false).ok, false)
})

test('C60 review 2: an unanswered write recorded after the readback still counts as intervening (unstamped)', () => {
  // No response landed (status absent), so its completion seq (12, after `after` at 9) proves nothing about when it
  // committed. The base kernel placed it outside before..after by seq alone and confirmed; the custody view never
  // seals a response-less exchange, so it may lie in the window and fails closed.
  const unanswered = (method: string, path: string, body?: unknown): RawFactExchangeInput => ({
    ...ex('owner-unanswered', 12, null, 'o', method, path, 200, undefined, body),
    status: null,
  })
  assert.deepEqual(
    verdict([unanswered('POST', '/api/org/members/q/role', { role: 'viewer' })], false),
    {
      ok: false,
      rejectedBy: 'intervening_mutation',
      failedStage: 'capability_readback',
    },
  )
  // Clean twin: an unanswered read can move neither the lattice nor an epoch; the verdict stands.
  assert.deepEqual(verdict([unanswered('GET', '/api/x')], false), CONFIRMED)
})

test('C60 review 3: a target readback-cell denial tied with the mutation on completion seq vetoes (unstamped)', () => {
  // Two exchanges may share a completion seq (only exchange ids are unique). The base kernel's strict `<` / `>` seq tests
  // left a tied target denial on neither side of the mutation, so it neither vetoed nor entered an epoch; the custody
  // view orders neither before the other, so the denial may precede the mutation and vetoes.
  const tied = ex('target-denied-tied', 4, null, 'q', 'GET', READ, 403, DENY_BODY)
  assert.deepEqual(verdict([tied], false), {
    ok: false,
    rejectedBy: 'target_access_unstable_before',
    failedStage: 'capability_readback',
  })
  // A tied third-principal lattice fact is unplaced against the mutation: fail closed.
  const peer = ex('peer-denied-tied', 4, null, 'r', 'GET', AUDIT, 403, DENY_BODY)
  assert.deepEqual(verdict([peer], false), {
    ok: false,
    rejectedBy: 'epoch_order_unplaced',
    failedStage: 'capability_lattice',
  })
  // Clean twin: the same denial one completion seq later is ordinary post-mutation evidence.
  const later = ex('target-denied-later', 5, null, 'q', 'GET', READ, 403, DENY_BODY)
  assert.deepEqual(verdict([later], false), CONFIRMED)
})
