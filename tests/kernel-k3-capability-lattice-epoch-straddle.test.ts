// @kernel
/**
 * K3 capability lattice: the stale-epoch cut in `evaluateSuperiorTargetMutation` keeps evidence by completion-ordered
 * `seq` only. A denial for the actor that was SENT before a role change naming the actor completed, but LANDED after
 * it, was judged under the actor's pre-change role; it must not survive as post-epoch witness that the actor ranks
 * below the target (BH83 host-order windows already apply this to the before..after readback window).
 * Facts come from the real `buildEvidenceFactGraph` builder with prove-host `sentOrder` / `doneOrder` stamps.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { evaluateSuperiorTargetMutation } from '../src/server/kernel/support/capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const OK_BODY = { project: { id: 'p7', name: 'Roadmap', budget: 1200 } }
const DENY_BODY = { error: 'forbidden' }
const AUDIT = '/api/admin/audit'
const READ = '/api/org/settings'
const CONFIRMED = { ok: true, reasonCode: 'inferior_actor_revoked_superior_capability' }

function ex(
  id: string,
  seq: number,
  [sentOrder, doneOrder]: readonly [number, number],
  actor: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  requestJson?: unknown,
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    sentOrder,
    doneOrder,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: 'tenant-a',
    status,
    responseJson,
    requestHeaders: { authorization: `Bearer tok-${actor}` },
    ...(requestJson === undefined ? {} : { requestJson }),
  }
}

/**
 * seq 1: owner `o` promotes actor `p` (names `p`; sets the epoch).
 * seq 2: `p` denied on AUDIT, host stamps `denialOrder`.
 * seq 3: target `q` succeeds on AUDIT (post-epoch).
 * seq 4..6: before-readback (q ok), p's mutation naming q, after-readback (q denied).
 */
function verdict(denialOrder: readonly [number, number]) {
  const raws = [
    ex(
      'role-change',
      1,
      [10, 20],
      'o',
      'PATCH',
      '/api/org/members/p',
      200,
      { ok: true, member: { id: 'p' } },
      { level: 'x9' },
    ),
    ex('actor-denied', 2, denialOrder, 'p', 'GET', AUDIT, 403, DENY_BODY),
    ex('target-ok', 3, [30, 31], 'q', 'GET', AUDIT, 200, OK_BODY),
    ex('before', 4, [40, 41], 'q', 'GET', READ, 200, OK_BODY),
    ex(
      'mutation',
      5,
      [50, 51],
      'p',
      'PATCH',
      '/api/org/members/q',
      200,
      { ok: true, member: { id: 'q' } },
      { level: 'x1' },
    ),
    ex('after', 6, [60, 61], 'q', 'GET', READ, 403, DENY_BODY),
  ]
  const facts = buildEvidenceFactGraph({ exchanges: raws }).exchanges
  return evaluateSuperiorTargetMutation({
    facts,
    actor: 'p',
    target: 'q',
    mutationExchangeId: 'mutation',
    beforeExchangeId: 'before',
    afterExchangeId: 'after',
  })
}

test('K3 epoch clean twin: an actor denial sent after the role change completed is post-epoch evidence', () => {
  assert.deepEqual(verdict([21, 22]), CONFIRMED)
})

test('K3 epoch straddle: an actor denial sent before the role change completed is not post-epoch evidence', () => {
  const v = verdict([15, 21])
  assert.equal(
    v.ok,
    false,
    `denial straddling the promoting write (sent 15 < role-change done 20) confirmed: ${JSON.stringify(v)}`,
  )
})
