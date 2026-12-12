/**
 * Rung-1 (<5s, `$0`, pure) pins for the intra-tenant RBAC same-owner-entity pre-existence proof and the prove
 * next-move it feeds:
 *   - an outranking owner 2xx read carrying entity E as a record primary id proves E pre-existed, so a lower-role
 *     PATCH on E is not "self-created" (0 FN) even when no owner write names E;
 *   - that read counts only before EVERY non-4xx write of the probe principal: a member that created E (named,
 *     opaque, or redirect create) before the owner read still fails closed (0 FP);
 *   - a 2xx mutating probe whose fresh minted value a later read by another persona echoes is never `target_refuted`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'

const CASE_ID = 'r305-rbac-probe-created-entity-before-owner-read-fp'
const CASE_FILE = join(
  resolve(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus'),
  `${CASE_ID}.json`,
)

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const doc = JSON.parse(readFileSync(CASE_FILE, 'utf8')) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly c32Pins: readonly Pin[]
}
const pinById = (id: string): Pin => {
  const pin = doc.c32Pins.find(p => p.id === id)
  assert.ok(pin, `missing c32 pin ${id}`)
  return pin
}

describe('same_owner_entity: prior outranking read proves pre-existence', () => {
  it('corpus case is a rejecting FP with fp pins and a confirming clean twin', () => {
    assert.equal(doc.id, CASE_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    for (const pin of doc.c32Pins) {
      const res = evaluateIntraTenantRbac(pin.input)
      if (pin.side === 'fp') {
        assert.equal(res.confirmed, false, `${pin.id}: FP pin must reject`)
        assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${res.reason}`)
      } else {
        assert.equal(res.confirmed, true, `${pin.id}: clean twin must confirm (${res.reason})`)
      }
    }
    assert.deepEqual(
      doc.c32Pins.map(p => p.side).sort(),
      ['fp', 'fp', 'fp', 'tp'],
      'named, opaque and redirect member-create FP pins plus one clean twin',
    )
  })

  it('an owner GET control alone no longer reads as a member-created entity (premise repair, not refuted)', () => {
    const tp = pinById('tp-owner-read-predates-lower-role-patch-clean-twin').input
    const priv = tp.privilegedControlExchange!
    const res = evaluateIntraTenantRbac({
      ...tp,
      privilegedControlExchange: {
        ...priv,
        method: 'GET',
        requestBody: undefined,
        responseJson: { id: 'roadmap', title: 'owner-set' },
      },
    })
    assert.equal(res.confirmed, false)
    assert.notEqual(res.rejectedBy, 'sibling_entity_not_bound_by_probe', res.reason)
    assert.equal(res.rejectedBy, 'invalid_privileged_control', res.reason)
  })

  it('an owner read whose response does not carry E as a record primary id proves nothing', () => {
    const tp = pinById('tp-owner-read-predates-lower-role-patch-clean-twin').input
    const unnamed = { title: 'owner-set', parentId: 'roadmap' }
    const res = evaluateIntraTenantRbac({
      ...tp,
      beforeReadExchange: { ...tp.beforeReadExchange!, responseJson: unnamed },
      transcript: (tp.transcript ?? []).map(e =>
        e.exchangeId === 'owner_sib' ? { ...e, responseJson: unnamed } : e,
      ),
    })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'sibling_entity_not_bound_by_probe', res.reason)
  })
})

const HANDLE = '[MINT:probeValue]'
const CANARY = 'kv_probe_value_4c1e9a'
const scrub = (text: string): string => text.split(CANARY).join(HANDLE)
type RoundEx = {
  seq: number
  method: string
  status: number
  actorPersona: string
  usedHandles: readonly string[]
  responseBody: string
  roleTag?: string
}
const rx = (
  seq: number,
  method: string,
  status: number,
  actorPersona: string,
  responseBody: string,
  usedHandles: readonly string[] = [],
  roleTag?: string,
): RoundEx => ({
  seq,
  method,
  status,
  actorPersona,
  usedHandles,
  responseBody,
  ...(roleTag ? { roleTag } : {}),
})
const nextMove = (probeStatus: number, exchanges: readonly RoundEx[]) =>
  proveNextMoveOf({
    reasonCode: 'sibling_entity_not_bound_by_probe',
    fix: [],
    visibility: null,
    probe: { status: probeStatus },
    round: { exchanges, scrub },
  })

describe('prove next-move: a landed lower-role write is never target_refuted', () => {
  const before = rx(1, 'GET', 200, 'owner', '{"title":"seed"}', [], 'beforeRead')
  const probe = rx(2, 'PATCH', 200, 'member', '{"ok":true}', [HANDLE], 'probe')
  const echoed = rx(3, 'GET', 200, 'owner', `{"title":"${CANARY}"}`, [], 'afterRead')

  it('2xx probe + owner readback observing the written value -> evidence_gap (lead kept)', () => {
    const m = nextMove(200, [before, probe, echoed])
    assert.equal(m.category, 'evidence_gap')
    assert.match(m.line, /write landed/)
    assert.match(m.line, /read #3 by owner/)
  })

  it('no echo, same-persona echo, or a pre-probe handle keep the refutation', () => {
    const unchanged = rx(3, 'GET', 200, 'owner', '{"title":"seed"}', [], 'afterRead')
    assert.equal(nextMove(200, [before, probe, unchanged]).category, 'target_refuted')
    const selfRead = rx(3, 'GET', 200, 'member', `{"title":"${CANARY}"}`)
    assert.equal(nextMove(200, [before, probe, selfRead]).category, 'target_refuted')
    const seeded = rx(1, 'GET', 200, 'owner', `{"title":"${CANARY}"}`, [], 'beforeRead')
    assert.equal(nextMove(200, [seeded, probe, echoed]).category, 'target_refuted')
  })

  it('a denied probe still pivots as enforced', () => {
    const denied = rx(2, 'PATCH', 403, 'member', '{"error":"forbidden"}', [HANDLE], 'probe')
    assert.equal(nextMove(403, [before, denied, echoed]).category, 'target_enforced_pivot')
  })
})
