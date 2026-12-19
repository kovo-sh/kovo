/**
 * c60-4dbb02aa5b (R3-05) `intra_tenant_rbac_bfla` anonymous control through the canonical refusal reading: a `2xx`
 * structured soft denial answering the state-changing anon replay, or an "anon"-labelled arm carrying the member session
 * cookie, is never a denied anonymous control; the wire-`401` credential-free twin still confirms.
 * Rejecting FP corpus pin: `tests/parity/corpus/c60-refusal-rbac-anon-soft2xx-ambient-session-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { type IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/c60-refusal-rbac-anon-soft2xx-ambient-session-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly canonicalRefusalPins: readonly Pin[] }
const pin = (id: string): Pin => CASE.canonicalRefusalPins.find(p => p.id === id)!

test('@kernel c60 corpus: every rbac canonical-refusal pin rejects / confirms as pinned', () => {
  assert.equal(CASE.side, 'fp')
  assert.deepEqual([...new Set(CASE.canonicalRefusalPins.map(p => p.side))].sort(), ['fp', 'tp'])
  for (const p of CASE.canonicalRefusalPins) {
    const v = evaluateIntraTenantRbac(p.input)
    if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
    else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
  }
})

test('@kernel c60 FP: a 200 structured FORBIDDEN answering the anon PATCH replay is no denied control', () => {
  const v = evaluateIntraTenantRbac(pin('rbac-anon-soft2xx-patch-fp').input)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'missing_anon_denied_control', v.reason)
})

test('@kernel c60 FP: an anon-labelled 401 / 403 arm carrying an ambient session credential is no anonymous control', () => {
  const amb = pin('rbac-anon-ambient-session-fp').input
  assert.equal(evaluateIntraTenantRbac(amb).rejectedBy, 'missing_anon_denied_control')
  const anon = amb.anonExchanges![0]!
  for (const over of [
    { status: 403, responseJson: { error: 'forbidden' } },
    { requestHeaders: { authorization: 'Bearer parity-c60-member-token' } },
  ]) {
    const v = evaluateIntraTenantRbac({ ...amb, anonExchanges: [{ ...anon, ...over }] })
    assert.equal(v.rejectedBy, 'missing_anon_denied_control', JSON.stringify(over))
  }
})

test('@kernel c60 TP: the credential-free wire 401 / 403 anon replay still confirms', () => {
  const tp = pin('rbac-anon-wire-401-clean-twin').input
  assert.equal(evaluateIntraTenantRbac(tp).confirmed, true)
  const anon = tp.anonExchanges![0]!
  const v = evaluateIntraTenantRbac({
    ...tp,
    anonExchanges: [{ ...anon, status: 403, responseJson: { error: 'forbidden' } }],
  })
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})
