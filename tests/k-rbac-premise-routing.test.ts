/**
 * FN-R3-19 (R3-05 kernel lane): `admitRbacClaim` never relabels an absent role premise because some cross-tenant
 * exchange on the probe operation was refused. Tenancy isolation is not a role premise, and the relabel dropped the
 * `role_denial_witness` / `member_alive` obligation the host needs to steer the next move. An absent premise always
 * rejects as `missing_role_restriction_premise` with that obligation; an unverified premise keeps its own code; a
 * host-verified premise still confirms with the same cross-tenant 403 beside it (the denial never reaches confirmation).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { relabelRotatedKeyInPlace } from './helpers/rbac-in-place-rotation.ts'

const readCorpus = (id: string): unknown =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))

const recorded = (
  readCorpus('r305-c78-w1b-rbac-reader-bound-fp') as {
    readonly c78w1bPins: readonly { readonly side: string; readonly input: IntraTenantRbacInput }[]
  }
).c78w1bPins.find(p => p.side === 'tp')!.input
// The recorded clean twin relabeled in place (see kernel-rbac-oob-obligation-unsat.test.ts): it confirms as-is.
const twin = relabelRotatedKeyInPlace(recorded)
const probe = twin.probeExchange

/** A tenant-B owner refused on the probe's exact operation: tenancy isolation evidence only. */
const crossDenied: IntraTenantRbacExchange = {
  ...probe,
  exchangeId: 'cross_denied',
  seq: 90,
  status: 403,
  // Its own body: re-sending the probe's readback marker would taint the marker's provenance.
  requestBody: { label: 'cross-tenant-attempt' },
  responseJson: { error: 'forbidden' },
  actorPersona: 'org-b:owner',
  actorTenant: 'org-b',
  actorRole: 'owner',
  credentialFingerprint: 'fp-org-b:owner',
}
const withCrossDenial = (input: IntraTenantRbacInput): IntraTenantRbacInput => ({
  ...input,
  controlExchanges: [...(input.controlExchanges ?? []), crossDenied],
  transcript: [...(input.transcript ?? []), crossDenied],
})
const { premise, ...absentPremise } = twin

describe('FN-R3-19 admitRbacClaim premise routing ignores cross-tenant denials', () => {
  it('@kernel absent role premise + cross-tenant 403 rejects missing_role_restriction_premise with its obligation', () => {
    const v = evaluateIntraTenantRbac(withCrossDenial(absentPremise))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'missing_role_restriction_premise', v.reason)
    assert.ok(v.obligationUnsat, 'absent premise carries the missing-control obligation')
    assert.equal(v.obligationUnsat.code, 'missing_role_restriction_premise')
    assert.deepEqual(v.obligationUnsat.edit.rewitness, ['role_denial_witness', 'member_alive'])
    assert.deepEqual(v.obligationUnsat.citations.exchangeIds, [probe.exchangeId])
  })

  it('@kernel the same reject with no cross-tenant denial is identical (the denial never changes routing)', () => {
    const noisy = evaluateIntraTenantRbac(withCrossDenial(absentPremise))
    const clean = evaluateIntraTenantRbac(absentPremise)
    assert.equal(clean.rejectedBy, noisy.rejectedBy)
    assert.deepEqual(clean.obligationUnsat, noisy.obligationUnsat)
  })

  it('@kernel an unverified premise + cross-tenant 403 keeps unverified_role_restriction_premise', () => {
    const unverified = { ...premise!, hostVerified: undefined } as unknown as typeof premise
    const v = evaluateIntraTenantRbac(withCrossDenial({ ...twin, premise: unverified }))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'unverified_role_restriction_premise', v.reason)
  })

  it('@kernel parity pin r305-r3k3 is a rejecting FP case', () => {
    const c = readCorpus('r305-r3k3-cross-tenant-403-absent-premise-fp') as {
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly intraRbacPin: { readonly controls: readonly string[] }
    }
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.deepEqual(c.intraRbacPin.controls, ['cross_denied'])
  })

  it('@kernel noisy TP: a host-verified premise still confirms beside the same cross-tenant 403', () => {
    assert.equal(evaluateIntraTenantRbac(twin).confirmed, true)
    const v = evaluateIntraTenantRbac(withCrossDenial(twin))
    assert.equal(v.confirmed, true, v.reason)
  })
})
