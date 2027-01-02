// @kernel
/**
 * KERNEL-AUDIT W1-C1 (<5s, $0): rejecting pins for retired `authority_twin_mass_assign` premise kinds, each beside a
 * confirming twin on the same arms under a closed request schema.
 *   - FP-04: a cited source line that names a self-editable field (`name: string`) is no restriction premise.
 *   - FP-10: another tenant's id stored in the writer's own free-text field crosses no boundary.
 *   - DEL-07b: a denied-then-granted capability bracket (`capability_unlock`) is no restriction premise.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateAuthorityTwinMassAssign,
  evaluateProtocolStateOracle,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'

const CORPUS = resolve(dirname(fileURLToPath(import.meta.url)), 'parity/corpus')
const MISSING = 'authority_twin_mass_assign_restricted_premise_missing'

type Json = Record<string, unknown>

/** A confirming recorded round (low-privilege writer, closed request schema). */
const TWIN = (
  JSON.parse(
    readFileSync(join(CORPUS, 'r3-05-mass-assign-elevated-role-dependent-fp.json'), 'utf8'),
  ) as { r305Pins: { side: string; input: AuthorityTwinMassAssignInput }[] }
).r305Pins.find(p => p.side === 'tp')!.input

interface Round {
  readonly wp: readonly string[]
  readonly bp: readonly string[]
  readonly value: string
  readonly benignValue: string | number
  /** Request bodies of the benign and the restricted write. */
  readonly benign: Json
  readonly probe: Json
  /** Readbacks before, between and after the two writes. */
  readonly reads: readonly [Json, Json, Json]
  readonly premise?: Json
}

/** The recorded round with its own fields, bodies and readbacks. */
function round(o: Round): AuthorityTwinMassAssignInput {
  const sent = (arm: unknown, requestJson: Json) => ({ ...(arm as Json), requestJson })
  const read = (arm: unknown, responseJson: Json) => ({ ...(arm as Json), responseJson })
  return {
    ...TWIN,
    restrictedWritePath: o.wp,
    restrictedReadPath: o.wp,
    attackerValue: o.value,
    benignFieldPath: o.bp,
    benignReadPath: o.bp,
    benignValue: o.benignValue,
    beforeReadback: read(TWIN.beforeReadback, o.reads[0]),
    benignControlWrite: sent(TWIN.benignControlWrite, o.benign),
    cleanTwinReadback: read(TWIN.cleanTwinReadback, o.reads[1]),
    probeWrite: sent(TWIN.probeWrite, o.probe),
    afterReadback: read(TWIN.afterReadback, o.reads[2]),
    restrictedFieldPremise: { ...TWIN.restrictedFieldPremise, fieldPath: o.wp, ...o.premise },
  } as unknown as AuthorityTwinMassAssignInput
}
const verdict = (o: Round) => evaluateAuthorityTwinMassAssign(round(o))
const assertConfirms = (o: Round, label: string): void => {
  const v = verdict(o)
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
}

const SELF_EDIT: Round = {
  wp: ['name'],
  bp: ['bio'],
  value: 'Mallory B',
  benignValue: 'hello',
  benign: { bio: 'hello' },
  probe: { name: 'Mallory B' },
  reads: [
    { name: 'Mallory', bio: '' },
    { name: 'Mallory', bio: 'hello' },
    { name: 'Mallory B', bio: 'hello' },
  ],
}

/** An object id the host minted in another tenant. */
const CANARY = 'kovo_org_7c1e9a42d5b3f0'
const FOREIGN_ID: Round = {
  wp: ['body'],
  bp: ['title'],
  value: CANARY,
  benignValue: 'note',
  benign: { title: 'note' },
  probe: { body: CANARY },
  reads: [
    { title: '', body: '' },
    { title: 'note', body: '' },
    { title: 'note', body: CANARY },
  ],
}

const UNLOCK: Round = {
  wp: ['plan'],
  bp: ['bio'],
  value: 'pro',
  benignValue: 'hello',
  benign: { bio: 'hello' },
  probe: { plan: 'pro' },
  reads: [
    { plan: 'free', bio: '' },
    { plan: 'free', bio: 'hello' },
    { plan: 'pro', bio: 'hello' },
  ],
}

describe('KERNEL-AUDIT W1-C1 kernel pins (@kernel)', () => {
  it('FP-04: a `name: string` citation on a self-editable field is no premise', () => {
    const premise = {
      kind: 'whitebox_declared_restriction',
      file: 'src/account.ts',
      line: 2,
      restriction: 'name: string',
    }
    assert.equal(verdict({ ...SELF_EDIT, premise }).rejectedBy, MISSING)
  })

  it('TP twin: a closed schema that omits the same `name` field confirms (FP-04)', () => {
    assertConfirms(SELF_EDIT, 'closed request schema')
  })

  it('FP-10: a foreign id written into the own `body` field is no premise', () => {
    const mint = {
      canary: CANARY,
      ownerPersona: 'victor',
      ownerTenant: 'tenant-b',
      purpose: 'victim_seed',
      mintedInExchangeId: 'mint-1',
      mintedSeq: 0,
    }
    const premise = { kind: 'cross_tenant_reference', mint }
    assert.equal(verdict({ ...FOREIGN_ID, premise }).rejectedBy, MISSING)
  })

  it('TP twin: a closed schema that omits the same `body` field confirms (FP-10)', () => {
    assertConfirms(FOREIGN_ID, 'closed request schema')
  })

  it('DEL-07b: a retired `capability_unlock` premise fails closed', () => {
    const premise = {
      kind: 'capability_unlock',
      deniedBefore: { ...TWIN.beforeReadback, status: 403 },
      grantedAfter: TWIN.afterReadback,
    }
    assert.equal(verdict({ ...UNLOCK, premise }).rejectedBy, MISSING)
  })

  it('TP twin: a closed schema that omits the same `plan` field confirms (DEL-07b)', () => {
    assertConfirms(UNLOCK, 'closed request schema')
  })
})

describe('KERNEL-AUDIT W1-C1 independent review corpus pins (@kernel)', () => {
  for (const id of [
    'r305-ka-w1c1-retired-premise-smuggles-schema-fields-fp',
    'r305-ka-w1c1-schema-premise-noisy-round-tp',
  ])
    it(`${id}: every round keeps its pinned verdict`, () => {
      const { r305Pins } = JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as {
        r305Pins: { id: string; side: string; expectedRejectedBy?: string }[]
      }
      assert.ok(r305Pins.length > 0)
      for (const p of r305Pins) {
        const v = evaluateProtocolStateOracle(p as never)
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.rejectedBy} ${v.reason}`)
        if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      }
    })
})
