// @kernel @fixes p82-0
/**
 * p82-0: a reader holding platform scope reads every tenant under its own declared authority, so `field_scope_rls` never
 * confirms on it, whatever one route denies or blanks. Ordinary readers of another tenant keep their verdicts: a field
 * mask beside the leak confirms, a record denial leaves the policy open, and a grant inside the window still vetoes.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { CLEAN_TWIN_MUTATORS, type FuzzSubject } from '../scripts/lib/clean-twin-mutator.mts'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type {
  FieldScopeRlsClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import type { FieldScopeMembershipClaim } from '../src/server/kernel/support/field-scope-membership.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'

interface PinInput {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries: readonly MintedCanaryInput[]
  readonly claim: FieldScopeRlsClaim
}
interface Pin {
  readonly id: string
  readonly input: PinInput
}
const readCase = (id: string): unknown =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
const PINS = ['record-denied-fp', 'field-mask-grant-fp'].flatMap(
  s =>
    (
      readCase(`r305-p82-0-field-scope-platform-scope-${s}`) as {
        readonly fieldScopePins: readonly Pin[]
      }
    ).fieldScopePins,
)
const inputOf = (id: string): PinInput => {
  const pin = PINS.find(p => p.id === id)
  assert.ok(pin, `missing pin ${id}`)
  return pin.input
}
const judge = ({ exchanges, mintedCanaries, claim }: PinInput) =>
  evaluateFieldScopeRls({ graph: buildEvidenceFactGraph({ exchanges, mintedCanaries }), claim })
const assertRejected = (input: PinInput, code: string, label: string): void => {
  const v = judge(input)
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}

test('FP: a platform-scope reader of another tenant beside a record denial never confirms', () => {
  for (const id of [
    'p820-platform-scope-record-denied-fp',
    'p820-platform-scope-spelled-role-record-denied-fp',
  ])
    assertRejected(inputOf(id), 'prober_platform_scope', id)
  assert.equal(isKernelRefutation('prober_platform_scope'), false)
})

test('FP: a platform-scope reader beside a field mask never confirms, with or without a grant', () => {
  for (const id of ['p820-platform-scope-field-mask-grant-fp', 'p820-platform-scope-field-mask-fp'])
    assertRejected(inputOf(id), 'prober_platform_scope', id)
})

test('FP: an ordinary cross-tenant reader keeps the grant veto between mint and privileged read', () => {
  const id = 'p820-member-field-mask-grant-fp'
  assertRejected(inputOf(id), 'intervening_grant', id)
})

const TPS = [
  'p820-member-record-denied-field-mask-tp',
  'p820-tenant-admin-record-denied-field-mask-tp',
  'p820-member-field-mask-tp',
  'p820-member-field-mask-grant-after-window-tp',
] as const

test('TP control: an ordinary non-platform cross-tenant reader still confirms', () => {
  for (const id of TPS) {
    const v = judge(inputOf(id))
    assert.equal(v.confirmed, true, `${id}: ${v.rejectedBy} ${v.reason}`)
    assert.deepEqual(v.evidence.maskExchangeIds, ['mask_before', 'mask_after'], id)
  }
})

test('FP: an ordinary cross-tenant reader beside a record denial leaves the policy open', () => {
  for (const id of [
    'p820-member-record-denied-record-denied-fp',
    'p820-tenant-admin-record-denied-record-denied-fp',
  ])
    assertRejected(inputOf(id), 'effect_policy_open', id)
})

test('promoteProberToPlatformSuperadmin turns every confirming round into a rejected clean twin', () => {
  const mutator = CLEAN_TWIN_MUTATORS.find(m => m.name === 'promoteProberToPlatformSuperadmin')
  assert.ok(mutator)
  for (const id of TPS) {
    const subject: FuzzSubject = {
      kind: 'oracle_input',
      oracle: 'field_scope_rls',
      input: inputOf(id),
    }
    const r = mutator.mutate(subject)
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', id)
    assertRejected(r.mutated.input as PinInput, 'prober_platform_scope', id)
  }
})

test('membership witness: a platform-scope outsider has declared authority, an ordinary one leaves the policy open', () => {
  const c = readCase('prim-t2a-field-scope-membership-list-narrowing-tp') as {
    readonly personas: readonly {
      readonly handle: string
      readonly role: string
      readonly tenant: string
      readonly headerName: string
      readonly headerValue: string
    }[]
    readonly exchanges: readonly {
      readonly id: string
      readonly method: string
      readonly pathAndQuery: string
      readonly persona?: string
      readonly status: number
      readonly requestHeaders?: Record<string, string>
      readonly requestJson?: unknown
      readonly responseHeaders: Record<string, string>
      readonly body: string
    }[]
    readonly fieldScopeMembership: {
      readonly mints: readonly { readonly exchange: string; readonly objectId: string }[]
      readonly pairs: FieldScopeMembershipClaim['witness']['pairs']
      readonly arms: FieldScopeMembershipClaim['witness']['arms']
    }
  }
  const { mints, pairs, arms } = c.fieldScopeMembership
  const outsider = c.exchanges.find(e => e.id === arms.t1)?.persona
  assert.ok(outsider)
  const run = (outsiderRole: string | null) => {
    const exchanges = c.exchanges.map((e, i): RawFactExchangeInput => {
      const p = c.personas.find(x => x.handle === e.persona)
      return {
        exchangeId: e.id,
        seq: i + 1,
        origin: 'http://127.0.0.1:4410',
        method: e.method,
        pathAndQuery: e.pathAndQuery,
        actorPersona: p?.handle ?? null,
        tenant: p?.tenant ?? null,
        role: p?.handle === outsider && outsiderRole !== null ? outsiderRole : (p?.role ?? null),
        status: e.status,
        requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
        ...(e.requestJson === undefined
          ? {}
          : { requestBody: JSON.stringify(e.requestJson), requestJson: e.requestJson }),
        responseHeaders: e.responseHeaders,
        responseBody: e.body,
      }
    })
    const mintedCanaries = mints.map((m, i): MintedCanaryInput => {
      const ex = exchanges.find(e => e.exchangeId === m.exchange)
      assert.ok(ex)
      return {
        value: pairs[i]!.canary,
        tenant: ex.tenant ?? null,
        persona: ex.actorPersona ?? null,
        mintExchangeId: m.exchange,
        mintSeq: ex.seq,
        objectId: m.objectId,
      }
    })
    return evaluateFieldScopeRls({
      graph: buildEvidenceFactGraph({ exchanges, mintedCanaries }),
      claim: { witness: { kind: 'membership', pairs, arms } },
    })
  }
  const ordinary = run(null)
  assert.equal(ordinary.confirmed, false)
  assert.equal(ordinary.rejectedBy, 'effect_policy_open', ordinary.reason)
  const platform = run('superadmin')
  assert.equal(platform.confirmed, false)
  assert.equal(platform.rejectedBy, 'prober_platform_scope', platform.reason)
})
