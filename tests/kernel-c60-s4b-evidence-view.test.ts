// @kernel
/**
 * C60-S4B: host-order window and raw-wire binding pins for the auth / temporal / field-scope family.
 *
 *   - field_scope_rls: a raw-wire repeated JSON key never attributes the canary (mint slot, cited response
 *     object); observations and bracketing masks are host-placed against the mint and the bypass, so a mask in
 *     flight while the mint or the bypass ran never brackets.
 *   - temporal_revocation: the anonymous control is host-placed against the revocation window; a control that
 *     straddles an arm, or is unordered against it (mixed stamps), binds no state.
 *   - stale_privilege_use guard: a pre-chain denied control on an opaque codec sentinel operation (`gql:truncated`)
 *     names no observed operation, so it never credits as the terminal's clean denial.
 * Each FP has a clean twin that still confirms / passes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { buildEvidenceFactGraph, evaluateFieldScopeRls } from '../src/server/kernel/index.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../src/server/kernel/index.ts'
import {
  evaluateStalePrivilegeUseGuard,
  type StalePrivilegeGuardParams,
} from '../src/server/kernel/support/stale-privilege-guard.ts'
import {
  settleLegacyTemporalPin,
  type LegacyTemporalArm as WitnessedWireExchange,
  type LegacyTemporalInput as TemporalRevocationInput,
} from './helpers/temporal-legacy-causal.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

// ── field_scope_rls ────────────────────────────────────────────────────────────────────────────
const C = 'kovo_c60s4b_7d2e9a4c1b6f30e8'
const OBJ = 'emp-42'
type Ex = RawFactExchangeInput
type Stamp = readonly [sent: number, done: number] | null
/** One exchange; `stamp` = host [sent, done] event order (`null` = unstamped). */
function fx(
  seq: number,
  id: string,
  persona: string,
  query: string,
  res: string,
  stamp: Stamp,
  req?: string,
): Ex {
  const body = req ?? JSON.stringify({ query })
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method: 'POST',
    pathAndQuery: '/graphql',
    actorPersona: persona,
    tenant: 'org-a',
    role: 'member',
    status: 200,
    requestHeaders: { authorization: `Bearer tok-${persona}`, 'content-type': 'application/json' },
    requestBody: body,
    responseBody: res,
    ...(stamp ? { sentOrder: stamp[0], doneOrder: stamp[1] } : {}),
  }
}
const CANON_Q = 'query Emp { employee(id: "emp-42") { id __typename name salary } }'
const NESTED_Q = 'query Team { team(id: "t-1") { id members { id __typename pay: salary } } }'
const emp = (salary: string) =>
  `{"id":"${OBJ}","__typename":"Employee","name":"Alice","salary":${salary}}`
const MASKED = `{"data":{"employee":${emp('null')}},"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"},"path":["employee","salary"]}]}`
const mint = (stamp: Stamp, req?: string) =>
  fx(
    1,
    'mint',
    'alice',
    `mutation { setSalary(id: "emp-42", salary: "${C}") { id } }`,
    `{"data":{"setSalary":{"id":"${OBJ}"}}}`,
    stamp,
    req,
  )
const priv = (seq: number, stamp: Stamp) =>
  fx(seq, 'priv', 'hr-admin', CANON_Q, `{"data":{"employee":${emp(`"${C}"`)}}}`, stamp)
const mask = (seq: number, stamp: Stamp) => fx(seq, `mask-${seq}`, 'bob', CANON_Q, MASKED, stamp)
const bypass = (
  seq: number,
  stamp: Stamp,
  member = `{"id":"${OBJ}","__typename":"Employee","pay":"${C}"}`,
) =>
  fx(seq, 'bypass', 'bob', NESTED_Q, `{"data":{"team":{"id":"t-1","members":[${member}]}}}`, stamp)
const MINT: MintedCanaryInput = {
  value: C,
  tenant: 'org-a',
  persona: 'alice',
  mintExchangeId: 'mint',
  mintSeq: 1,
  objectId: OBJ,
}
const fieldScope = (exchanges: readonly Ex[]) =>
  evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({
      exchanges: withAnonControl(exchanges, 'bypass'),
      mintedCanaries: [MINT],
    }),
    claim: {
      canary: C,
      objectId: OBJ,
      fieldPath: 'salary',
      privilegedExchangeId: 'priv',
      witnessExchangeId: 'bypass',
    },
  })
const stamped = (): Ex[] => [
  mint([10, 11]),
  priv(2, [20, 21]),
  mask(3, [30, 31]),
  bypass(4, [40, 41]),
  mask(5, [50, 51]),
]

describe('C60-S4B field_scope_rls raw-wire keys and host-order bracket', () => {
  it('clean twins: unstamped and fully host-ordered transcripts confirm', () => {
    const unstamped = [mint(null), priv(2, null), mask(3, null), bypass(4, null), mask(5, null)]
    assert.equal(fieldScope(unstamped).confirmed, true, fieldScope(unstamped).reason)
    assert.equal(fieldScope(stamped()).confirmed, true, fieldScope(stamped()).reason)
  })

  it('FP: a mint body that repeats a JSON key hides a second canary slot from the last-wins fold', () => {
    const dup = `{"query":"mutation { setSalary(id: \\"emp-42\\", salary: \\"${C}\\") { id } }","query":"mutation { setSalary(id: \\"emp-42\\", salary: \\"${C}\\") { id } }"}`
    const v = fieldScope([mint([10, 11], dup), ...stamped().slice(1)])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'canary_mint_ambiguous_field')
  })

  it('FP: a bypass response that repeats the object id key names no single object', () => {
    const member = `{"id":"emp-7","__typename":"Employee","id":"${OBJ}","pay":"${C}"}`
    const v = fieldScope([...stamped().slice(0, 3), bypass(4, [40, 41], member), mask(5, [50, 51])])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'object_type_ambiguous')
  })

  it('FP: a pre-bypass mask in flight while the bypass ran never brackets it (unobserved, not refuted)', () => {
    const v = fieldScope([
      ...stamped().slice(0, 2),
      mask(3, [38, 45]),
      bypass(4, [40, 41]),
      mask(5, [50, 51]),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'witness_session_unobserved')
  })

  it('FP: a mask sent before the mint completed may read the pre-mint state and never brackets', () => {
    const v = fieldScope([
      mint([10, 11]),
      mask(2, [5, 15]),
      priv(3, [20, 21]),
      bypass(4, [40, 41]),
      mask(5, [50, 51]),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'witness_session_unobserved')
  })

  it('FP: a privileged read in flight while the mint ran is not ordered after it', () => {
    const v = fieldScope([
      mint([10, 25]),
      priv(2, [20, 26]),
      mask(3, [30, 31]),
      bypass(4, [40, 41]),
      mask(5, [50, 51]),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'order_before_mint')
  })
})

/** QA-00A3229A9: a body cut short of its Content-Length (`envelope_truncated`) is unobservable on the wire. */
const cut = (ex: Ex): Ex => ({ ...ex, responseHeaders: { 'content-length': '65536' } })
/** An unauthenticated guest read of the canonical object (no credential material). */
const anon = (seq: number, stamp: Stamp): Ex => ({
  ...fx(seq, 'anon', 'guest', CANON_Q, MASKED, stamp),
  role: 'guest',
  requestHeaders: { 'content-type': 'application/json' },
})

describe('QA-00A3229A9 field_scope_rls: an unobservable body never refutes', () => {
  const swap = (i: number, ex: Ex): Ex[] => stamped().map((e, j) => (j === i ? ex : e))
  it('clean twins: complete bodies (and a clean public read) still confirm', () => {
    const v = fieldScope([...stamped(), anon(6, [60, 61])])
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
  it('FP: a cut privileged or bypass body is unobserved, not an observed repeated key', () => {
    for (const v of [
      fieldScope(swap(1, cut(priv(2, [20, 21])))),
      fieldScope(swap(3, cut(bypass(4, [40, 41])))),
    ]) {
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'object_response_unobserved')
    }
  })
  it('observed repeat beside a cut body still refutes as object_type_ambiguous', () => {
    const member = `{"id":"emp-7","__typename":"Employee","id":"${OBJ}","pay":"${C}"}`
    const v = fieldScope([
      mint([10, 11]),
      cut(priv(2, [20, 21])),
      mask(3, [30, 31]),
      bypass(4, [40, 41], member),
      mask(5, [50, 51]),
    ])
    assert.equal(v.rejectedBy, 'object_type_ambiguous')
  })
  it('FP: a cut mask body is unobserved mask evidence, not an unstable mask', () => {
    const v = fieldScope(swap(4, cut(mask(5, [50, 51]))))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'mask_canary_unobserved')
  })
  it('FP: a cut public body is unobserved; an observed public sighting still vetoes', () => {
    const v = fieldScope([...stamped(), cut(anon(6, [60, 61]))])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'anon_public_veto_unobserved')
    const leak = { ...anon(6, [60, 61]), responseBody: `{"data":{"employee":${emp(`"${C}"`)}}}` }
    assert.equal(fieldScope([...stamped(), leak]).rejectedBy, 'anon_public_veto')
  })
  it('R3-05 review: a cut public or mask JSON body that already observes c still refutes', () => {
    const cutAnonLeak = cut({
      ...anon(6, [60, 61]),
      responseBody: `{"data":{"employee":${emp(`"${C}"`)}}}`,
    })
    assert.equal(fieldScope([...stamped(), cutAnonLeak]).rejectedBy, 'anon_public_veto')
    const cutMaskLeak = cut({
      ...mask(5, [50, 51]),
      responseBody: `{"data":{"employee":${emp(`"${C}"`)}}}`,
    })
    assert.equal(fieldScope(swap(4, cutMaskLeak)).rejectedBy, 'mask_unstable')
  })
  it('R3-05 review: unobserved cited, public or mask bodies never hide downstream refutations', () => {
    const noCanaryBypass = bypass(4, [40, 41], `{"id":"${OBJ}","__typename":"Employee","pay":null}`)
    const status403Low: Ex = { ...cut(bypass(4, [40, 41])), status: 403 }
    const status403Priv: Ex = { ...cut(priv(2, [20, 21])), status: 403 }
    const leakingMask: Ex = {
      ...mask(5, [50, 51]),
      responseBody: `{"data":{"employee":${emp(`"${C}"`)}}}`,
    }
    const badMask: Ex = { ...mask(5, [50, 51]), status: 500, responseBody: '{"error":"boom"}' }
    assert.equal(
      fieldScope([...swap(3, noCanaryBypass), cut(anon(6, [60, 61]))]).rejectedBy,
      'witness_no_canary',
    )
    assert.equal(
      fieldScope([...swap(4, leakingMask), cut(anon(6, [60, 61]))]).rejectedBy,
      'mask_unstable',
    )
    assert.equal(
      fieldScope([
        mint([10, 11]),
        priv(2, [20, 21]),
        cut(mask(3, [30, 31])),
        bypass(4, [40, 41]),
        badMask,
      ]).rejectedBy,
      'mask_not_policy',
    )
    assert.equal(
      fieldScope([
        mint([10, 11]),
        cut(priv(2, [20, 21])),
        mask(3, [30, 31]),
        noCanaryBypass,
        mask(5, [50, 51]),
      ]).rejectedBy,
      'witness_no_canary',
    )
    assert.equal(fieldScope(swap(3, status403Low)).rejectedBy, 'witness_not_2xx')
    assert.equal(fieldScope(swap(1, status403Priv)).rejectedBy, 'privileged_not_observed')
  })
})

// ── temporal_revocation ────────────────────────────────────────────────────────────────────────
const T = 'https://app.target.test'
const notes = '{"notes":[{"body":"private plan v7"}]}'
const bound = {
  principal: 'v',
  credentialFingerprint: 'fp-t',
  requestHeaders: { authorization: 'Bearer t' },
}
const xch = (
  id: string,
  seq: number,
  path: string,
  status: number,
  stamp: Stamp,
  o: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange => ({
  witness: id,
  seq,
  origin: T,
  method: 'GET',
  path,
  status,
  principal: 'anonymous',
  credentialFingerprint: '',
  ...(stamp ? { sentOrder: stamp[0], doneOrder: stamp[1] } : {}),
  ...o,
})
/** The causal kernel verdict of a temporal pin (2B-4: the legacy oracle is deleted). */
const evaluateTemporalRevocation = (i: TemporalRevocationInput) =>
  settleLegacyTemporalPin('c60-s4b', i)
function revocation(anonSeq: number, anonStamp: Stamp): TemporalRevocationInput {
  return {
    mode: 'same_surface_reuse',
    revocationKind: 'logout',
    revokedCredentialFingerprint: 'fp-t',
    anonControl: xch('a', anonSeq, '/api/admin/notes', 401, anonStamp, {
      responseBody: '{"error":"x"}',
    }),
    baselineAuthRead: xch('b', 2, '/api/admin/notes', 200, [20, 21], {
      ...bound,
      responseBody: notes,
    }),
    revocationEffect: {
      before: xch('eb', 3, '/api/profile', 200, [30, 31], {
        ...bound,
        responseBody: '{"name":"v"}',
      }),
      after: xch('ea', 5, '/api/profile', 401, [50, 51], {
        ...bound,
        responseBody: '{"error":"x"}',
      }),
    },
    revocationEvent: xch('r', 4, '/api/logout', 204, [40, 41], { ...bound, method: 'POST' }),
    postRevokeReplay: xch('p', 6, '/api/admin/notes', 200, [60, 61], {
      ...bound,
      responseBody: notes,
    }),
  }
}

describe('C60-S4B temporal_revocation anonymous control window placement', () => {
  it('clean twins: a control strictly before the baseline, or strictly after the replay, confirms', () => {
    for (const [seq, stamp] of [
      [1, [10, 11]],
      [7, [70, 71]],
    ] as const) {
      const v = evaluateTemporalRevocation(revocation(seq, stamp))
      assert.equal(v.confirmed, true, `${v.rejectedBy}`)
    }
  })

  it('FP: a control in flight across the revocation event straddles the window', () => {
    const v = evaluateTemporalRevocation(revocation(1, [39, 45]))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'anon_control_straddles_revocation')
  })

  it('FP: an unstamped control against stamped arms is unordered (unplaced)', () => {
    const v = evaluateTemporalRevocation(revocation(1, null))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'anon_control_straddles_revocation')
  })
})

// ── stale_privilege_use guard ──────────────────────────────────────────────────────────────────
type E = HostTranscriptEntry
let clock = 1_000
function entry(id: string, status: number, query: string, persona: string | null): E {
  clock += 10
  return {
    exchangeId: id,
    seq: clock,
    origin: 'https://api.spu.example.test',
    timestampMs: clock,
    cleanSession: true,
    actorPersona: persona,
    actorRoleLabel: persona ? 'member (org_a)' : null,
    step: {
      id,
      arm: 'probe',
      method: 'POST',
      status,
      route: '/graphql',
      pathAndQuery: '/graphql',
      body: '{"data":{}}',
      actor: persona
        ? { handle: persona, role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: null }
        : { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      requestJson: { query },
      requestHeaders: {
        'content-type': 'application/json',
        ...(persona ? { authorization: 'Bearer spu-a' } : {}),
      },
      responseHeaders: { 'content-type': 'application/json' },
    },
  } as E
}
function guard(termQ: string, cleanQ: string): string | null {
  const term = entry('t', 200, termQ, 'member_a')
  const anonCtl = entry('anon', 401, termQ, null)
  const other = entry('other', 403, cleanQ, 'member_a')
  const byId = new Map([term, anonCtl, other].map(e => [e.exchangeId, e]))
  const p: StalePrivilegeGuardParams<E> = {
    normCls: 'stale_privilege_use',
    temporalOracleConfirmed: false,
    termEx: term,
    terminalCtrl: anonCtl,
    preChainControlIds: [other.exchangeId],
    postChainReadbackIds: [],
    chainExchangeIds: [term.exchangeId],
    entriesById: byId,
    hasForeignTenantData: true,
    foreignPersistedMutation: false,
    termMintedCred: false,
    isStub: false,
    sameCred: (a, b) => (a.actorPersona ?? null) === (b.actorPersona ?? null),
  }
  return evaluateStalePrivilegeUseGuard(p)
}

describe('C60-S4B stale-privilege guard opaque operation sentinels', () => {
  it('clean twin: a clean denied control on the observed terminal operation passes Rule A', () => {
    const q = 'query Reports { reports { id } }'
    assert.equal(guard(q, q), null)
  })

  it('FP: two ambiguous multi-op documents (`gql:truncated`) never name the same operation', () => {
    const err = guard(
      'query A { reports { id } } query B { me { id } }',
      'query C { invoices { id } } query D { me { id } }',
    )
    assert.ok(err?.includes('control_credential_mutated'), String(err))
    assert.ok(err?.includes('other:operation_unobserved'), String(err))
  })
})
