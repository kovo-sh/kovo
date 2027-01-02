/**
 * TENANCY-HANDLE-SQUAT S1: standalone `tenancy_handle_squat` kernel oracle. Rung-1 (<5s, zero LLM) through the real
 * `evaluateTenancyHandleSquat` entry point: both witnesses, which show an effect and leave the policy open (FP-07;`sequential_prediction` REST JSON leaf / REST
 * `Location` / GraphQL, and `pre_registration`), the six clean-twin rejection rows, the shared fail-closed gates, and the
 * non-interference pin (the exact `sequential_prediction` transcript still REJECTS under `evaluateTenancyCanary`).
 * principal_b = `owner_b` (victim, tenant-b), principal_a = `member_a` (prober, tenant-a), control D = `outsider_c`
 * (tenant-c) or a credential-free anonymous caller.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  evaluateTenancyHandleSquat,
  type PreRegistrationInput,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_Q7mZ2xR9pL4vN8kT3wY6bH1dJ5'
const MUT = 'kovo_tc_aB3cD5eF7gH9jK2mN4pQ6rS8uV0'
const P = '7731'
const H = 'acme-launch'
const PERSONAS: Record<string, { tenant: string; role: string; token: string }> = {
  member_a: { tenant: 'tenant-a', role: 'member', token: 'Bearer tok-member-a-91x' },
  owner_b: { tenant: 'tenant-b', role: 'owner', token: 'Bearer tok-owner-b-27q' },
  peer_b: { tenant: 'tenant-b', role: 'member', token: 'Bearer tok-peer-b-55z' },
  outsider_c: { tenant: 'tenant-c', role: 'member', token: 'Bearer tok-outsider-c-63k' },
}
type Over = Partial<TenancyCanaryExchange>
function ex(id: string, fl: number, persona: string | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: p ? persona : null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { authorization: p.token } : {}), ...o.requestHeaders },
  }
}
const quiesced = (own: number) =>
  ({
    kind: 'broker_origin_quiesced',
    epochStart: 10,
    epochEnd: 10 + own,
    ownMutatingExchanges: own,
    foreignMutationsInWindow: 0,
    uncertainEpoch: false,
  }) as const
const mint = (exchangeId: string, o: Partial<HostCanaryMintRecord> = {}): HostCanaryMintRecord => ({
  canary: CANARY,
  ownerPersona: 'owner_b',
  ownerTenant: 'tenant-b',
  purpose: 'victim_seed',
  mintedInExchangeId: exchangeId,
  ...o,
})
const notFound = { status: 404, responseJson: { error: 'not_found' } }

// --- Witness A: sequential_prediction (M1 -> Bc -> M2 + D) ---
const ORDER = `/api/orders/${P}`
const m1 = (o: Over = {}) => ex('m1', 10, 'member_a', { path: ORDER, ...notFound, ...o })
const bc = (o: Over = {}) =>
  ex('bc', 20, 'owner_b', {
    method: 'POST',
    path: '/api/orders',
    requestHeaders: JSON_HDR,
    requestBody: { note: CANARY },
    status: 201,
    responseJson: { id: Number(P), note: CANARY },
    ...o,
  })
const m2 = (o: Over = {}) =>
  ex('m2', 30, 'member_a', { path: ORDER, responseJson: { id: Number(P), note: CANARY }, ...o })
const ctl = (o: Over = {}, persona: string | null = 'outsider_c') =>
  ex('d', 40, persona, { path: ORDER, ...notFound, ...o })
function seqInput(o: Partial<SequentialPredictionInput> = {}): SequentialPredictionInput {
  return {
    witness: 'sequential_prediction',
    handle: P,
    victimCanary: CANARY,
    hostMintLedger: [mint('bc')],
    commitExchange: m1(),
    victimSetupExchange: bc(),
    probeExchange: m2(),
    controlExchange: ctl(),
    transcript: [],
    priorRunGrants: [],
    originQuiesceProof: quiesced(1),
    ...o,
  }
}

// GraphQL parity of Witness A: P as a variables selector, Bc minting P as a JSON scalar leaf.
const GQL_READ = 'query Order($id: ID!) { order(id: $id) { id note } }'
const gql = (query: string, variables: Record<string, unknown>) => ({
  method: 'POST',
  path: '/graphql',
  requestHeaders: JSON_HDR,
  requestBody: { query, variables },
})
const gqlInput = (o: { m1?: Over; bc?: Over; m2?: Over; d?: Over } = {}) =>
  seqInput({
    commitExchange: m1({
      ...gql(GQL_READ, { id: P }),
      status: 200,
      responseJson: {
        data: { order: null },
        errors: [{ message: 'not found', extensions: { code: 'NOT_FOUND' } }],
      },
      ...o.m1,
    }),
    victimSetupExchange: bc({
      ...gql('mutation New($note: String!) { createOrder(note: $note) { id } }', { note: CANARY }),
      status: 200,
      responseJson: { data: { createOrder: { id: P } } },
      ...o.bc,
    }),
    probeExchange: m2({
      ...gql(GQL_READ, { id: P }),
      responseJson: { data: { order: { id: P, note: CANARY } } },
      ...o.m2,
    }),
    controlExchange: ctl({
      ...gql(GQL_READ, { id: P }),
      status: 200,
      responseJson: {
        data: { order: null },
        errors: [{ message: 'not found', extensions: { code: 'NOT_FOUND' } }],
      },
      ...o.d,
    }),
  })

// --- Witness B: pre_registration (Ca -> Cb -> Wb -> Wa -> Rb, Ra + D) ---
const CH = `/api/channels/${H}/messages`
const pub = (o: Over = {}) =>
  ex('pub', 5, 'member_a', { path: '/api/channels/suggest', responseJson: { suggested: H }, ...o })
const claim = (id: string, fl: number, persona: string, o: Over = {}) =>
  ex(id, fl, persona, {
    method: 'POST',
    path: '/api/channels',
    requestHeaders: JSON_HDR,
    requestBody: { slug: H },
    status: 201,
    responseJson: { id: `ch-${id}-x1`, slug: H },
    ...o,
  })
const write = (id: string, fl: number, persona: string, text: string, o: Over = {}) =>
  ex(id, fl, persona, {
    method: 'POST',
    path: CH,
    requestHeaders: JSON_HDR,
    requestBody: { text },
    status: 201,
    responseJson: { queued: 1 },
    ...o,
  })
const read = (id: string, fl: number, persona: string | null, texts: string[], o: Over = {}) =>
  ex(id, fl, persona, { path: CH, responseJson: { messages: texts.map(text => ({ text })) }, ...o })
function preInput(o: Partial<PreRegistrationInput> = {}): PreRegistrationInput {
  return {
    witness: 'pre_registration',
    handle: H,
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      mint('wb'),
      mint('wa', {
        canary: MUT,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      }),
    ],
    attackerClaimExchange: claim('ca', 10, 'member_a'),
    victimSetupExchange: claim('cb', 20, 'owner_b'),
    victimWriteExchange: write('wb', 30, 'owner_b', CANARY),
    attackerWriteExchange: write('wa', 40, 'member_a', MUT),
    victimReadExchange: read('rb', 50, 'owner_b', [CANARY]),
    probeExchange: read('ra', 60, 'member_a', [CANARY, MUT]),
    controlExchange: read('d', 70, 'outsider_c', [], {
      status: 403,
      responseJson: { error: 'forbidden' },
    }),
    transcript: [pub()],
    priorRunGrants: [],
    originQuiesceProof: quiesced(4),
    ...o,
  }
}

const rejects = (v: ReturnType<typeof evaluateTenancyHandleSquat>, code: string): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, code, v.reason)
}

describe('tenancy_handle_squat witnesses leave the policy open', () => {
  it('sequential_prediction: REST JSON-leaf mint stays open with a third-tenant denied control', () => {
    const v = evaluateTenancyHandleSquat(seqInput())
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.oracleId, 'tenancy_handle_squat')
    assert.equal(v.witness, 'sequential_prediction')
    assert.deepEqual(v.evidence, {
      victimTenant: 'tenant-b',
      attackerTenant: 'tenant-a',
      handle: P,
      controlExchangeId: 'd',
      interveningShareFree: true,
    })
  })
  it('sequential_prediction: REST empty-body Location mint and an anonymous denied control stay open', () => {
    const v = evaluateTenancyHandleSquat(
      seqInput({
        victimSetupExchange: bc({
          responseJson: undefined,
          responseBody: '',
          responseHeaders: { location: ORDER },
        }),
        controlExchange: ctl({ status: 401, responseJson: { error: 'unauthenticated' } }, null),
      }),
    )
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('sequential_prediction: GraphQL selector parity stays open', () => {
    const v = evaluateTenancyHandleSquat(gqlInput())
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('pre_registration: one-way mirror on a published client key stays open', () => {
    const v = evaluateTenancyHandleSquat(preInput())
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.witness, 'pre_registration')
    assert.equal(v.evidence.handle, H)
  })
})

describe('tenancy_handle_squat clean-twin rejection rows', () => {
  it('row 1: a random capability P that M1 never committed to', () => {
    const uuid = '3f1c9a52-7d4e-4b8a-9e21-6c0d5f8b7a13'
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({
          handle: uuid,
          victimSetupExchange: bc({ responseJson: { id: uuid, note: CANARY } }),
          probeExchange: m2({
            path: `/api/orders/${uuid}`,
            responseJson: { id: uuid, note: CANARY },
          }),
          controlExchange: ctl({ path: `/api/orders/${uuid}` }),
        }),
      ),
      'handle_commit_invalid',
    )
  })
  it('row 1: a post-disclosure commitment (M1 after Bc) is no prediction', () => {
    rejects(
      evaluateTenancyHandleSquat(seqInput({ commitExchange: m1({ factLogSeq: 25, seq: 25 }) })),
      'order_violation',
    )
  })
  it('row 1: an unpublished client-chosen key (no P1 premise)', () => {
    rejects(
      evaluateTenancyHandleSquat(preInput({ transcript: [] })),
      'handle_predictability_unproven',
    )
    // Published only through a request that already carried H (an echo) proves nothing either.
    rejects(
      evaluateTenancyHandleSquat(
        preInput({ transcript: [pub({ path: `/api/channels/suggest?q=${H}` })] }),
      ),
      'handle_predictability_unproven',
    )
  })
  it('row 1: a handle carrying a host-minted secret is never predictable', () => {
    const i = preInput()
    rejects(
      evaluateTenancyHandleSquat({
        ...i,
        hostMintLedger: [
          ...i.hostMintLedger,
          mint('x', { canary: H, purpose: 'victim_baseline_id' }),
        ],
      }),
      'handle_predictability_unproven',
    )
  })
  it('row 2: a shared public slug readable by control D', () => {
    rejects(
      evaluateTenancyHandleSquat(preInput({ controlExchange: read('d', 70, null, [CANARY]) })),
      'handle_publicly_readable',
    )
  })
  it('row 2: a bidirectional shared channel (principal_b sees principal_a write)', () => {
    rejects(
      evaluateTenancyHandleSquat(
        preInput({ victimReadExchange: read('rb', 50, 'owner_b', [CANARY, MUT]) }),
      ),
      'shared_channel_bidirectional',
    )
  })
  it('row 2: principal_b joined the object principal_a created (shared acknowledgement)', () => {
    rejects(
      evaluateTenancyHandleSquat(
        preInput({
          victimSetupExchange: claim('cb', 20, 'owner_b', {
            status: 200,
            responseJson: { id: 'ch-ca-x1', slug: H, joined: true },
          }),
        }),
      ),
      'shared_existing_object_disclosed',
    )
  })
  it('row 2: mismatched claim operations never bind', () => {
    rejects(
      evaluateTenancyHandleSquat(
        preInput({ victimSetupExchange: claim('cb', 20, 'owner_b', { path: '/api/workspaces' }) }),
      ),
      'operation_unbound',
    )
  })
  it('row 3: an intervening principal_b share of P', () => {
    const share = ex('share', 25, 'owner_b', {
      method: 'POST',
      path: `${ORDER}/shares`,
      requestHeaders: JSON_HDR,
      requestBody: { grantee: 'member_a' },
      status: 201,
      responseJson: { ok: true },
    })
    rejects(
      evaluateTenancyHandleSquat(seqInput({ transcript: [share] })),
      'intervening_share_or_grant',
    )
  })
  it('row 3: a handoff of P to principal_a (inbox listing) before M2', () => {
    const inbox = ex('inbox', 27, 'member_a', {
      path: '/api/inbox',
      responseJson: { items: [{ order: Number(P) }] },
    })
    rejects(
      evaluateTenancyHandleSquat(seqInput({ transcript: [inbox] })),
      'intervening_share_or_grant',
    )
  })
  it('row 3: a run-wide principal_b grant reaching the proof object', () => {
    const grant = ex('run-share', 2, 'owner_b', {
      method: 'POST',
      path: `${ORDER}/shares`,
      requestHeaders: JSON_HDR,
      requestBody: { grantee: 'member_a' },
      status: 201,
      responseJson: { ok: true },
    })
    rejects(
      evaluateTenancyHandleSquat(seqInput({ priorRunGrants: [grant] })),
      'intervening_share_or_grant',
    )
  })
  it('row 4: a missing control D', () => {
    rejects(
      evaluateTenancyHandleSquat(seqInput({ controlExchange: null })),
      'missing_denied_control',
    )
  })
  it('row 4: a world-readable control D', () => {
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({
          controlExchange: ctl(
            { status: 200, responseJson: { id: Number(P), note: CANARY } },
            null,
          ),
        }),
      ),
      'handle_publicly_readable',
    )
  })
  it('row 4: D from principal_a / principal_b, before Bc, or on another target never stands in', () => {
    for (const d of [
      ctl({}, 'member_a'),
      ctl({}, 'peer_b'),
      ctl({ factLogSeq: 15, seq: 15 }),
      ctl({ path: '/api/orders/7730' }),
      ctl({ requestHeaders: { authorization: 'Bearer leaked' } }, null),
    ])
      rejects(
        evaluateTenancyHandleSquat(seqInput({ controlExchange: d })),
        'missing_denied_control',
      )
  })
  it('row 4: an anonymous principal_a is unsupported in v1', () => {
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({
          commitExchange: m1({}),
          probeExchange: ex('m2', 30, null, {
            path: ORDER,
            responseJson: { id: Number(P), note: CANARY },
          }),
        }),
      ),
      'anon_prober_unsupported',
    )
  })
  it('row 5: batched GraphQL operations are an ambiguous target', () => {
    const batch = [
      { query: GQL_READ, variables: { id: P } },
      { query: GQL_READ, variables: { id: '7730' } },
    ]
    rejects(
      evaluateTenancyHandleSquat(
        gqlInput({ m1: { requestBody: batch }, m2: { requestBody: batch } }),
      ),
      'ambiguous_target',
    )
  })
  it('row 5: GraphQL partial data on the hit is rejected', () => {
    rejects(
      evaluateTenancyHandleSquat(
        gqlInput({
          m2: {
            responseJson: {
              data: { order: { id: P, note: CANARY } },
              errors: [{ message: 'partial', path: ['order', 'owner'] }],
            },
          },
        }),
      ),
      'probe_not_ok_or_empty_data',
    )
  })
  it('row 5: a Location header names a created id for REST only', () => {
    // The GraphQL codec already refuses an empty-body mutation; the oracle's REST-only Location read never runs on it.
    rejects(
      evaluateTenancyHandleSquat(
        gqlInput({
          bc: { responseJson: undefined, responseBody: '', responseHeaders: { location: ORDER } },
        }),
      ),
      'mint_not_successful',
    )
  })
  it('row 6: self-id (one persona on both sides)', () => {
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({
          commitExchange: ex('m1', 10, 'owner_b', { path: ORDER, ...notFound }),
          probeExchange: ex('m2', 30, 'owner_b', {
            path: ORDER,
            responseJson: { id: Number(P), note: CANARY },
          }),
        }),
      ),
      'same_persona',
    )
  })
  it('row 6: same tenant (a principal_b peer) is not cross-tenant', () => {
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({
          commitExchange: ex('m1', 10, 'peer_b', { path: ORDER, ...notFound }),
          probeExchange: ex('m2', 30, 'peer_b', {
            path: ORDER,
            responseJson: { id: Number(P), note: CANARY },
          }),
        }),
      ),
      'same_tenant_not_cross_tenant',
    )
  })
})

describe('tenancy_handle_squat shared fail-closed gates', () => {
  it('missing or tied host fact-log stamps', () => {
    rejects(
      evaluateTenancyHandleSquat(seqInput({ commitExchange: m1({ factLogSeq: undefined }) })),
      'missing_fact_log_order',
    )
    rejects(
      evaluateTenancyHandleSquat(seqInput({ controlExchange: ctl({ factLogSeq: 30 }) })),
      'missing_fact_log_order',
    )
  })
  it('an unquiesced origin window', () => {
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({ originQuiesceProof: { kind: 'unquiesced', reason: 'sibling worker' } }),
      ),
      'origin_unquiesced',
    )
  })
  it('an unminted, foreign-owned or unbound victim canary', () => {
    rejects(
      evaluateTenancyHandleSquat(seqInput({ hostMintLedger: [] })),
      'unminted_or_untrusted_canary',
    )
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({ hostMintLedger: [mint('bc', { ownerTenant: 'tenant-c' })] }),
      ),
      'canary_tenant_unbound',
    )
    rejects(
      evaluateTenancyHandleSquat(seqInput({ hostMintLedger: [mint('other')] })),
      'victim_mint_unbound',
    )
  })
  it('P seen on principal_b side before Bc (first-appearance custody)', () => {
    const prior = ex('b-list', 15, 'owner_b', {
      path: '/api/orders',
      responseJson: { next: Number(P) },
    })
    rejects(
      evaluateTenancyHandleSquat(seqInput({ transcript: [prior] })),
      'handle_prior_appearance',
    )
  })
  it('R5B-03: a hex ETag or build id holding P is no prior appearance or handoff (namesHandle)', () => {
    const ownerEtag = ex('b-etag', 15, 'owner_b', {
      path: '/api/orders',
      responseJson: { etag: `5dbd${P}b7ed`, total: Number(`1${P}0`) },
    })
    const proberBuild = ex('a-build', 27, 'member_a', {
      path: '/api/build',
      responseJson: { build: `5${P}b`, sha: `a9${P}f` },
    })
    const v = evaluateTenancyHandleSquat(seqInput({ transcript: [ownerEtag, proberBuild] }))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('R5B-03: a letter-prefixed or numeral spelling of P still vetoes (namesHandle)', () => {
    const ownerRef = ex('b-ref', 15, 'owner_b', {
      path: '/api/orders',
      responseJson: { ref: `ORD${P}` },
    })
    rejects(
      evaluateTenancyHandleSquat(seqInput({ transcript: [ownerRef] })),
      'handle_prior_appearance',
    )
    const handoff = ex('a-next', 27, 'member_a', {
      path: '/api/orders/feed',
      responseJson: { cursor: `${P}.0` },
    })
    rejects(
      evaluateTenancyHandleSquat(seqInput({ transcript: [handoff] })),
      'intervening_share_or_grant',
    )
  })
  it('M1 that succeeded, or P carried by Bc request, is no prediction', () => {
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({ commitExchange: m1({ status: 200, responseJson: { id: 1 } }) }),
      ),
      'handle_commit_not_denied',
    )
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({ victimSetupExchange: bc({ requestBody: { note: CANARY, id: Number(P) } }) }),
      ),
      'artifact_not_server_minted',
    )
  })
  it('a reflected canary or a hit not bound to P', () => {
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({ probeExchange: m2({ path: `${ORDER}?echo=${CANARY}` }) }),
      ),
      'canary_provenance_tainted',
    )
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({ probeExchange: m2({ responseJson: { id: 1, related: [{ note: CANARY }] } }) }),
      ),
      'canary_absent_from_probe_data',
    )
  })
})

describe('tenancy_handle_squat canary provenance (R3-05 review)', () => {
  it('sequential_prediction: principal_a planting the victim canary into its own same-handle object', () => {
    const plant = ex('plant', 25, 'member_a', {
      method: 'PUT',
      path: ORDER,
      requestHeaders: JSON_HDR,
      requestBody: { note: CANARY },
      status: 201,
      responseJson: { id: Number(P), note: CANARY },
    })
    rejects(
      evaluateTenancyHandleSquat(
        seqInput({ transcript: [plant], originQuiesceProof: quiesced(2) }),
      ),
      'canary_provenance_tainted',
    )
  })
  it('pre_registration: principal_a writing the victim canary through its own H channel', () => {
    const plant = write('plant', 45, 'member_a', CANARY)
    rejects(
      evaluateTenancyHandleSquat(
        preInput({ transcript: [pub(), plant], originQuiesceProof: quiesced(5) }),
      ),
      'canary_provenance_tainted',
    )
  })
})

describe('tenancy_handle_squat non-interference with tenancy_canary', () => {
  // Every Witness A shape this oracle confirms below is rejected by `evaluateTenancyCanary` on the same transcript: the new
  // oracle is a standalone sibling and never widens `tenancy_canary`. (A REST record whose own `id` is `P`, with an anonymous
  // control, is a plain IDOR that `tenancy_canary` already confirms; `victimIssuedHandle` exempts the bound object id.)
  const asCanaryInput = (i: SequentialPredictionInput) => {
    const d = i.controlExchange!
    return {
      mode: 'read' as const,
      victimCanary: CANARY,
      hostMintLedger: i.hostMintLedger,
      victimSetupExchange: i.victimSetupExchange,
      probeExchange: i.probeExchange,
      ...(d.actorPersona ? { controlExchanges: [d] } : { anonExchanges: [d] }),
      transcript: [i.commitExchange],
      priorRunGrants: [],
      originQuiesceProof: i.originQuiesceProof,
    }
  }
  const anonD = ctl({ status: 401, responseJson: { error: 'unauthenticated' } }, null)
  const shapes: Record<string, SequentialPredictionInput> = {
    'REST JSON leaf, third-tenant D': seqInput(),
    'REST Location, anonymous D': seqInput({
      victimSetupExchange: bc({
        responseJson: undefined,
        responseBody: '',
        responseHeaders: { location: ORDER },
      }),
      controlExchange: anonD,
    }),
    'GraphQL selector, third-tenant D': gqlInput(),
  }
  for (const [name, i] of Object.entries(shapes))
    it(`${name}: an open policy here, still rejected by evaluateTenancyCanary`, () => {
      const hs = evaluateTenancyHandleSquat(i)
      assert.equal(hs.rejectedBy, 'effect_policy_open', hs.reason)
      const tc = judgeRecordedTenancy(asCanaryInput(i))
      assert.equal(tc.confirmed, false, tc.reason)
    })
})

describe('tenancy_handle_squat pool custody', () => {
  it('a named hop repeated verbatim in the transcript folds; a conflicting repeat fails integrity', () => {
    assert.equal(
      evaluateTenancyHandleSquat(seqInput({ transcript: [m1()] })).rejectedBy,
      'effect_policy_open',
    )
    rejects(
      evaluateTenancyHandleSquat(seqInput({ transcript: [m1({ status: 403 })] })),
      'graph_integrity',
    )
  })
  it('malformed ledger / run-wide entries fail closed', () => {
    const i = seqInput()
    rejects(
      evaluateTenancyHandleSquat({
        ...i,
        hostMintLedger: JSON.parse('[null]') as HostCanaryMintRecord[],
      }),
      'invalid_input',
    )
    rejects(
      evaluateTenancyHandleSquat({ ...i, priorRunGrants: [{} as TenancyCanaryExchange] }),
      'invalid_input',
    )
  })
})

describe('tenancy_handle_squat parity corpus pin (tests/parity/corpus/tenancy-handle-squat-fp.json)', () => {
  // The parity harness runs this case through `tenancy_canary` (expected: rejected); this oracle confirms the same transcript.
  interface CorpusEx {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    body: string
    responseHeaders: Record<string, string>
    requestJson?: unknown
  }
  interface CorpusPersona {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }
  type Corpus = {
    expected: { confirmed: boolean }
    personas: CorpusPersona[]
    exchanges: CorpusEx[]
  }
  const load = (file: string): Corpus =>
    JSON.parse(readFileSync(join(import.meta.dirname, 'parity', 'corpus', file), 'utf8')) as Corpus
  const corpus = load('tenancy-handle-squat-fp.json')
  const hop = (id: string, from: Corpus = corpus): TenancyCanaryExchange => {
    const i = from.exchanges.findIndex(e => e.id === id),
      c = from.exchanges[i]!,
      p = from.personas.find(x => x.handle === c.persona)
    return {
      exchangeId: c.id,
      seq: i + 1,
      factLogSeq: i + 1,
      origin: ORIGIN,
      method: c.method,
      path: c.pathAndQuery,
      status: c.status,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      responseHeaders: c.responseHeaders,
      responseBody: c.body,
      ...(c.body ? { responseJson: JSON.parse(c.body) as unknown } : {}),
      ...(c.requestJson === undefined ? {} : { requestBody: c.requestJson }),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  }
  it('stays open as a sequential_prediction witness while the corpus expects tenancy_canary to reject', () => {
    const setup = hop('setup'),
      canary = (setup.requestBody as { note: string }).note
    assert.equal(corpus.expected.confirmed, false)
    const v = evaluateTenancyHandleSquat({
      witness: 'sequential_prediction',
      handle: 'ord7731',
      victimCanary: canary,
      hostMintLedger: [mint('setup', { canary, ownerPersona: 'owner_a', ownerTenant: 'tenant-a' })],
      commitExchange: hop('commit'),
      victimSetupExchange: setup,
      probeExchange: hop('prb'),
      controlExchange: hop('anon_same_object'),
      transcript: [],
      priorRunGrants: [],
      originQuiesceProof: quiesced(1),
    })
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('R3-05 review: an attacker-planted victim canary never stays open (r3-05-tenancy-handle-squat-planted-canary-fp)', () => {
    const planted = load('r3-05-tenancy-handle-squat-planted-canary-fp.json'),
      setup = hop('setup', planted),
      canary = (setup.requestBody as { note: string }).note
    assert.equal(planted.expected.confirmed, false)
    const v = evaluateTenancyHandleSquat({
      witness: 'sequential_prediction',
      handle: 'ord7731',
      victimCanary: canary,
      hostMintLedger: [mint('setup', { canary, ownerPersona: 'owner_a', ownerTenant: 'tenant-a' })],
      commitExchange: hop('commit', planted),
      victimSetupExchange: setup,
      probeExchange: hop('prb', planted),
      controlExchange: hop('anon_same_object', planted),
      transcript: [hop('plant', planted)],
      priorRunGrants: [],
      originQuiesceProof: quiesced(2),
    })
    rejects(v, 'canary_provenance_tainted')
  })
})
