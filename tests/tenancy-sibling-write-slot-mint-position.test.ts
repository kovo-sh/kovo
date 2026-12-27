/**
 * TENANCY-SIBLING-SLOT-WRITE same-kind-of-value witness (R3-05 post-merge P0 3386e6aea0): a byte-identical principal_b create
 * also issues values that are not object addresses (share codes, invite numbers). The sibling `x` is exempt only when it sits in
 * the x-mint's response exactly where `vid` sits in the vid-mint's; a capability field of the same create keeps redeeming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4472'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', cred: 'Bearer parity-swpos-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', cred: 'Bearer parity-swpos-member-a' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

const V_CANARY = 'kovo_tc_5d2b8f1a7c3e9b4d6a0f2c8e1b7d3a9f',
  X_CANARY = 'kovo_tc_9e4a1c7b3f5d8a2e6c0b4f9d1a7e3c5b',
  Z_CANARY = 'kovo_tc_3a8d1f6b9c2e7a4d0f5b8c1e6a3d9f2b',
  MUT = 'kovo_tc_2c7e9a4f1b8d3e6a0c5f7b2d9e1a4c8f',
  MUT_X = 'kovo_tc_6f1d3b8e0a5c7f2b9d4e1a6c8b3f0d7e',
  X = 9093001,
  VID = 9093002

function ex(id: string, fl: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p ? { credentialFingerprint: `fp-${persona}` } : {}),
    ...o,
    requestHeaders: { ...(p ? { authorization: p.cred } : {}), ...o.requestHeaders },
  }
}
const mint = (id: string, fl: number, canary: string, responseJson: unknown, o: Over = {}) =>
  ex(id, fl, 'owner_b', {
    method: 'POST',
    path: '/api/notes',
    status: 201,
    requestBody: { title: canary },
    responseJson,
    ...o,
  })

/** principal_b's creates: `mintX` mints the sibling, `mintVid` the probed note; the prober's run-wide hop PATCHes `/api/notes/<X>`. */
function input(
  mintX: TenancyCanaryExchange,
  mintVidJson: unknown,
  extra: readonly TenancyCanaryExchange[] = [],
  readJson: unknown = mintVidJson,
) {
  const hop = ex('hop', 4, 'member_a', {
    method: 'PATCH',
    path: `/api/notes/${X}`,
    status: 204,
    requestBody: { title: MUT_X },
  })
  const read = (id: string, fl: number, title: string) =>
    ex(id, fl, 'owner_b', {
      path: `/api/notes/${VID}`,
      responseJson: { ...(readJson as object), title },
    })
  const i: TenancyCanaryInput = {
    mode: 'write',
    victimCanary: V_CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: V_CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'mint_vid',
      },
      {
        canary: MUT,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: read('before', 11, V_CANARY),
    probeExchange: ex('prb', 12, 'member_a', {
      method: 'PATCH',
      path: `/api/notes/${VID}`,
      status: 204,
      requestBody: { title: MUT },
    }),
    afterReadExchange: read('after', 13, MUT),
    anonExchanges: [
      ex('anon', 14, null, {
        method: 'PATCH',
        path: `/api/notes/${VID}`,
        status: 401,
        requestBody: { title: MUT },
        responseJson: { error: 'authentication_required' },
      }),
    ],
    controlExchanges: [],
    transcript: [mint('mint_vid', 10, V_CANARY, mintVidJson)],
    priorRunGrants: [mintX, ...extra, hop],
  }
  return judgeRecordedTenancy(i)
}
const confirms = (v: ReturnType<typeof judgeRecordedTenancy>, label: string) =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (v: ReturnType<typeof judgeRecordedTenancy>, label: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

describe('TENANCY-SIBLING-SLOT-WRITE: x must sit in the sibling mint exactly where vid sits', () => {
  it('a sibling id in the id slot is exempt (equal numeric fields beside it)', () => {
    confirms(
      input(mint('mint_x', 2, X_CANARY, { id: X, kind: 1, title: X_CANARY }), {
        id: VID,
        kind: 1,
        title: V_CANARY,
      }),
      'same-slot sibling',
    )
  })

  it('a numeric kind discriminator swapped between the mints still redeems (P0 c29114c84e)', () => {
    // Entries ordered by value: x is the capability (kind 2) and sorts first in its create; vid is the object id (kind 1)
    // and sorts first in its own. Blanking every decimal made both responses one shape; the discriminators stay verbatim.
    vetoes(
      input(
        mint('mint_x', 2, X_CANARY, {
          entries: [
            { kind: 2, value: X },
            { kind: 1, value: 9093011 },
          ],
          title: X_CANARY,
        }),
        {
          entries: [
            { kind: 1, value: VID },
            { kind: 2, value: 9093012 },
          ],
          title: V_CANARY,
        },
        [],
        { id: VID, title: V_CANARY },
      ),
      'swapped discriminator',
    )
  })

  it('any other number that differs between the mints fails closed (slot ambiguity)', () => {
    vetoes(
      input(mint('mint_x', 2, X_CANARY, { id: X, seq: 41, title: X_CANARY }), {
        id: VID,
        seq: 42,
        title: V_CANARY,
      }),
      'differing non-token number',
    )
  })

  it('a numeric capability field of the same create still redeems (P0 3386e6aea0)', () => {
    vetoes(
      input(mint('mint_x', 2, X_CANARY, { id: 9093011, pin: X, title: X_CANARY }), {
        id: VID,
        pin: 9093012,
        title: V_CANARY,
      }),
      'pin in the vid slot',
    )
  })

  it('x issued only in a response header while vid is issued in the body still redeems', () => {
    vetoes(
      input(
        mint(
          'mint_x',
          2,
          X_CANARY,
          { title: X_CANARY },
          {
            responseHeaders: { 'content-type': 'application/json', 'x-invite': String(X) },
          },
        ),
        { id: VID, title: V_CANARY },
      ),
      'header-issued x',
    )
  })

  it('a third same-op create issuing x in a capability field keeps x a redeemer', () => {
    vetoes(
      input(
        mint('mint_x', 2, X_CANARY, { id: X, pin: 9093021, title: X_CANARY }),
        { id: VID, pin: 9093022, title: V_CANARY },
        [mint('mint_z', 3, Z_CANARY, { id: 9093023, pin: X, title: Z_CANARY })],
      ),
      'capability issuer beside the sibling mint',
    )
  })
})
