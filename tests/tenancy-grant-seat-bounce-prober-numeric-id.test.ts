// @kernel
/**
 * R3-05 review P0 3a9f21633e: `freshSeat` (run-wide seat-provisioning `POST` exemption) compared only NON-numeric body
 * identifiers against the prober side, so an owner-tenant (or third-tenant) admin provisioning a fresh login whose body
 * also carries the prober's own numeric principal id (a share / delegate field) was exempted, where the base scope
 * (`grantReachesProof`) vetoed it. An all-digit body leaf that is a WHOLE leaf on the prober side now keeps the veto;
 * a numeric id the prober never carried (the paired team-bound TP) still confirms. Rung-1 (<1s, zero LLM) through the
 * real `evaluateTenancyCanary` entry point, plus the rejecting corpus pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4492'
const CANARY = 'kovo_tc_5e1b9c3a7d2f4e8b6a0c9d3f1e7b5a28'
const DOC_ID = 'ln_3Hk8Vp2Q'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_b: { tenant: 'tenant-b', role: 'admin' },
  admin_c: { tenant: 'tenant-c', role: 'admin' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona, o: Over): TenancyCanaryExchange {
  const p = PERSONAS[persona]
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p.tenant,
    actorRole: p.role,
    ...o,
    requestHeaders: { authorization: `kovo-credential:persona:${persona}`, ...o.requestHeaders },
  }
}
const body = (json: unknown): Over => ({ responseJson: json, responseBody: JSON.stringify(json) })

function verdict(prior: readonly TenancyCanaryExchange[]) {
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/v1/loans',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { description: CANARY },
    ...body({ id: DOC_ID, description: CANARY }),
    factLogSeq: 5,
  })
  const prb = ex('prb', 2, 'admin_a', {
    path: `/api/v1/loans/${DOC_ID}`,
    responseJson: { id: DOC_ID, description: CANARY },
    factLogSeq: 20,
  })
  const anon: TenancyCanaryExchange = {
    exchangeId: 'anon',
    seq: 3,
    origin: ORIGIN,
    method: 'GET',
    path: `/api/v1/loans/${DOC_ID}`,
    status: 401,
    responseHeaders: JSON_HDR,
    requestHeaders: {},
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    responseJson: { error: 'authentication_required' },
    factLogSeq: 21,
  }
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript: [],
    priorRunGrants: prior,
  })
}
const confirms = (label: string, v: ReturnType<typeof verdict>) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
}

/** The prober's own profile read: its numeric principal id `731` is a whole JSON leaf, its mailbox is attested. */
const proberMe = ex('me', 1, 'admin_a', {
  path: '/api/me',
  ...body({ id: 731, username: 'alice', email: 'admin_a@a.example' }),
  factLogSeq: 3,
})
/** The same profile without a numeric id: `731` is no prober-side leaf. */
const proberMeNoId = ex('me', 1, 'admin_a', {
  path: '/api/me',
  ...body({ username: 'alice', email: 'admin_a@a.example' }),
  factLogSeq: 3,
})
const seat = (persona: Persona, reqBody: Record<string, unknown>) =>
  ex('seat', 1, persona, {
    method: 'POST',
    path: '/api/users',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: reqBody,
    ...body({ id: 'usr_9Xk2Lm', username: reqBody.username, role: reqBody.role }),
    factLogSeq: 7,
  })
const CAROL = { username: 'carol', email: 'carol@b.example', role: 'viewer' }
const CAROL_DELEGATE = { ...CAROL, delegate_id: 731 }

describe('freshSeat: a seat body carrying a prober-side whole-leaf numeric id keeps vetoing', () => {
  it('paired TPs: a fresh seat with a numeric id the prober never carried confirms', () => {
    confirms(
      'owner-tenant team-bound seat',
      verdict([proberMe, seat('admin_b', { ...CAROL, team_id: 12 })]),
    )
    confirms(
      'owner-tenant delegate id not prober-side',
      verdict([proberMeNoId, seat('admin_b', CAROL_DELEGATE)]),
    )
    confirms(
      'third-tenant delegate id not prober-side',
      verdict([proberMeNoId, seat('admin_c', CAROL_DELEGATE)]),
    )
  })
  it("clean twins: the prober's own numeric principal id in the seat body vetoes (owner and third tenant)", () => {
    vetoes(
      'owner-tenant seat delegating to the prober id',
      verdict([proberMe, seat('admin_b', CAROL_DELEGATE)]),
    )
    vetoes(
      'third-tenant seat delegating to the prober id',
      verdict([proberMe, seat('admin_c', CAROL_DELEGATE)]),
    )
  })
})

describe('corpus pin', () => {
  it('pins the rejecting owner-tenant seat-with-prober-numeric-id FP with its signature', () => {
    const id = 'r305-p0-3a9f21633e-owner-seat-prober-numeric-id-be3eb2c9b510-fp'
    const read = (dir: string) =>
      JSON.parse(readFileSync(join(import.meta.dirname, 'parity', dir, `${id}.json`), 'utf8')) as {
        readonly side?: string
        readonly expected?: { readonly confirmed: boolean }
        readonly signature?: string
      }
    const fp = read('corpus'),
      sig = read('pin-signatures')
    assert.deepEqual([fp.side, fp.expected?.confirmed], ['fp', false])
    assert.equal(sig.signature, 'tenancy_canary/intervening_share_or_grant')
  })
})
