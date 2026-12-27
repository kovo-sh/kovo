// @kernel
/**
 * kernel-r305-dj-rg-s1-redirec-99a0e76f6e60-p0-1d5c8bdedd (R3-05 P0 fix-forward pin): DJ-RG S1 narrowed
 * `nestedReadLinked` to whole parsed scalar leaves, which dropped every structural id carrier `sideOf` never parses into
 * a leaf (JSON object keys, form keys, non-JSON bodies) on BOTH the prober side and the proof side. The source fix
 * (`unparsedTexts`, pmr-8f2580029e5e) links those planes by bounded text over `ctx.proof` + the prober side; the sibling
 * suite pins the prober-side carriers. This suite pins the carriers the finding names that it leaves open: the
 * route id as a JSON object key / inside a non-JSON body on a PROOF-side exchange, and as a urlencoded FORM key on a
 * prober hop. Each negative control confirms on the blamed landing (a937914b9c) and vetoes on main. Rung-1 (<1s, zero
 * LLM) through the real `evaluateTenancyCanary` entry point.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4492'
const CANARY = 'kovo_tc_7c1e5a9b3d2f4e6a8c0b1d3f5a7e9c24'
const DOC_ID = 'ln_4Qp7Zk2W'
const DOC_PATH = `/api/v1/loans/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const TEXT_HDR = { 'content-type': 'text/plain' }
const FORM_HDR = { 'content-type': 'application/x-www-form-urlencoded' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_b: { tenant: 'tenant-b', role: 'admin' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}
const body = (json: unknown): Over => ({ responseJson: json, responseBody: JSON.stringify(json) })

interface ProofOver {
  readonly probe?: Over
  readonly anon?: Over
}

function verdict(prior: readonly TenancyCanaryExchange[], proof: ProofOver = {}) {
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
    path: DOC_PATH,
    ...body({ id: DOC_ID, description: CANARY }),
    factLogSeq: 20,
    ...proof.probe,
  })
  const anon = ex('anon', 3, null, {
    path: DOC_PATH,
    status: 401,
    ...body({ error: 'authentication_required' }),
    factLogSeq: 21,
    ...proof.anon,
  })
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
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: ReturnType<typeof verdict>) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

/** An owner-tenant admin (not the prober) reads the nested permissions of role `4`. */
const permsRead = ex('perms', 1, 'admin_b', {
  path: '/api/v1/roles/4/permissions',
  ...body({ role: 'auditor', permissions: ['read', 'export'] }),
  factLogSeq: 4,
})
/** Proof-side carriers: the probe's own record keys its role map by id; the anon denial names it in plain text. */
const probeJsonKey: ProofOver = {
  probe: body({ id: DOC_ID, description: CANARY, roles: { '4': 'auditor' } }),
}
const anonTextBody: ProofOver = {
  anon: { responseHeaders: TEXT_HDR, responseBody: 'sign in to view role [4]' },
}
/** Prober-side form KEY carrier (`grants[4]=on` in a urlencoded body; never a parsed scalar leaf). */
const proberFormKey = ex('me_form', 1, 'admin_a', {
  method: 'POST',
  path: '/api/v1/me/preview',
  requestHeaders: FORM_HDR,
  requestBody: 'grants%5B4%5D=on',
  ...body({ ok: true }),
  factLogSeq: 3,
})
/** Paired TP: proof-side digit `4` only inside JSON prose / a timestamp still confirms. */
const probeProse: ProofOver = {
  probe: body({
    id: DOC_ID,
    description: CANARY,
    note: 'edited 4 days ago',
    at: '2026-04-14T09:41:00Z',
  }),
}

describe('1d5c8bdedd: nested grant-object read links its id through structural carriers on every side', () => {
  it('paired TP: a proof-side digit 4 only inside JSON prose / a timestamp still confirms', () => {
    confirms('proof prose', verdict([permsRead], probeProse))
  })
  it('NC: the route id as a JSON object key in the probe record keeps the prior-grant veto', () => {
    confirms('probe json key, no nested read', verdict([], probeJsonKey))
    vetoes('probe json key', verdict([permsRead], probeJsonKey))
  })
  it('NC: the route id inside a non-JSON proof-side body keeps the prior-grant veto', () => {
    confirms('anon text body, no nested read', verdict([], anonTextBody))
    vetoes('anon text body', verdict([permsRead], anonTextBody))
  })
  it('NC: the route id as a prober urlencoded form key keeps the prior-grant veto', () => {
    confirms('form-key hop alone', verdict([proberFormKey]))
    vetoes('form key', verdict([proberFormKey, permsRead]))
  })
})
