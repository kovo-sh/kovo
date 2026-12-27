/**
 * C60: `cross_tenant_read_sanitized_subset` reads request payloads only through a sealed `EvidenceView` @kernel.
 *
 * The veto compares request bodies (same-request owner views) and aligns the owner's setup body (derived clones) on
 * the view's raw-wire decode. Raw wire text in any key order or spacing keeps every veto, and so does a body whose
 * payload walk passes its registered ceiling or that repeats a JSON key (last-wins fold, the pre-C60 reading): this
 * post-verdict veto only rejects, so an ambiguous attested body never turns a designed projection into a confirm.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { sanitizedSubsetVeto } from '../src/server/kernel/support/canary-sanitized-subset.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4461'
const CANARY = 'kovo_tc_5c1e9a3b7d2f4086c1e9a3b5d7f20e91'
const LIST = '/api/v1/templates'
const CLONE = `${LIST}/tpl_b1/clone`
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner', auth: 'Bearer ev-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer ev-a' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const card = { id: 'tpl_b1', name: 'quarterly-report', description: CANARY }
const setupFields = {
  name: 'quarterly-report',
  apiToken: 'ev-owner-opaque-1',
  config: {
    region: 'eu-west',
    webhook: { url: 'https://hooks.invalid/b', signing: 'ev-opaque-2' },
  },
}
/** Raw wire text: nested owner secrets first, the canary last, non-canonical spacing (the walk settles at the canary). */
const rawSetup = `{ "config" : ${JSON.stringify(setupFields.config)}, "apiToken":"${setupFields.apiToken}",
  "name": "quarterly-report", "description": "${CANARY}" }`
const blankingClone = {
  id: 'tpl_a9',
  name: 'quarterly-report',
  description: CANARY,
  apiToken: '',
  config: { region: 'eu-west', webhook: { url: 'https://hooks.invalid/b', signing: null } },
}

function cloneInput(setupBody: unknown, cloneBody: unknown = blankingClone): TenancyCanaryInput {
  const create = ex('create', 1, OWNER, 'POST', LIST, 201, card, setupBody)
  const probe = ex('probe', 3, PROBER, 'POST', CLONE, 201, cloneBody, {})
  const anon = ex('anon', 6, null, 'POST', CLONE, 401, { error: 'auth' })
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'create',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [create, probe, anon],
    priorRunGrants: [],
  }
}
const CONFIRMED = { confirmed: true, mode: 'read', reason: 'tenancy_canary_confirmed' }
const vetoOf = (input: TenancyCanaryInput) => sanitizedSubsetVeto(input, CONFIRMED)

test('derived clone: a raw-wire setup body in any key order / spacing still vetoes (view decode is lossless)', () => {
  for (const setup of [rawSetup, { ...setupFields, description: CANARY }]) {
    const v = judgeRecordedTenancy(cloneInput(setup))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  }
})

test('derived clone copying every owner field keeps the confirmed verdict (vulnerable twin) (now an open policy, Tier 2)', () => {
  const verbatim = { id: 'tpl_a9', ...setupFields, description: CANARY }
  const v = judgeRecordedTenancy(cloneInput(rawSetup, verbatim))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('derived clone: a repeated JSON key in the setup body fails closed (no last-wins fold)', () => {
  // The sealed decoder refuses a repeated JSON key (`json_duplicate_key`): the setup response never decodes, so
  // the victim anchor is unprovable and the anchor gate rejects before any field comparison. The verbatim clone
  // rejects on the same gate: a repeated-key setup body is never a confirming anchor.
  const repeated = rawSetup.replace('{ "config"', '{ "apiToken":"ev-shadow", "config"')
  const v = judgeRecordedTenancy(cloneInput(repeated))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'effect_policy_open')
  const verbatim = { id: 'tpl_a9', ...setupFields, description: CANARY }
  const twin = judgeRecordedTenancy(cloneInput(repeated, verbatim))
  assert.equal(twin.confirmed, false, twin.reason)
  assert.equal(twin.rejectedBy, 'effect_policy_open')
})

test('derived clone: a setup payload walk past its registered ceiling still decodes whole and vetoes', () => {
  const bulk = `[${Array.from({ length: 140_000 }, () => '0').join(',')}]`
  const ceiling = rawSetup.replace(/ \}$/, `, "bulk": ${bulk} }`)
  assert.equal(vetoOf(cloneInput(ceiling)).confirmed, false)
})

test('same-request owner view: request bodies compare on the view decode, never on a lossy reading', () => {
  const PATH = '/api/v1/templates/search'
  const shared = { id: 'tpl_b1', tenant_id: 'tenant-b', name: CANARY, description: 'shared' }
  const owner = { ...shared, secret: 'ev-owner-secret', token: 'ev-owner-token' }
  const read = (ownerBody: unknown, probeBody: unknown): TenancyCanaryInput => {
    const anchor = ex('entitled', 1, OWNER, 'GET', `${LIST}/tpl_b1`, 200, owner)
    return {
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'entitled',
        },
      ],
      victimSetupExchange: anchor,
      probeExchange: ex('prb', 2, PROBER, 'GET', PATH, 200, shared, probeBody),
      anonExchanges: [ex('denied', 3, null, 'GET', PATH, 401, { error: 'auth' })],
      controlExchanges: [],
      transcript: [ex('owner2', 4, OWNER, 'GET', PATH, 200, owner, ownerBody)],
      priorRunGrants: [],
    }
  }
  // Same JSON body in another key order / spacing: the owner view is the same request.
  assert.equal(
    vetoOf(read('{ "q" : "tpl", "id":"tpl_b1" }', { id: 'tpl_b1', q: 'tpl' })).confirmed,
    false,
  )
  // A repeated key on either side never binds the decoded operation: never the same request.
  assert.equal(
    vetoOf(read('{"id":"x","id":"tpl_b1","q":"tpl"}', { id: 'tpl_b1', q: 'tpl' })).confirmed,
    true,
  )
  assert.equal(
    vetoOf(read({ id: 'tpl_b1', q: 'tpl' }, '{"id":"x","id":"tpl_b1","q":"tpl"}')).confirmed,
    true,
  )
  // A different body is a different request.
  assert.equal(
    vetoOf(read({ id: 'tpl_b1', q: 'other' }, { id: 'tpl_b1', q: 'tpl' })).confirmed,
    true,
  )
})
