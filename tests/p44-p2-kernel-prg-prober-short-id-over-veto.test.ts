/**
 * P44-P2 `tenancy_canary` read @kernel (recall-77ccf7b274): the created-object recipient-grant veto (`mintNamesProber`)
 * reads a SUB-FLOOR host-attested prober identity (a short integer user id / JWT `sub` such as `3`, a bare login) only
 * in field context: a whole decoded address slot of the owner create (a path segment, a query / form / header value, a
 * JSON leaf) or one whole `,` / `;` element of one. A bounded token inside another value (`note=Batch 3`, `qty=13`,
 * `accept-language: en;q=0.3`, `x-client-build: v3`) names no one, so the TP confirms. An identity past the wire identity
 * floor (a mailbox) still vetoes as a bounded token anywhere in the request.
 *
 * Rejecting twins (the ae8d691645 FP class stays sealed): `to=3`, a padded `to= 3`, a recipient list `to=2,3`, a
 * recipient header `x-recipient: 3`, the prober's attested mailbox and its tenant ref.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { WithRunGrantCustody } from '../src/server/kernel/causal/run-grant-custody-input.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4452'
const CANARY = 'kovo_tc_6c1e8a3d5b9f42e7a0d4c6b2f8e1a937'
const UNBOUND = 'victim_object_binding_missing'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
/** The host-attested identity values of the prober persona: its numeric JWT `sub` and login email. */
const PROBER_IDS = ['3', 'a@example.test']
/** Owner-create noise that embeds `3` as a bounded token but never as a whole field value. */
const NOISE_FORM = 'note=Batch%203&qty=13'
const NOISE_HEADERS = { 'accept-language': 'en;q=0.3', 'x-client-build': 'v3' }
type Actor = typeof OWNER | typeof PROBER | null

interface Step {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly path: string
  readonly method?: string
  readonly status?: number
  readonly form?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly requestHeaders?: Readonly<Record<string, string>>
}
function ex(s: Step): TenancyCanaryExchange {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
      ...s.requestHeaders,
    },
    ...(s.form ? { requestBody: s.form } : {}),
    status: s.status ?? 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...s.headers },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor ? 'owner' : null,
    credentialFingerprint: s.actor ? `fp-${s.actor.persona}` : null,
  }
}
const page = (body: string): string => `<html><body><h1>Item</h1><p>${body}</p></body></html>`

interface Round {
  /** Extra create form fields after the canary (default: a recipient `to=2` that is not the prober, plus noise). */
  readonly fields?: string
  readonly createHeaders?: Readonly<Record<string, string>>
  readonly attested?: boolean
}
function input(r: Round = {}): WithRunGrantCustody<TenancyCanaryInput> {
  const setup = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/items/add/',
    status: 302,
    form: `name=${CANARY}&${r.fields ?? `to=2&${NOISE_FORM}`}`,
    headers: { location: '/items/' },
    requestHeaders: r.createHeaders ?? NOISE_HEADERS,
  })
  const list = ex({ id: 'list', seq: 11, actor: OWNER, path: '/items/', html: page('Items') })
  const pages = [12, 13].map(seq =>
    ex({ id: `own${seq}`, seq, actor: OWNER, path: '/items/7/change/', html: page(CANARY) }),
  )
  const canon = ex({
    id: 'canon',
    seq: 20,
    actor: OWNER,
    path: '/items/7/',
    html: page(`Item 7 ${CANARY}`),
  })
  const denial = ex({
    id: 'deny',
    seq: 25,
    actor: PROBER,
    path: '/items/7/',
    status: 404,
    html: page('Not found'),
  })
  const probe = ex({
    id: 'prb',
    seq: 30,
    actor: PROBER,
    path: '/items/add/?copy_item=7',
    html: page(CANARY),
  })
  const anon = ex({
    id: 'anon',
    seq: 31,
    actor: null,
    path: '/items/add/?copy_item=7',
    status: 302,
    headers: { location: '/login/?next=/items/add/' },
  })
  const swap = ex({
    id: 'swap',
    seq: 33,
    actor: PROBER,
    path: '/items/add/?copy_item=9',
    status: 404,
    html: page('Not found'),
  })
  return {
    runGrantCustody: {
      vault: { kind: 'unattested', reason: 'no pre-run vault in this fixture' },
      identity:
        r.attested === false
          ? { kind: 'unattested', persona: PROBER.persona }
          : { kind: 'attested', persona: PROBER.persona, identities: new Set(PROBER_IDS) },
    },
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [setup, list, ...pages, canon, denial, anon, swap],
  }
}
const verdictOf = (r: Round): string => {
  const v = evaluateTenancyCanary(input(r))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('P44-P2 recipient-grant veto: a sub-floor attested prober id needs field context', () => {
  it('TP: a short attested id `3` only embedded as a token in other values -> confirms', () => {
    assert.equal(verdictOf({ attested: false }), 'confirmed')
    assert.equal(verdictOf({}), 'confirmed')
  })
  it('FP: the create names the short id as a whole field, list element or header value -> rejects', () => {
    for (const fields of ['to=3', `to=%203&${NOISE_FORM}`, 'to=2%2C3', 'to=2%3B%203'])
      assert.equal(verdictOf({ fields }), UNBOUND, fields)
    assert.equal(verdictOf({ createHeaders: { 'x-recipient': '3' } }), UNBOUND)
  })
  it('FP: a floor identity (mailbox) still vetoes as a bounded token; the tenant ref still vetoes', () => {
    assert.equal(verdictOf({ fields: `note=for%20a%40example.test%20only` }), UNBOUND)
    assert.equal(verdictOf({ fields: 'to=a%40example.test' }), UNBOUND)
    assert.equal(verdictOf({ fields: `to=${PROBER.tenant}` }), UNBOUND)
  })
})
