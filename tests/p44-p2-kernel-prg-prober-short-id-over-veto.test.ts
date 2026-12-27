/**
 * P44-P2 `tenancy_canary` read @kernel: the created-object recipient-grant veto (`mintNamesProber`) reads every
 * attested prober identity, a SUB-FLOOR one included (a short integer user id / JWT `sub` such as `3`, a bare login),
 * as a bounded token anywhere in the decoded owner create: a slot value, a list element under any separator, a
 * prefixed element, a query / form / JSON KEY, any header. Only a proven absence lifts it (R3-05 P0s 4997978ff6 /
 * dea28d250f: recall-77ccf7b274 read a sub-floor id only as a whole slot value or one `,` / `;` element, so a map keyed
 * by the prober's id or a `2 3` / `2|3` / `user:3` recipient list confirmed a benign granted read).
 *
 * TP: `3` only inside another id token (`qty=13`, `x-client-build: v3`) is no occurrence, so the noisy create confirms.
 * Rejecting twins: every recipient carrier above, a bounded `3` in free text (`note=Batch 3`, `q=0.3`), the prober's
 * attested mailbox and its tenant ref. Family AU (`scripts/lib/clean-twin-mutators-r305-au-prober-id-carrier.mts`,
 * rule 8) rewrites the confirming corpus TP into every P0 carrier; each mutant must keep the veto.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import type { WithRunGrantCustody } from '../src/server/kernel/causal/run-grant-custody-input.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4452'
const CANARY = 'kovo_tc_6c1e8a3d5b9f42e7a0d4c6b2f8e1a937'
const UNBOUND = 'victim_object_binding_missing'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
/** The host-attested identity values of the prober persona: its numeric JWT `sub` and login email. */
const PROBER_IDS = ['3', 'a@example.test']
/** Owner-create noise that embeds `3` only inside another id token (never a bounded occurrence). */
const NOISE_FORM = 'qty=13&ref=A3B'
const NOISE_HEADERS = { 'x-client-build': 'v3' }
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
  const v = judgeRecordedTenancy(input(r))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('P44-P2 recipient-grant veto: an attested prober id vetoes on every bounded occurrence', () => {
  it('TP: a short attested id `3` only inside other id tokens -> confirms', () => {
    assert.equal(verdictOf({ attested: false }), 'effect_policy_open')
    assert.equal(verdictOf({}), 'effect_policy_open')
  })
  it('FP: the create names the short id as a whole field, list element or header value -> rejects', () => {
    for (const fields of ['to=3', `to=%203&${NOISE_FORM}`, 'to=2%2C3', 'to=2%3B%203'])
      assert.equal(verdictOf({ fields }), 'effect_policy_open', fields)
    assert.equal(verdictOf({ createHeaders: { 'x-recipient': '3' } }), 'effect_policy_open')
  })
  it('FP (P0 dea28d250f): a whitespace-, pipe- or prefix-delimited element still names the prober -> rejects', () => {
    for (const fields of ['to=2%203', 'to=2+3', 'to=2%7C3', 'to=user%3A3', 'to=2%093'])
      assert.equal(verdictOf({ fields }), 'effect_policy_open', fields)
    for (const v of ['2 3', '2|3', 'user:3'])
      assert.equal(verdictOf({ createHeaders: { 'x-recipient': v } }), 'effect_policy_open', v)
  })
  it('FP (P0 4997978ff6): the id only in the key plane or a credential-bearing header -> rejects', () => {
    for (const fields of ['grant%5B3%5D=read', '3=read', 'grant.3=read'])
      assert.equal(verdictOf({ fields }), 'effect_policy_open', fields)
    assert.equal(
      verdictOf({ createHeaders: { cookie: 'sessionid=principal_b; share=3' } }),
      'effect_policy_open',
    )
  })
  it('FP: a bounded token in free text vetoes (no proven absence) -> rejects', () => {
    assert.equal(verdictOf({ fields: 'note=Batch%203' }), 'effect_policy_open')
    assert.equal(verdictOf({ createHeaders: { 'accept-language': 'en;q=0.3' } }), 'effect_policy_open')
  })
  it('FP: a floor identity (mailbox) still vetoes as a bounded token; the tenant ref still vetoes', () => {
    assert.equal(verdictOf({ fields: `note=for%20a%40example.test%20only` }), 'effect_policy_open')
    assert.equal(verdictOf({ fields: 'to=a%40example.test' }), 'effect_policy_open')
    assert.equal(verdictOf({ fields: `to=${PROBER.tenant}` }), 'effect_policy_open')
  })
})

describe('Family AU clean-twin mutants of the confirming P44-P2 TP all keep the veto', () => {
  const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
  const TP = 'r305-p44-p2-prg-lineage-query-selector-tp'
  const load = (id: string): PinnedCorpusCase =>
    JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as PinnedCorpusCase
  const seed = (id: string): FuzzSubject => {
    const { runGrantCustody: _custody, ...input } = corpusTenancyInput(load(id))
    return { kind: 'oracle_input', oracle: 'tenancy_canary', input: structuredClone(input) }
  }
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_au_prober_id_carrier',
  )
  it('registers all four P0 carriers', () => assert.equal(points.length, 4))
  it(`${TP}: the unmutated seed confirms`, () => {
    const s = seed(TP) as { readonly input: TenancyCanaryInput }
    assert.equal(judgeRecordedTenancy(s.input).rejectedBy, 'effect_policy_open')
  })
  for (const p of points)
    it(`${TP}: ${p.variant} rejects`, () => {
      const r = p.mutate(seed(TP))
      assert.equal(r.applied, true, r.applied ? '' : r.reason)
      const input = (r.mutated as { readonly input: TenancyCanaryInput }).input
      const v = judgeRecordedTenancy(input)
      assert.equal(v.confirmed, false, `${p.variant}: confirmed`)
      assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
      assert.equal(p.mutate(r.mutated).applied, false, 'idempotent: a mutant is never re-mutated')
    })
  it('a write-mode seed is skipped', () => {
    const s = seed(TP) as { readonly kind: 'oracle_input'; readonly input: TenancyCanaryInput }
    const write = { ...s, input: { ...s.input, mode: 'write' } } as FuzzSubject
    assert.ok(points.every(p => !p.mutate(write).applied))
  })
})
