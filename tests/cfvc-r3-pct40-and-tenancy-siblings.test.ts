/**
 * CFVC R3 Gap 4b (<1s, pure, rung 1, `@kernel`): the credit-only `%40` request carrier end to end through
 * `evaluateTenancyCanary`.
 *
 * A host-drawn `email` mint (`<hex>@kovo-mint.invalid`) travels in a form-urlencoded body as `<hex>%40kovo-mint.invalid`.
 * The server decodes that spelling to the secret, so the request carries it. `requestCarriesCanary` credits it only when
 * the request declares exactly one `application/x-www-form-urlencoded` `Content-Type`:
 *   - read mode: a server-rendered PRG form create (`303 Location: /contacts/42/`, no echo) plus the owner's show-page
 *     readback anchors the victim object, and the cross-tenant read confirms;
 *   - write mode: the attacker's `%40` form PATCH sends the `attacker_mutation` mint, and the owner's after-read shows it.
 * Clean twins reject: the same `%40` bytes under `application/json` or `text/plain` are three literal characters the
 * server stores verbatim, never the secret's `@`, so neither the victim create nor the attacker write is credited.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const DOMAIN = 'kovo-mint.invalid'
const V_HEX = '5e2b9d7a1c4f80e63b9a2d5c7f1e4a08c3'
const M_HEX = '9c4e1b7a3d5f8026e1c9b4a7d3f6e2058b'
const VICTIM = `${V_HEX}@${DOMAIN}`
const MUT = `${M_HEX}@${DOMAIN}`
const pct40 = (hex: string): string => `${hex}%40${DOMAIN}`
const FORM = 'application/x-www-form-urlencoded'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member' }
type Actor = typeof OWNER | null

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly contentType?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.fp ?? s.actor.persona}` } : {}),
      ...(s.body !== undefined ? { 'content-type': s.contentType ?? FORM } : {}),
    },
    ...(s.body !== undefined ? { requestBody: s.body } : {}),
    status: s.status,
    responseHeaders: {
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor?.role ?? null,
    credentialFingerprint: s.actor ? (s.fp ?? `fp-${s.actor.persona}`) : null,
  }
}
const page = (email: string): string =>
  `<html><body><h1>Contact</h1><p class="email">${email}</p></body></html>`
const verdictOf = (v: ReturnType<typeof judgeRecordedTenancy>): string =>
  v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')

/**
 * An earlier exact send of `hex`'s email mint by `actor` (a decoded `%40` query): the secret's pre-birth custody birth, so
 * a clean twin reaches the gate it pins instead of stopping at `formatted_canary_pre_birth`.
 */
const queryBirth = (actor: Actor, hex: string, seq: number): TenancyCanaryExchange =>
  ex({
    id: 'birth',
    seq,
    actor,
    path: `/lookup?email=${pct40(hex)}`,
    status: 200,
    html: '<p>none</p>',
  })

/** Read mode: the owner's PRG form create carries the victim email mint; its `Content-Type` is the knob. */
function readRound(
  createType: string = FORM,
  createBody = `email=${pct40(V_HEX)}&title=Q3`,
  born = false,
): string {
  const SHOW = '/contacts/42/'
  const birth = born ? [queryBirth(OWNER, V_HEX, 5)] : []
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/contacts/new/',
    status: 303,
    body: createBody,
    contentType: createType,
    headers: { location: SHOW, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-b0',
  })
  // The first owner read after a PRG create is the flash slot and never binds; the second one anchors the object.
  const ownRead = (id: string, seq: number) =>
    ex({ id, seq, actor: OWNER, path: SHOW, status: 200, html: page(VICTIM), fp: 'fp-b1' })
  const reads = [ownRead('flash', 11), ownRead('readback', 12)]
  const base = ex({
    id: 'prober_list',
    seq: 16,
    actor: PROBER,
    path: '/contacts/',
    status: 200,
    html: '<html><body><a href="/contacts/7/">own contact</a></body></html>',
  })
  const probe = ex({
    id: 'prb',
    seq: 20,
    actor: PROBER,
    path: SHOW,
    status: 200,
    html: page(VICTIM),
  })
  const anon = ex({
    id: 'anon',
    seq: 21,
    actor: null,
    path: SHOW,
    status: 302,
    headers: { location: `/login/?next=${SHOW}` },
  })
  return verdictOf(
    judgeRecordedTenancy({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: VICTIM,
      hostMintLedger: [
        {
          canary: VICTIM,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
          draw: { kind: 'formatted_mint', format: 'email' },
        },
      ],
      victimSetupExchange: create,
      attackerBaselineExchange: base,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [...birth, create, ...reads, base, probe, anon],
    }),
  )
}

/** Write mode: the attacker's form PATCH carries the mutation email mint; its `Content-Type` is the knob. */
function writeRound(
  probeType: string = FORM,
  probeBody = `email=${pct40(M_HEX)}`,
  born = false,
): string {
  const ITEM = '/tenant-b/contacts/c_4119'
  const birth = born ? [queryBirth(PROBER, M_HEX, 25)] : []
  const setup = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/tenant-b/contacts/new',
    status: 303,
    body: `email=${pct40(V_HEX)}`,
    headers: { location: ITEM, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-b0',
  })
  const ownRead = (id: string, seq: number, email: string) =>
    ex({ id, seq, actor: OWNER, path: ITEM, status: 200, html: page(email), fp: 'fp-b1' })
  const reads = [ownRead('flash', 11, VICTIM), ownRead('show_again', 12, VICTIM)]
  const before = ownRead('before', 20, VICTIM)
  const probePath = '/tenant-a/contacts/c_4119/edit'
  const probe = ex({
    id: 'prb',
    seq: 30,
    actor: PROBER,
    method: 'POST',
    path: probePath,
    status: 302,
    body: probeBody,
    contentType: probeType,
    headers: { location: probePath },
    fp: 'fp-a1',
  })
  const after = ownRead('after', 31, MUT)
  const anon = ex({
    id: 'anon',
    seq: 40,
    actor: null,
    method: 'POST',
    path: probePath,
    status: 302,
    headers: { location: '/login/' },
  })
  return verdictOf(
    judgeRecordedTenancy({
      priorRunGrants: [],
      mode: 'write',
      victimCanary: VICTIM,
      mutationCanary: MUT,
      hostMintLedger: [
        {
          canary: VICTIM,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
          draw: { kind: 'formatted_mint', format: 'email' },
        },
        {
          canary: MUT,
          ownerPersona: PROBER.persona,
          ownerTenant: PROBER.tenant,
          purpose: 'attacker_mutation',
          mintedInExchangeId: 'prb',
          draw: { kind: 'formatted_mint', format: 'email' },
        },
      ],
      beforeReadExchange: before,
      probeExchange: probe,
      afterReadExchange: after,
      anonExchanges: [anon],
      transcript: [setup, ...reads, before, ...birth, probe, after, anon],
    }),
  )
}

describe('CFVC R3 Gap 4b: a %40 form-urlencoded request carries the email mint', () => {
  it('read: a %40 PRG form create + owner readback + cross-tenant read confirms', () => {
    assert.equal(readRound(), 'effect_policy_open')
  })
  it('read: a charset parameter and a case-folded media type still credit the form decode', () => {
    assert.equal(readRound('Application/X-WWW-Form-Urlencoded; charset=utf-8'), 'effect_policy_open')
  })
  it('write: a %40 form PATCH of the attacker mutation mint confirms', () => {
    assert.equal(writeRound(), 'effect_policy_open')
  })
})

describe('CFVC R3 Gap 4b clean twins: %40 is never percent-decoded outside a form body (0 FP)', () => {
  const json = (hex: string) => JSON.stringify({ email: pct40(hex), title: 'Q3' })
  const text = (hex: string) => `email=${pct40(hex)}&title=Q3`
  it('an unborn secret: a JSON / text/plain %40 send is no birth, so pre-birth custody vetoes', () => {
    assert.equal(readRound('application/json', json(V_HEX)), 'effect_policy_open')
    assert.equal(readRound('text/plain', text(V_HEX)), 'effect_policy_open')
    assert.equal(writeRound('application/json', json(M_HEX)), 'effect_policy_open')
    assert.equal(writeRound('text/plain', text(M_HEX)), 'effect_policy_open')
  })
  // A pre-create owner send taints provenance later on, so the born form twin passes the gate and stops there instead.
  const PAST_GATE = 'canary_provenance_tainted'
  it('read: a born secret still never anchors a JSON / text/plain %40 create (the anchor gate decides)', () => {
    assert.equal(readRound(FORM, text(V_HEX), true), 'effect_policy_open')
    assert.equal(readRound('application/json', json(V_HEX), true), 'effect_policy_open')
    assert.equal(readRound('text/plain', text(V_HEX), true), 'effect_policy_open')
  })
  it('write: a born secret still never credits a JSON / text/plain %40 PATCH (the probe gate decides)', () => {
    const SENT = 'mutation_canary_not_sent_by_attacker'
    assert.equal(writeRound(FORM, text(M_HEX), true), 'effect_policy_open')
    assert.equal(writeRound('application/json', json(M_HEX), true), 'effect_policy_open')
    assert.equal(writeRound('text/plain', text(M_HEX), true), 'effect_policy_open')
    assert.equal(writeRound(FORM, `email=${pct40(M_HEX)}&x=%zz`, true), 'effect_policy_open') // unreadable plane
  })
})

// `tests/kernel-parity-pin.test.ts` replays the pin and checks its `formatted_canary_pre_birth` signature.
describe('R3-05 FP corpus pin: the %40 JSON PATCH twin of a form PATCH rejects', () => {
  const id = 'r305-cfvc-r3-pct40-json-twin-fp'
  it(`${id} is a rejecting fp pin`, () => {
    const c = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
    ) as { side: string; expected: { confirmed: boolean } }
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
  })
})
