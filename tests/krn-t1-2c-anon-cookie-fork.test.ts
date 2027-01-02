/**
 * @kernel
 * Fork round: a cookie set beside a refusal. An app that hands every signed-out visitor a guest session or a CSRF seed
 * sends `Set-Cookie` with its `401`. On a request broker custody attests as credential-free, for one of the round's own
 * targets, that cookie moves neither the owner's session nor the prober's, so the round stays closed. Every other cookie
 * set in the window (a rotated session, a served page, a redeemed link, an unattested request) still refuses the round.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { HostWireAuthCustody } from '../src/server/core/ports/kernel-host-ports.ts'
import { settleAuthzEffect } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import { evaluateUniverseIsolation } from '../src/server/kernel/authz/universe-isolation.ts'
import { buildAuthzEffectInput } from '../src/server/verify/coding-prove/projector/authz-effect-input.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import type { PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { pinnedCase, pinnedLiveSignature, pinSignature } from './helpers/pinned-case-variant.ts'
import { sealRecordedRound } from './helpers/recorded-role-round.ts'

const ID = 't1-2c-anon-cookie-forged-fp'
const MUTATION = 'in_fork_intervening_mutation'
const OPEN = 'effect_policy_open'
const COOKIE = 'guest=seed-1; Path=/; HttpOnly'

type Custody = NonNullable<PinnedCorpusCase['exchanges'][number]['wireAuthCustody']>
const projected = (custody: HostWireAuthCustody): Custody => ({ kind: 'projected', custody })
const sendAs = brokerWireCustody('t1-2c-anon-cookie-fork')
const url = new URL('https://app-a.example.test/api/docs/1')
const sent = (persona: string | null, headers: Readonly<Record<string, string>>) =>
  sendAs({ persona, headers, url, setCookie: [COOKIE] })
const NO_CREDENTIAL = sent(null, {})
const MEMBER = sent('member_b', { authorization: 'Bearer parity-t12c-member-b' })
const STRAY = sent(null, { authorization: 'Bearer nobody-knows-this' })
const [MEMBER_ATOM] = MEMBER.wireCredentialAtoms

/** One hop as the round records it; `custody` is the broker's sealed attestation (`null`: none reached the kernel). */
interface Hop {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly custody: Custody | null
  readonly sent: Readonly<Record<string, string>>
  readonly answered: Readonly<Record<string, string>>
  readonly text: string
}

/** The core input the production projector builds from `hops`, the prober's identity attested as the live host does. */
function inputOf(hops: readonly Hop[], probeId: string) {
  const exchanges = hops.map((h, i) => ({
    ...{ exchangeId: h.id, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 5 },
    ...{ origin: 'https://app-a.example.test', method: h.method, path: h.target },
    ...{ status: h.status, actorPersona: h.who, actorTenant: h.who && `tenant-${h.who}` },
    ...{ actorRole: h.who && 'member', requestHeaders: h.sent, requestBody: h.body },
    responseHeaders: { 'content-type': 'application/json', ...h.answered },
    responseBody: h.text,
    ...(h.custody ? { wireAuthCustody: h.custody } : {}),
  }))
  const canaries = [...new Set(JSON.stringify(hops).match(/kovo_tc_[0-9a-f]{32}/g))]
  const round = sealRecordedRound({ exchanges, probeId, canaries })
  assert.ok(typeof round !== 'string', String(round))
  const persona = hops.find(h => h.id === probeId)?.who ?? ''
  const identities = new Set([`usr_${persona}`])
  const built = buildAuthzEffectInput(round, { kind: 'attested', persona, identities })
  assert.ok(built.kind === 'input', JSON.stringify(built))
  return built.input
}

/** What the effect core settles `hops` as. */
function settle(hops: readonly Hop[], probeId: string): string {
  const out = settleAuthzEffect(inputOf(hops, probeId))
  if (out.kind !== 'judged') return out.kind
  return out.verdict.confirmed ? 'confirmed' : String(out.verdict.rejectedBy)
}

const pin = pinnedCase(ID)
const targetOf = (id: string): string => pin.exchanges.find(x => x.id === id)!.pathAndQuery
/** A signed-out visitor's refused read of a round target, a cookie set beside the refusal. */
const VISITOR: Hop = {
  ...{ id: 'visitor', who: null, method: 'GET', target: targetOf('prb'), body: null, status: 401 },
  ...{ custody: projected(NO_CREDENTIAL), sent: {}, answered: { 'set-cookie': COOKIE } },
  text: '{"error":"authentication_required"}',
}

const PINNED = pin.exchanges.map((x): Hop => {
  const p = pin.personas.find(c => c.handle === x.persona)
  return {
    ...{ id: x.id, who: x.persona, method: x.method, target: x.pathAndQuery, status: x.status },
    ...{ body: x.requestJson === undefined ? null : JSON.stringify(x.requestJson), text: x.body },
    ...{ sent: p ? { [p.headerName]: p.headerValue } : {}, answered: x.responseHeaders },
    custody: null,
  }
})
/** What the pinned round settles as once its cookie-setting refusal is the visitor's, patched by `over`. */
const settles = (over: Partial<Hop>): string => {
  const at = PINNED.findIndex(h => h.id === 'cookie_refusal')
  return settle(PINNED.with(at, { ...VISITOR, ...over }), 'prb')
}

interface RecordedHop extends Pick<Hop, 'id' | 'who' | 'method' | 'target' | 'body' | 'status'> {
  readonly contentType: string | null
  readonly json: unknown
}
const twinFile = './parity/corpus/r305-ka-w3h2-u17b-value-refusal-fp.json'
const { authzEffectPins } = JSON.parse(
  readFileSync(new URL(twinFile, import.meta.url), 'utf8'),
) as {
  readonly authzEffectPins: readonly {
    readonly id: string
    readonly hops: readonly RecordedHop[]
  }[]
}
const TWIN = authzEffectPins
  .find(p => p.id === 'tp-path-object-refused')!
  .hops.map(({ contentType, json, ...h }): Hop => {
    const sid: Record<string, string> = h.who === null ? {} : { cookie: `sid=${h.who}` }
    const sent = contentType === null ? sid : { ...sid, 'content-type': contentType }
    return { ...h, sent, answered: {}, custody: null, text: JSON.stringify(json) }
  })
/** The recorded foreign write that confirms, with `extra` right after the owner's plant. */
const twinWith = (...extra: readonly Hop[]): readonly Hop[] =>
  TWIN.flatMap(h => (h.id === 'plant' ? [h, ...extra] : [h]))
const settlesTwin = (...extra: readonly Hop[]): string => settle(twinWith(...extra), 'probe')

/** The closed-round verdict on the same round, as the effect core asks for it. */
function isolationOf(hops: readonly Hop[]) {
  const { round, claim } = inputOf(hops, 'probe')
  const result = evaluateUniverseIsolation({ ...round, effect: claim.effect })
  return { kind: result.kind, openedBy: 'openedBy' in result ? result.openedBy : [], round }
}

describe('fork round: a cookie set beside a refusal', () => {
  it('FP: the pinned session rotation beside an authenticated 403 refuses the round', () => {
    assert.equal(pinnedLiveSignature(pin), `authz_effect/${MUTATION}`)
    assert.equal(settle(PINNED, 'prb'), MUTATION)
    assert.equal(pinSignature(ID).signature, `authz_effect/${MUTATION}`)
  })

  for (const status of [401, 403, 404])
    it(`a credential-free ${status} on a round target keeps the round closed`, () => {
      for (const arm of ['prb', 'owner_read', 'own_read'])
        assert.equal(settles({ status, target: targetOf(arm) }), OPEN, arm)
    })

  it('TP twin: the recorded foreign write confirms across the signed-out 401', () => {
    const visitor = { ...VISITOR, target: '/api/notes/nt_b0bfresh' }
    assert.equal(settlesTwin(), 'confirmed')
    assert.equal(settlesTwin(visitor), 'confirmed')
    assert.equal(isolationOf(twinWith(visitor)).kind, 'isolated')
    const unattested = { ...visitor, custody: null }
    assert.equal(settlesTwin(unattested), MUTATION, 'unattested')
    const { openedBy, round } = isolationOf(twinWith(unattested))
    assert.deepEqual(openedBy, [round.view.ref('visitor')], 'the visitor alone opens the round')
    const credentialed = { ...visitor, custody: projected(STRAY) }
    assert.equal(settlesTwin(credentialed), MUTATION, 'credentialed')
  })

  it('TP twin: a noisy signed-out visit beside the header check still confirms', () => {
    const visitor = { ...VISITOR, target: '/api/notes/nt_b0bfresh' }
    const noisy: Partial<Hop> = {
      answered: { 'content-type': 'application/json; charset=utf-8', 'set-cookie': COOKIE },
      text: '{"error":"sign in","_id":7,"at":"2026-12-25T10:15:30Z","left":"100%"}',
    }
    for (const status of [401, 403, 404])
      assert.equal(settlesTwin({ ...visitor, ...noisy, status }), 'confirmed', String(status))
    const again = { ...visitor, ...noisy, id: 'visitor_again' }
    assert.equal(settlesTwin(visitor, again), 'confirmed', 'two visits')
    const named = { ...visitor, sent: { 'x-app-session': 'member-b-in-run' } }
    assert.equal(settlesTwin(named), MUTATION, "the same round with an app's session header")
  })

  const hops: Readonly<Record<string, Partial<Hop>>> = {
    'a credentialed request': {
      ...{ who: 'member_b', status: 403, custody: projected(MEMBER) },
      sent: { authorization: 'Bearer parity-t12c-member-b' },
    },
    'a persona label over credential-free custody': { who: 'member_b', status: 403 },
    'a stray cookie header': { sent: { cookie: 'sid=1' } },
    'an empty cookie header': { sent: { cookie: '' } },
    'a stray authorization header': { sent: { authorization: 'Bearer x' } },
    "an app's own session header": { sent: { 'x-app-session': 'member-b-in-run' } },
    'an invite header the round never sent': { sent: { 'x-invite-code': '48192' } },
    'a credential header the broker lists no atom for': { sent: { 'private-token': 'member-b' } },
    'a masked header': { sent: { 'x-app-session': '[masked]' } },
    'a served 200': { status: 200 },
    'a 410': { status: 410 },
    'a path the round never read': { target: '/api/invites/inv_1/accept' },
    'a query the round never read': { target: `${targetOf('prb')}?accept=1` },
    'a Location': { answered: { 'set-cookie': COOKIE, location: '/login' } },
    'a Refresh': { answered: { 'set-cookie': COOKIE, refresh: '0; url=/login' } },
  }
  for (const [name, over] of Object.entries(hops))
    it(`FP: ${name} refuses the round`, () => assert.equal(settles(over), MUTATION))

  const custodies: Readonly<Record<string, Custody | null>> = {
    'no custody': null,
    'unprojected custody': { kind: 'unprojected', reason: 'broker_unprojected' },
    "the prober's credential": projected({
      ...NO_CREDENTIAL,
      wireCredentialAtoms: MEMBER.wireCredentialAtoms,
    }),
    'an unknown credential': projected(STRAY),
    'a repeated credential atom': projected({
      ...STRAY,
      wireCredentialAtoms: [...STRAY.wireCredentialAtoms, ...STRAY.wireCredentialAtoms],
    }),
    'a withheld credential': projected({
      ...NO_CREDENTIAL,
      livenessAblatedAtomHmac: MEMBER_ATOM!.valueHmac,
    }),
    'a bound persona': projected(MEMBER),
  }
  for (const [name, custody] of Object.entries(custodies))
    it(`FP: ${name} behind an anonymous label refuses the round`, () =>
      assert.equal(settles({ custody }), MUTATION))
})
