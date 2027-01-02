// @kernel
/**
 * recall-533a24d64a: a Flight denial row with an explicit 403 status whose message / error text is the bare word
 * "Unauthorized" may be an authorization refusal. Every row that names a dead session beside, or instead of, the 403
 * keeps rejecting.
 *
 * P0 kernel-r305-recall-533a24d64-e6372120f5df-p0-3bea5cea61: the same row may only ask for a sign-in, so it controls an
 * authenticated terminal only when the control provably sent the live credential the terminal succeeded with: sealed
 * persona-vault custody of every credential sent. Labels, recorded credentials and jar values prove nothing. Clean-twin Family BA.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'
import { type HostTranscriptEntry, signHostRecord } from '../src/server/composite-receipt.ts'
import { readNextActionResponse } from '../src/server/core/http/next-flight.ts'
import { isBoundProtocolSemanticDenial } from '../src/server/kernel/support/protocol-entry-codec.ts'
import type { HostWireAuthCustody } from '../src/server/core/ports/kernel-host-ports.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'

const KEY = 'flight-explicit-403-unauthorized-control-key-0123456789'
const ACTION = '40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const FLIGHT = { 'content-type': 'text/x-component; charset=utf-8' }
const flight = (row: string): string => `0:["$@1",["dev",null]]\n1:${row}\n`

type Wire = HostWireAuthCustody | { readonly recorded: Readonly<Record<string, string>> }
const custodyOf = brokerWireCustody('flight-403-run')
const sealed = (cookie: string, persona: string | null = 'principal_a'): HostWireAuthCustody =>
  custodyOf({
    persona,
    headers: { cookie },
    url: new URL('https://app-a.test/notes'),
    setCookie: [],
  })

/** `wire`: sealed custody (the broker strips its credentials), or the bare recorded credential headers. */
function entry(id: string, arm: ImpactStep['arm'], at: number, wire: Wire, row: string) {
  const step: ImpactStep = {
    id,
    arm,
    method: 'POST',
    status: 200,
    route: '/notes',
    pathAndQuery: '/notes',
    actor: {
      handle: 'principal_a',
      role: null,
      tenant: null,
      auth: 'cookie',
      sameSite: 'Lax',
    },
    body: flight(row),
    requestJson: [{ noteId: 'note_b_7f3c2a' }],
    requestHeaders: {
      'next-action': ACTION,
      ...('recorded' in wire ? wire.recorded : {}),
    },
    responseHeaders: FLIGHT,
  }
  const rec: HostTranscriptEntry = {
    exchangeId: id,
    origin: 'https://app-a.test',
    step,
    timestampMs: at,
    actorPersona: 'principal_a',
    cleanSession: true,
    ...('recorded' in wire ? {} : { wireAuthCustody: wire }),
  }
  return { ...rec, hostSignature: signHostRecord(rec, KEY) }
}

const OWN = sealed('NEXT_LOCALE=en; sid=own-a')
const cookie = (value: string): Wire => ({ recorded: { cookie: value } })
const bearer = (token: string, extra: Readonly<Record<string, string>> = {}): Wire => ({
  recorded: { authorization: `Bearer ${token}`, ...extra },
})
/** The vault contributed only the locale cookie; the `sid` beside it is an in-run jar value. */
const JAR_GUEST: HostWireAuthCustody = {
  ...OWN,
  hostPersonaBinding: {
    kind: 'persona',
    personaHandle: 'principal_a',
    atomHmacs: OWN.wireCredentialAtoms.filter(a => a.name === 'NEXT_LOCALE').map(a => a.valueHmac),
  },
}
const NOTHING: Wire = { recorded: {} }
const OK_ROW = '{"ok":true,"data":{"noteId":"note_b_7f3c2a","text":"private"}}'
const binds = (row: string, ctl: Wire = OWN, term: Wire = OWN, termAuthd = true): boolean =>
  isBoundProtocolSemanticDenial(
    entry('ctl', 'control', 10_000, ctl, row),
    entry('term', 'probe', 20_000, term, OK_ROW),
    { termAuthd, termMintedCred: true, hasVerifiedTermEdge: true, samePrincipal: true },
  )
const read = (row: string, status = 200) =>
  readNextActionResponse({ status, headers: FLIGHT, body: flight(row) })

const FORBIDDEN = '{"status":403,"error":"Forbidden"}' // names a refusal whoever called
const REFUSED = [
  '{"status":403,"error":"Unauthorized"}',
  '{"status":"403","message":"Unauthorized."}',
  '{"statusCode":403,"error":"Forbidden","message":"Unauthorised"}',
  '{"error":{"status":403,"message":"Unauthorized"}}',
  '{"status":403,"error":{"message":"Unauthorized"}}',
  '{"status":403,"serverError":"Unauthorized"}',
  '{"errors":[{"statusCode":403,"message":"Unauthorized"}]}',
]
const DEAD = [
  '{"status":401,"error":"Unauthorized"}',
  '{"error":"Unauthorized"}',
  '{"message":"Unauthorized"}',
  '{"status":403,"code":"SESSION_EXPIRED"}',
  '{"status":403,"error":"Session expired"}',
  '{"status":403,"message":"Unauthenticated"}',
  '{"status":403,"message":"Login required"}',
  '{"status":403,"code":"UNAUTHORIZED"}',
  '{"status":403,"statusCode":401,"error":"Unauthorized"}',
  '{"status":403,"error":{"status":401,"message":"Unauthorized"}}',
  '{"status":403,"error":"Unauthorized","authenticated":false}',
  '{"status":403,"error":"Unauthorized","reason":"SESSION_EXPIRED"}',
  // A 403 on one error says nothing about a sibling error that names no status.
  '{"errors":[{"status":403,"message":"Forbidden"},{"message":"Unauthorized"}]}',
]

describe('Flight row: an explicit 403 whose text says "Unauthorized" @kernel', () => {
  for (const row of REFUSED) {
    it(`TP: refusing the terminal's own live vault session binds it: ${row}`, () => {
      assert.deepEqual(read(row), { cls: 'rsc_auth_denial', denialKind: 'refused_or_dead' })
      assert.equal(binds(row), true)
    })
    it(`FP pin: without proof of that session it never binds: ${row}`, () => {
      const unproven: readonly (readonly [string, Wire, Wire])[] = [
        ['no credential', NOTHING, OWN],
        ['no credential on either arm', NOTHING, NOTHING],
        ['a locale cookie only', cookie('NEXT_LOCALE=en'), OWN],
        ['a locale cookie on both', cookie('NEXT_LOCALE=en'), cookie('NEXT_LOCALE=en')],
        ['a sealed locale cookie only', sealed('NEXT_LOCALE=en', null), OWN],
        ['a persona vault holding only a locale cookie', sealed('NEXT_LOCALE=en'), OWN],
        ['another, maybe dead, session', sealed('NEXT_LOCALE=en; sid=old-a'), OWN],
        ['a session under another persona', sealed('NEXT_LOCALE=en; sid=own-a', 'other'), OWN],
        ['a guest session a login may upgrade', sealed('sid=g', null), sealed('sid=g', null)],
        ['recorded cookie headers only', cookie('sid=own-a'), cookie('sid=own-a')],
        ['a custody-free terminal', OWN, cookie('NEXT_LOCALE=en; sid=own-a')],
        ['another bearer', bearer('old-a'), bearer('own-a')],
        ['one recorded bearer a login may upgrade', bearer('own-a'), bearer('own-a')],
        ['a guest jar session beside a vault preference', JAR_GUEST, JAR_GUEST],
        [
          'a gateway credential beside the session',
          bearer('gw'),
          bearer('gw', { cookie: 'sid=a' }),
        ],
        [
          'one gateway credential, a guest cookie',
          bearer('gw', { cookie: 'sid=g' }),
          bearer('gw', { cookie: 'sid=g' }),
        ],
        ['a session in another header', bearer('gw'), bearer('gw', { 'x-session': 'own-a' })],
      ]
      for (const [why, ctl, term] of unproven) assert.equal(binds(row, ctl, term), false, why)
    })
    it(`TP: it still controls an unauthenticated terminal: ${row}`, () => {
      assert.equal(binds(row, NOTHING, NOTHING, false), true)
    })
  }
  it('TP: a row that only names a refusal binds whoever called', () => {
    assert.deepEqual(read(FORBIDDEN), { cls: 'rsc_auth_denial', denialKind: 'forbidden' })
    for (const ctl of [OWN, NOTHING, cookie('NEXT_LOCALE=en')])
      assert.equal(binds(FORBIDDEN, ctl), true)
  })
  it('FP pin: a recorded credential header no sealed atom covers never binds', () => {
    const withToken = (
      id: string,
      arm: ImpactStep['arm'],
      at: number,
      token: string,
      row: string,
    ) => {
      const e = entry(id, arm, at, OWN, row)
      const requestHeaders = { ...e.step.requestHeaders, 'x-token': token }
      return { ...e, step: { ...e.step, requestHeaders } }
    }
    const opts = {
      termAuthd: true,
      termMintedCred: true,
      hasVerifiedTermEdge: true,
      samePrincipal: true,
    }
    const pair = (row: string): boolean =>
      isBoundProtocolSemanticDenial(
        withToken('ctl', 'control', 10_000, 'dead', row),
        withToken('term', 'probe', 20_000, 'live', OK_ROW),
        opts,
      )
    assert.equal(pair(FORBIDDEN), true)
    assert.equal(pair(REFUSED[0]!), false)
  })
  for (const row of DEAD)
    it(`FP pin: a dead session never binds it: ${row}`, () => {
      assert.deepEqual(read(row), { cls: 'rsc_auth_denial', denialKind: 'unauthenticated' })
      assert.equal(binds(row), false)
    })
  it('FP pin: an HTTP 401 response outranks a 403 named in its row', () => {
    assert.equal(read(REFUSED[0]!, 401).denialKind, 'unauthenticated')
  })
})

describe('clean-twin Family BA: a Flight 403 "Unauthorized" control without a proven live session @kernel', () => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const seeds = loadCorpus(root).filter(
    c => c.side === 'tp' && replayRoute(c) === 'composite' && replayCase(c).confirmed,
  )
  /** The seed with its Flight control sent without a credential: the shape a sign-in wall answers. */
  const flight = seeds.find(c => c.id === 'r305-cprot-flight-forbidden-control-tp')!
  const walled: CorpusCase = {
    ...flight,
    exchanges: flight.exchanges.map(e => (e.id === 'hop2_ctl' ? { ...e, persona: null } : e)),
  }
  const SEED_OF: Readonly<Record<string, string>> = {
    answerAnonFlightControlWithReasonPhrase: 'r305-cprot-flight-forbidden-control-tp',
    dropFlightControlLiveSessionProof: 'r305-flight-own-session-403-unauthorized-control-tp',
  }
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_ba_flight_anon_reason_phrase',
  )
  it('registers every variant', () => assert.equal(points.length, 9))
  for (const p of points)
    it(`${p.name}/${p.variant}: every applicable composite TP's twin rejects`, () => {
      const mutants = [...seeds, walled].flatMap(c => {
        const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: c })
        return r.applied && r.mutated.kind === 'oracle_input'
          ? [{ id: c.id, twin: r.mutated.input as CorpusCase }]
          : []
      })
      assert.ok(mutants.some(m => m.id === SEED_OF[p.name]))
      for (const { id, twin } of mutants) {
        const v = replayCase(twin)
        assert.equal(v.confirmed, false, id)
        assert.equal(v.reason, 'terminal_impact/terminal_impact_unproven', id)
      }
    })
})
