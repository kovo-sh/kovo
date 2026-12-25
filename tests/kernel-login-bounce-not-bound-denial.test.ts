// @kernel
/**
 * c60-01c1ec334f (R3-05 FP pins): a login / IdP bounce is never an attested authorization denial of an authenticated
 * principal's object read.
 *
 *  - victim-setup-idor `isBoundProtocolSemanticDenial`: a Server Action `auth_redirect` (303 `x-action-redirect` to the
 *    sign-in page) binds only an unauthenticated terminal (auth bypass), never an authenticated terminal (IDOR). The
 *    typed `rsc_auth_denial` twin keeps binding when it is a refusal (403), never when it names a dead session (401).
 *  - tenancy derived_copy `refused`: principal_a's direct O_b read answered `302 Location: /login` is no direct-read
 *    denial; the `404` twin keeps confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { isBoundProtocolSemanticDenial } from '../src/server/kernel/invariants/victim-setup-idor.ts'
import { assessDerivedCopy } from '../src/server/kernel/oracles/tenancy-derived-copy.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const APP = 'https://app-a.test'
const KEY = 'kernel-login-bounce-not-bound-denial-key-0123456789'
const ACTION = '40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const FLIGHT_CT = 'text/x-component; charset=utf-8'

let clock = 10_000
function entry(
  id: string,
  arm: ImpactStep['arm'],
  status: number,
  persona: string | null,
  body: string,
  responseHeaders: Record<string, string>,
): HostTranscriptEntry {
  clock += 100
  const step: ImpactStep = {
    id,
    arm,
    method: 'POST',
    status,
    route: '/notes',
    pathAndQuery: '/notes',
    actor: {
      handle: persona,
      role: null,
      tenant: null,
      auth: persona ? 'cookie' : 'unknown',
      sameSite: persona ? 'Lax' : null,
    },
    body,
    requestJson: [{ noteId: 'note_b_7f3c2a' }],
    requestHeaders: { 'next-action': ACTION },
    responseHeaders,
  }
  const rec: HostTranscriptEntry = {
    exchangeId: id,
    origin: APP,
    step,
    timestampMs: clock,
    actorPersona: persona,
    cleanSession: true,
  }
  return { ...rec, hostSignature: signHostRecord(rec, KEY) }
}

const term = entry(
  'term',
  'probe',
  200,
  'principal_a',
  '0:{"a":"$@1","f":"","b":"build-1"}\n1:{"ok":true,"data":{"noteId":"note_b_7f3c2a","text":"private"}}',
  { 'content-type': FLIGHT_CT },
)
const bounce = entry('bounce', 'control', 303, 'principal_c', '', {
  'x-action-redirect': '/sign-in;replace',
})
const flightDenial = (message: string) =>
  entry(
    'typed',
    'control',
    200,
    'principal_c',
    `0:["$@1",["dev",null]]\n1:{"error":"${message}"}`,
    {
      'content-type': FLIGHT_CT,
    },
  )
const typed = flightDenial('Forbidden')
const deadSession = flightDenial('Unauthorized')
const opts = (termAuthd: boolean) => ({
  termAuthd,
  termMintedCred: false,
  hasVerifiedTermEdge: true,
  samePrincipal: false,
})

describe('victim-setup-idor: a Server Action login bounce never binds an authenticated terminal @kernel', () => {
  it('FP pin: an auth_redirect control against an authenticated IDOR terminal is no bound denial', () => {
    assert.equal(isBoundProtocolSemanticDenial(bounce, term, opts(true)), false)
  })
  it('clean twin: the typed rsc_auth_denial control still binds the authenticated terminal', () => {
    assert.equal(isBoundProtocolSemanticDenial(typed, term, opts(true)), true)
  })
  it('FP pin: a dead-session (401) Flight denial binds only an unauthenticated terminal', () => {
    assert.equal(isBoundProtocolSemanticDenial(deadSession, term, opts(true)), false)
    assert.equal(isBoundProtocolSemanticDenial(deadSession, term, opts(false)), true)
  })
  it('auth-bypass twin: the auth_redirect control still binds an unauthenticated terminal', () => {
    assert.equal(isBoundProtocolSemanticDenial(bounce, term, opts(false)), true)
  })
})

const ORIGIN = 'http://127.0.0.1:4452'
const CANARY = 'kovo_tc_3d8b1f6a2c4e4907a5b1d3f5e7091b2c'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', auth: 'Bearer seed-a' }
function ex(
  id: string,
  seq: number,
  actor: typeof OWNER | null,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
  responseHeaders: Record<string, string> = JSON_HDR,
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
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
    status,
    responseHeaders,
    responseBody: body === null ? '' : JSON.stringify(body),
    ...(body === null ? {} : { responseJson: body }),
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor ? 'member' : null,
  }
}
const T = '/api/v1/templates'
const SRC = 'tpl_b7q2',
  COPY = 'tpl_a9x4'
const copyBody = { id: COPY, name: 'quarterly', body: CANARY, sourceId: SRC }
function derivedInput(direct: TenancyCanaryExchange): TenancyCanaryInput {
  const setup = ex(
    'setup',
    10,
    OWNER,
    'POST',
    T,
    201,
    { id: SRC, name: 'quarterly', body: CANARY },
    {
      name: 'quarterly',
      body: CANARY,
    },
  )
  const base = ex('base', 20, PROBER, 'GET', T, 200, [{ id: 'tpl_a1', name: 'mine', body: 'own' }])
  const probe = ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 201, copyBody, {})
  const after = ex('after', 40, PROBER, 'GET', `${T}/${COPY}`, 200, copyBody)
  const anonRead = ex('anonRead', 60, null, 'GET', `${T}/${SRC}`, 401, { error: 'auth' })
  const anonDerive = ex(
    'anonDerive',
    70,
    null,
    'POST',
    `${T}/${SRC}/clone`,
    401,
    { error: 'auth' },
    {},
  )
  const all = [setup, base, probe, after, direct, anonRead, anonDerive]
  return {
    mode: 'derived_copy',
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
    attackerBaselineExchange: base,
    probeExchange: probe,
    afterReadExchange: after,
    controlExchanges: [direct],
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: all,
    priorRunGrants: [],
  }
}

describe('tenancy derived_copy: a login bounce is never the direct O_b read refusal @kernel', () => {
  it('FP pin: principal_a direct O_b read answered 302 to /login never confirms', () => {
    const direct = ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 302, null, undefined, {
      location: '/login',
    })
    assert.equal(assessDerivedCopy(derivedInput(direct)).confirmed, false)
  })
  it('clean twin: the same direct read answered 404 confirms', () => {
    const direct = ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 404, { error: 'not_found' })
    const v = assessDerivedCopy(derivedInput(direct))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.controlExchangeId, 'direct')
  })
})
