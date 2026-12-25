/**
 * Header planes for the prove host's replay / response seams and browser-session persona inputs:
 * - `scriptAnonReplayHeaders` reads the script bag through the shared `HeaderBag` plane (an absent bag reads as
 *   empty) and returns the frozen `RawCallerHeaders` plane the anonymous control is sent as;
 * - `ReplayableProbe.requestHeaders` is a read-only `HeaderBag`: an absent recorded bag replays no script header;
 * - the script-facing response header plane is the branded `ProveResponseHeaders`, minted only by
 *   `frameProveHttpResponse` (lowercase, any-case lookup, frozen); `frameProveHttpResponse` reads an absent
 *   response bag as empty;
 * - browser-session persona register / update actions accept a read-only or absent observed header bag.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type {
  registerBrowserSessionPersonaFromAction,
  updateBrowserSessionPersonaFromAction,
} from '../src/server/boundary/auth/browser-session-auth-persona.ts'
import type { RawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  probeAnonReplayHeaders,
  scriptAnonReplayHeaders,
  type ReplayableProbe,
} from '../src/server/verify/coding-prove/prove-anon-replay-headers.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  frameProveHttpResponse,
  type ProveResponseHeaders,
} from '../src/server/verify/coding-prove/prove-web-response.ts'

const tenantPersona: CodingProvePersonaInfo = {
  id: 'alice',
  tenant: 't1',
  role: 'member',
  authenticated: true,
  routingHeaders: { 'x-route-tenant': { source: 'declared_routing', value: 't1' } },
}

function coreOf(personas: readonly CodingProvePersonaInfo[]): ProveHostCore {
  const core: Pick<ProveHostCore, 'evidence' | 'personaMap'> = {
    evidence: { kind: 'recorded', factLog: new HostFactLog(), recordedIds: new Set<string>() },
    personaMap: new Map(personas.map(p => [p.id, p])),
  }
  return core as ProveHostCore
}

test('scriptAnonReplayHeaders returns the frozen caller plane and reads an absent bag as empty', () => {
  const core = coreOf([tenantPersona])
  const script = Object.freeze({ Accept: 'application/json', Authorization: 'Bearer t' })
  const out: RawCallerHeaders = scriptAnonReplayHeaders(core, 'alice', script)
  assert.deepEqual({ ...out }, { Accept: 'application/json', 'x-route-tenant': 't1' })
  assert.ok(Object.isFrozen(out), 'the anonymous control plane is frozen')
  assert.deepEqual({ ...script }, { Accept: 'application/json', Authorization: 'Bearer t' })
  assert.deepEqual({ ...scriptAnonReplayHeaders(core, 'alice', null) }, { 'x-route-tenant': 't1' })
  assert.deepEqual({ ...scriptAnonReplayHeaders(core, 'nobody', undefined) }, {})
})

test('a replayable probe with an absent recorded header bag replays no script header', () => {
  const probe: ReplayableProbe = {
    exchangeId: 'gx-missing',
    actorPersona: 'alice',
    requestHeaders: null,
  }
  const out = probeAnonReplayHeaders(coreOf([tenantPersona]), probe)
  assert.equal(out.attested, false, 'no host fact: only the static strip sets applied')
  assert.deepEqual({ ...out.headers }, {}, 'routing rides only on a broker-attested wire value')
})

test('the script response header plane is minted lowercase, any-case and frozen', () => {
  const view = frameProveHttpResponse(
    {
      method: 'GET',
      status: 302,
      origin: 'https://app.test',
      pathAndQuery: '/a',
      responseHeaders: { Location: '/next', 'Set-Cookie': 'a=1', 'X-Trace': 'z' },
      exchangeId: 'gx-1',
    },
    '',
    t => t,
  )
  const headers: ProveResponseHeaders = view.headers
  assert.deepEqual(Object.keys(headers).sort(), ['location', 'set-cookie', 'x-trace'])
  assert.equal(headers['LOCATION'], '/next')
  assert.equal(headers.get('location'), '/next')
  assert.ok(Object.isFrozen(headers))
  // @ts-expect-error a raw wire bag is not the minted script response plane
  const raw: ProveResponseHeaders = { location: '/next' }
  assert.equal(raw.location, '/next')
})

test('frameProveHttpResponse reads an absent response header bag as empty', () => {
  for (const responseHeaders of [null, undefined]) {
    const view = frameProveHttpResponse(
      {
        method: 'GET',
        status: 200,
        origin: 'https://app.test',
        pathAndQuery: '/',
        responseHeaders,
        exchangeId: 'gx-2',
      },
      'ok',
      t => t,
    )
    assert.deepEqual(Object.keys(view.headers), [])
    assert.equal(view.headers.get('location'), null)
    assert.equal(view.bodyTruncated, false)
  }
  const scrubbed = frameProveHttpResponse(
    {
      method: 'GET',
      status: 200,
      origin: 'https://app.test',
      pathAndQuery: '/',
      responseHeaders: Object.freeze({ 'X-Echo': 'secret-1' }),
      exchangeId: 'gx-3',
    },
    '',
    t => t.replace('secret-1', '[minted]'),
  )
  assert.equal(scrubbed.headers.get('x-echo'), '[minted]')
})

test('browser-session persona actions accept a read-only or absent observed header bag', () => {
  type RegisterInput = Parameters<typeof registerBrowserSessionPersonaFromAction>[1]
  type UpdateInput = Parameters<typeof updateBrowserSessionPersonaFromAction>[1]
  const observed = Object.freeze({ 'X-Csrf-Token': 'c' })
  const register: Pick<RegisterInput, 'observedHeaders'> = { observedHeaders: observed }
  const update: Pick<UpdateInput, 'observedHeaders'> = { observedHeaders: null }
  assert.equal(register.observedHeaders, observed)
  assert.equal(update.observedHeaders, null)
})
