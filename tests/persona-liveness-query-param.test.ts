/**
 * Persona liveness identity is template AND exact query (Rung-1, in-process, no network). A cookie persona whose
 * `2xx` on `/issues.json?key=abc` rode a query-carried credential must never have liveness migrated onto the bare
 * `/issues.json` (template-equal, query stripped): that bare `401` is a restricted route, not the session dying, so
 * it yields 0 `death_uncorroborated` / 0 `degraded`. Exact-request deaths still confirm (true-positive control).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import { sameLivenessRequest } from '../src/server/boundary/transport/persona-liveness-request.ts'

const ORIGIN = 'http://127.0.0.1:1'
const RUN = 'run-liveness-query'
const NO_RESPONSE = { headers: {}, body: '', mediaType: 'application/json' }

const cookiePersona = (): ResolvedPersona =>
  ({
    id: 'p_member',
    handle: 'member',
    authKind: 'cookie',
    secret: 'sid=live',
    headerName: null,
  }) as unknown as ResolvedPersona

/** A server where the cookie session is `sessionAlive`, and `/issues.json` additionally demands its query key. */
function fakeHost(sessionAlive: boolean) {
  let clock = 10_000
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const probed: string[] = []
  const host: CustodyHost = {
    probe: async liveness => {
      probed.push(liveness.pathAndQuery)
      if (!sessionAlive) return 'dead'
      return liveness.pathAndQuery === '/issues.json' ? 'dead' : 'alive'
    },
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    reauthSignal: () => new AbortController().signal,
    now: () => (clock += 1),
  }
  const count = (kind: string) => events.filter(e => e.kind === kind).length
  return { host, events, probed, count }
}

function get(pathAndQuery: string, status: number, startedAt: number): CustodyExchange {
  const template = pathAndQuery.split('?')[0]!
  return {
    runKey: RUN,
    personaKey: `${RUN}\0member\0shared`,
    handle: 'member',
    persona: cookiePersona(),
    origin: ORIGIN,
    pathAndQuery,
    template: `${ORIGIN}\0${template}\0GET`,
    method: 'GET',
    mutating: false,
    status,
    startedAt,
    wireCookies: { sent: new Map(), jarAdopts: false },
    callerAuthHeaders: [],
  }
}

test('liveness request identity: same template with a different query is a different request', () => {
  const recorded = { origin: ORIGIN, pathAndQuery: '/issues.json?key=abc', template: 't' }
  assert.equal(
    sameLivenessRequest(recorded, { pathAndQuery: '/issues.json', template: 't' }),
    false,
  )
  assert.equal(
    sameLivenessRequest(recorded, { pathAndQuery: '/issues.json?key=abc', template: 't' }),
    true,
  )
  assert.equal(
    sameLivenessRequest(recorded, { pathAndQuery: '/issues.json?key=abc', template: 'u' }),
    false,
  )
  assert.equal(
    sameLivenessRequest(undefined, { pathAndQuery: '/issues.json', template: 't' }),
    false,
  )
})

test('cookie session + query-credential 2xx: bare-path 401 never migrates liveness nor signals death', async () => {
  const custody = new PersonaAuthCustody()
  const t = fakeHost(true)
  custody.observe(get('/dashboard', 200, 1), NO_RESPONSE, t.host)
  custody.observe(get('/issues.json?key=abc', 200, 2), NO_RESPONSE, t.host)
  const r = await custody.recover(get('/issues.json', 401, 3), {}, undefined, false, t.host)
  assert.equal(r.kind === 'recovered', false)
  assert.equal(t.count('broker.persona_liveness_template_promoted'), 0)
  assert.deepEqual(t.probed, ['/dashboard'], 'liveness stays on the cookie-authenticated request')
  assert.equal(t.count('broker.persona_auth.death_uncorroborated'), 0)
  assert.equal(t.count('broker.persona_auth.degraded'), 0)
})

test('query-credential route as first liveness: bare 401 re-probes the exact query, session stays alive', async () => {
  const custody = new PersonaAuthCustody()
  const t = fakeHost(true)
  custody.observe(get('/issues.json?key=abc', 200, 1), NO_RESPONSE, t.host)
  const r = await custody.recover(get('/issues.json', 401, 2), {}, undefined, false, t.host)
  assert.equal(r.kind === 'recovered', false)
  assert.deepEqual(t.probed, ['/issues.json?key=abc'], 'the credential-carrying query is preserved')
  assert.equal(t.count('broker.persona_auth.death_uncorroborated'), 0)
  assert.equal(t.count('broker.persona_auth.degraded'), 0)
})

test('true positive: the exact recorded request answering 401 on a dead session still confirms death', async () => {
  const custody = new PersonaAuthCustody()
  const t = fakeHost(false)
  custody.observe(get('/dashboard', 200, 1), NO_RESPONSE, t.host)
  custody.observe(get('/issues.json?key=abc', 200, 2), NO_RESPONSE, t.host)
  await custody.recover(get('/issues.json?key=abc', 401, 3), {}, undefined, false, t.host)
  assert.equal(t.count('broker.persona_liveness_template_promoted'), 1)
  // Own verdict on the exact request; a superseded liveness template is never a corroboration witness.
  assert.deepEqual(t.probed, [])
  assert.equal(t.count('broker.persona_auth.degraded'), 1)
})
