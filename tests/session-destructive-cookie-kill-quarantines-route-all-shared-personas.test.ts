/**
 * Origin-wide shared-persona cookie-kill quarantine (in-process, no network): a confirmed death blamed on a route whose
 * response cleared persona A's session cookie (`GET /abmelden`, a logout the session-destructive vocabulary does not
 * name) quarantines that `(method, template)` for EVERY shared persona of the run — persona B is denied before the
 * wire — and emits `broker.session_vocabulary_miss`. A route the vocabulary already names is quarantined without the
 * miss telemetry, isolated sessions stay exempt, and `disposeRun` releases the quarantine.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
  type PersonaReauth,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import type { WireSessionCookies } from '../src/server/boundary/transport/persona-death-attribution.ts'

const ORIGIN = 'http://127.0.0.1:1'
const RUN = 'run-shared-route-quarantine'
const STATIC: PersonaReauth = { kind: 'static_unrecoverable', reason: 'static' }
const NO_JAR: WireSessionCookies = { sent: new Map(), jarAdopts: false }
const NO_HEADERS = { headers: {}, body: '', mediaType: 'application/json' }
const CLEARED = { ...NO_HEADERS, headers: { 'set-cookie': 'sid=; Max-Age=0; Path=/' } }

const persona = (handle: string, secret: string): ResolvedPersona =>
  ({
    id: `p_${handle}`,
    handle,
    authKind: 'cookie',
    secret,
    headerName: null,
  }) as unknown as ResolvedPersona

function fakeHost() {
  let clock = 0
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const host: CustodyHost = {
    probe: async () => 'dead',
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    reauthSignal: () => new AbortController().signal,
    now: () => clock,
  }
  const all = (kind: string) => events.filter(e => e.kind === kind)
  return { host, all, set: (ms: number) => void (clock = ms) }
}

function exchange(
  p: ResolvedPersona,
  path: string,
  status: number,
  startedAt: number,
): CustodyExchange {
  const handle = String((p as { handle: string }).handle)
  return {
    ...{ runKey: RUN, personaKey: `${RUN}\0${handle}\0shared`, handle, persona: p },
    ...{ origin: ORIGIN, pathAndQuery: path, template: `${ORIGIN}\0${path}\0GET`, method: 'GET' },
    ...{ mutating: false, status, startedAt, wireCookies: NO_JAR, callerAuthHeaders: [] },
  }
}

const hop = (handle: string, path: string, isolated = false) => ({
  ...{ runKey: RUN, handle, isolated, method: 'GET' },
  ...{ template: `${ORIGIN}\0${path}\0GET`, pathname: path },
})

/** Persona A answers `2xx` on `/api/me`, then `path` clears its cookie, then its next request confirms death. */
async function killPersonaA(path: string) {
  const a = persona('alice', 'sid=a1')
  const custody = new PersonaAuthCustody()
  const h = fakeHost()
  h.set(100)
  custody.observe(exchange(a, '/api/me', 200, 100), NO_HEADERS, h.host)
  h.set(200)
  custody.observe(exchange(a, path, 200, 190), CLEARED, h.host)
  h.set(300)
  await custody.recover(
    exchange(a, '/api/feed', 401, 290),
    { Cookie: 'sid=a1' },
    STATIC,
    false,
    h.host,
  )
  return { custody, ...h }
}

test('a non-vocabulary logout that killed persona A is quarantined for persona B and reported', async () => {
  const { custody, all } = await killPersonaA('/abmelden')
  const quarantined = all('broker.session_self_brick_quarantined')
  assert.equal(quarantined.length, 1)
  assert.equal(quarantined[0]?.detail.cause, 'session_cookie_cleared')
  // Persona B never touched the route, yet it is denied before the wire.
  const denial = custody.preWireDenial(hop('bob', '/abmelden'), {}, 400)
  assert.equal(denial?.reasonCode, 'broker_denied')
  assert.match(String(denial?.message), /^Quarantined: GET [^]*abmelden[^]*every shared persona/)
  assert.ok(custody.preWireDenial(hop('alice', '/abmelden'), {}, 400), 'the killed persona too')
  // Other routes, isolated sessions and explicit opt-ins stay admitted.
  assert.equal(custody.preWireDenial(hop('bob', '/api/me'), {}, 400), null)
  assert.equal(custody.preWireDenial(hop('bob', '/abmelden', true), {}, 400), null)
  const optIn = custody.preWireDenial(
    hop('bob', '/abmelden'),
    { allowSessionDestructive: true },
    400,
  )
  assert.equal(optIn, null)

  const miss = all('broker.session_vocabulary_miss')
  assert.equal(miss.length, 1)
  assert.deepEqual(
    { ...miss[0]?.detail },
    {
      ...{ persona: 'alice', blamedPersona: 'alice', method: 'GET' },
      ...{ template: `${ORIGIN}\0/abmelden\0GET`, effect: 'cleared', pathname: '/abmelden' },
    },
  )

  custody.disposeRun(RUN)
  assert.equal(custody.preWireDenial(hop('bob', '/abmelden'), {}, 400), null, 'run-scoped')
})

test('a vocabulary-named logout is quarantined for every shared persona without a vocabulary miss', async () => {
  const { custody, all } = await killPersonaA('/logout')
  assert.ok(custody.preWireDenial(hop('bob', '/logout'), {}, 400))
  assert.equal(all('broker.session_vocabulary_miss').length, 0)
  custody.disposeRun(RUN)
})
