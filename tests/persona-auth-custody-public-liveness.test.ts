/**
 * C-LIVENESS-PUBLIC (in-process, no network): a persona `2xx` GET is a liveness / session-concurrency /
 * death-corroboration witness only after ONE credential-free GET of the same request answered non-`2xx`. A public
 * route (`GET /`, `GET /api/status`) answering `2xx` anonymously never keeps a dead session alive, never classifies a
 * single-session app as concurrent, and never uncorroborates a death; an auth-gated `GET /api/me` (anonymous 401)
 * is the witness that detects session death and single-session eviction.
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
const RUN = 'run-public-liveness'
const STATIC: PersonaReauth = { kind: 'static_unrecoverable', reason: 'static' }
const NO_JAR: WireSessionCookies = { sent: new Map(), jarAdopts: false }
const NO_HEADERS = { headers: {}, body: '', mediaType: 'application/json' }
/** Anonymous control status per template: public routes answer 200 credential-free, `/api/me` answers 401. */
const ANON: Record<string, number | null> = { '/': 200, '/api/status': 200, '/api/me': 401 }

const P = {
  id: 'p_m',
  handle: 'm',
  headerName: null,
  authKind: 'bearer',
  secret: 'Bearer t',
} as unknown as ResolvedPersona

type Verdict = 'alive' | 'dead' | 'drifted' | 'inconclusive'
/** Persona probes answer from `verdicts`; anonymous controls answer from `anon` (`null` = a failed probe). */
function fakeHost(verdicts: Verdict[], anon: Record<string, number | null> = ANON) {
  let clock = 0
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const probed: string[] = []
  const anonProbed: string[] = []
  const host: CustodyHost = {
    probe: async liveness => {
      probed.push(liveness.template)
      return verdicts.shift() ?? 'inconclusive'
    },
    probeAnonymous: async liveness => {
      anonProbed.push(liveness.template)
      const status = anon[liveness.template] ?? null
      return status === null ? null : { status, redirect: null }
    },
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    reauthSignal: () => new AbortController().signal,
    now: () => clock,
  }
  const find = (kind: string) => events.find(e => e.kind === kind)
  return { host, events, probed, anonProbed, find, set: (ms: number) => void (clock = ms) }
}

const exchange = (template: string, status: number, startedAt: number): CustodyExchange => ({
  ...{ runKey: RUN, personaKey: `${RUN}\0m\0shared`, handle: 'm', persona: P },
  ...{ origin: ORIGIN, pathAndQuery: template, template, method: 'GET' },
  ...{ mutating: false, status, startedAt, wireCookies: NO_JAR, callerAuthHeaders: [] },
})

const recover = (c: PersonaAuthCustody, x: CustodyExchange, host: CustodyHost) =>
  c.recover(x, { Authorization: 'Bearer t' }, STATIC, false, host)

function observeAll(c: PersonaAuthCustody, host: CustodyHost, templates: string[]): void {
  templates.forEach((t, i) => c.observe(exchange(t, 200, 10 * (i + 1)), NO_HEADERS, host))
}

test('public GET / and /api/status are rejected; auth-gated /api/me detects the session death', async () => {
  const custody = new PersonaAuthCustody()
  const h = fakeHost(['dead'])
  // `/` is the persona's FIRST 2xx GET (the pre-fix liveness template) and `/api/status` its newest other GET.
  observeAll(custody, h.host, ['/', '/api/me', '/api/status'])
  const result = await recover(custody, exchange('/api/feed', 401, 100), h.host)
  assert.equal(result.kind === 'recovered', false)
  assert.deepEqual(h.probed, ['/api/me'], 'public routes are never probed as the persona')
  assert.equal(h.find('broker.persona_dead')?.detail.livenessTemplate, '/api/me')
  assert.equal(h.find('broker.persona_auth.death_uncorroborated'), undefined)
  const rejected = h.events.filter(e => e.kind === 'broker.persona_liveness_public_rejected')
  assert.deepEqual(rejected.map(e => e.detail.template).sort(), ['/', '/api/status'])
  assert.equal(rejected[0]?.detail.anonymousStatus, 200)
  // Memoized per run: each template got exactly ONE anonymous control.
  assert.deepEqual([...h.anonProbed].sort(), ['/', '/api/me', '/api/status'])
  custody.disposeRun(RUN)
})

test('a public-only persona has no liveness witness until an auth-gated GET appears', async () => {
  const custody = new PersonaAuthCustody()
  const h = fakeHost(['dead'])
  observeAll(custody, h.host, ['/', '/api/status'])
  await recover(custody, exchange('/api/feed', 401, 100), h.host)
  assert.deepEqual(h.probed, [], 'a public 200 never answers alive for a dead session')
  assert.equal(h.find('broker.persona_dead'), undefined)
  // A later public GET never re-becomes the liveness template; the first gated GET does.
  custody.observe(exchange('/', 200, 110), NO_HEADERS, h.host)
  custody.observe(exchange('/api/me', 200, 120), NO_HEADERS, h.host)
  h.set(1)
  await recover(custody, exchange('/api/feed', 401, 130), h.host)
  assert.deepEqual(h.probed, ['/api/me'])
  assert.equal(h.find('broker.persona_dead')?.detail.livenessTemplate, '/api/me')
  custody.disposeRun(RUN)
})

test('session concurrency is never classified on a public route; /api/me detects single-session eviction', async () => {
  const sibling = { runKey: RUN, handle: 'm', persona: P }
  const pub = new PersonaAuthCustody()
  const h1 = fakeHost(['alive'])
  observeAll(pub, h1.host, ['/', '/api/status'])
  await pub.probeSessionConcurrency(sibling, 40, h1.host, null)
  assert.deepEqual(h1.probed, [], 'GET / answering 200 never classifies the app as concurrent')
  assert.equal(h1.find('broker.persona_session_concurrency_classified'), undefined)
  pub.disposeRun(RUN)

  const gated = new PersonaAuthCustody()
  const h2 = fakeHost(['dead'])
  observeAll(gated, h2.host, ['/', '/api/me'])
  await gated.probeSessionConcurrency(sibling, 40, h2.host, null)
  assert.deepEqual(h2.probed, ['/api/me'])
  const classified = h2.find('broker.persona_session_concurrency_classified')
  assert.equal(classified?.detail.mode, 'single_session')
  assert.equal(classified?.detail.template, '/api/me')
  gated.disposeRun(RUN)
})

test('a failed anonymous control proves nothing: the witness stays untrusted and is re-checked', async () => {
  const custody = new PersonaAuthCustody()
  const anon: Record<string, number | null> = { '/api/me': null }
  const h = fakeHost(['dead'], anon)
  observeAll(custody, h.host, ['/api/me'])
  await recover(custody, exchange('/api/feed', 401, 100), h.host)
  assert.deepEqual(h.probed, [], 'an unproven witness is never trusted')
  anon['/api/me'] = 401
  h.set(1)
  await recover(custody, exchange('/api/feed', 401, 110), h.host)
  assert.deepEqual(h.anonProbed, ['/api/me', '/api/me'], 'a failed control is not memoized')
  assert.deepEqual(h.probed, ['/api/me'])
  assert.equal(h.find('broker.persona_dead')?.detail.livenessTemplate, '/api/me')
  custody.disposeRun(RUN)
})
