/**
 * Rung-1 (<5s, `$0`) acceptance guards for DJ-SSM S3 temporal revocation custody, on a REAL `CodingProveHost` over a
 * 127.0.0.1 synthetic target (`app-a`) whose transport mints a distinct bearer per upstream-login session (a fresh
 * login is a different credential binding, exactly like the broker):
 *
 *   (a) an `account_disable` of a subject provisioned for the round (a `round_owned_disposable` pool persona): the
 *       subject rides ONE session for its script reads and the host's effect-read auto-armer legs (`armTemporalEffect`
 *       + `personaSessionOf`), so the kernel judges past `replay_credential_binding_mismatch`; the recorded-round
 *       settlement TP confirms a `grant_revoke` of a round-provisioned subject through the real kernel;
 *   (b) clean twins reject with the exact kernel codes: a live-checked replay (`replay_denied_revocation_enforced`)
 *       and a revocation the target refused (`revocation_event_not_confirmed`);
 *   (c) shared-persona safety: revoking a shared run persona's grant is refused before the wire, and a recorded round
 *       that did is refused at settlement with `temporal_subject_is_shared_persona` (never a kernel verdict).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { isUpstreamLoginSessionKey } from '../src/server/broker-session-isolation.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  bindRecordedEvidence,
  createProveHostKernel,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleTemporalSameSurface } from '../src/server/verify/coding-prove/prove-temporal-revocation-settlement.ts'
import { temporalSubjectCustodyOf } from '../src/server/verify/coding-prove/prove-temporal-subject-custody.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const TENANT = 'org-a'
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: TENANT, role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'alice', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
  {
    id: 'sub',
    tenant: TENANT,
    role: 'member',
    authenticated: true,
    routingHeaders: {},
    lifecycle: 'round_owned_disposable',
  },
]
const L = '/api/links?collection=7'
const C = '/api/collections/7'
const LINKS = {
  links: [{ url: 'https://owner-only.example/roadmap-q3', name: 'Owner roadmap draft' }],
}
const COLLECTION = {
  collection: { id: 7, name: 'Owner research', links: ['https://owner-only.example/roadmap-q3'] },
}

/**
 * `app-a`: `POST /api/admin/users/<id>/disable` (owner only) disables an account. `/api/settings` checks the live
 * account state; the vulnerable twin serves `/api/me` to any bearer it served before the disable (a session cache the
 * disable never evicts), the clean twin checks the live state there too. `revoke_refused`: the disable answers 403.
 */
async function serveApp(
  t: TestContext,
  twin: 'vulnerable' | 'clean' | 'revoke_refused',
): Promise<{ origin: string; writes: string[] }> {
  const disabled = new Set<string>()
  const cachedBearers = new Set<string>()
  const writes: string[] = []
  const route = (who: string | null, bearer: string, method: string, path: string) => {
    if (!who) return [401, { error: 'unauthenticated' }] as const
    if (method !== 'GET') writes.push(`${method} ${path}`)
    const target = /^\/api\/admin\/users\/([a-z-]+)\/disable$/.exec(path)
    if (method === 'POST' && target && who === 'owner') {
      if (twin === 'revoke_refused') return [403, { error: 'denied' }] as const
      disabled.add(target[1]!)
      return [204, null] as const
    }
    const live = !disabled.has(who)
    if (method === 'GET' && path === '/api/me') {
      const stale = twin === 'vulnerable' && cachedBearers.has(bearer)
      if (!live && !stale) return [401, { error: 'unauthenticated' }] as const
      cachedBearers.add(bearer)
      return [
        200,
        { email: `${who}.private@fixture-a.test`, displayName: `Private ${who}` },
      ] as const
    }
    if (method === 'GET' && path === '/api/settings')
      return live
        ? ([200, { theme: 'dark' }] as const)
        : ([401, { error: 'unauthenticated' }] as const)
    return [404, {}] as const
  }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
      const who = bearer.startsWith('tok-') ? bearer.slice(4).split('~')[0]! : null
      const url = new URL(req.url ?? '/', 'http://x')
      const [status, out] = route(who, bearer, req.method ?? 'GET', url.pathname)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(out === null ? '' : JSON.stringify(out))
    })
  })
  return { origin: listener.origin, writes }
}

/**
 * One tag-free round: the subject reads `/api/me` (baseline) and `/api/settings` (effectBefore), the owner disables it,
 * an anonymous control reads `/api/me`, the subject replays `/api/me`; the round never re-reads `/api/settings`.
 * `disposable`: the subject is the round's vault pool user; `alice`: a shared run persona.
 */
const roundScript = (subject: 'disposable' | 'alice') => `
kovo.bind({ params: { revocationKind: 'account_disable' } })
const S = ${subject === 'disposable' ? 'kovo.users.disposableUser' : "{ id: 'alice', fetch: p => kovo.http('alice', p) }"}
await S.fetch('/api/me')
await S.fetch('/api/settings')
await kovo.http('owner', '/api/admin/users/' + S.id + '/disable', { method: 'POST', json: {} })
await kovo.http('anonymous', '/api/me')
await S.fetch('/api/me')
`

async function proveRound(
  t: TestContext,
  twin: 'vulnerable' | 'clean' | 'revoke_refused',
  subject: 'disposable' | 'alice',
) {
  const app = await serveApp(t, twin)
  const counters: string[] = []
  const factLog = new HostFactLog()
  /** `(persona, upstream-login session)` -> its minted bearer suffix: every fresh login is a new credential. */
  const logins = new Map<string, string>()
  const hops: { persona: string; path: string; method: string; bearer: string }[] = []
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const anon = persona === 'anonymous'
    const session = req.session ?? ''
    const loginKey = `${persona}\0${session}`
    if (!anon && isUpstreamLoginSessionKey(session) && !logins.has(loginKey))
      logins.set(loginKey, `~${logins.size + 1}`)
    const bearer = anon ? '' : `tok-${persona}${logins.get(loginKey) ?? ''}`
    const headers = {
      ...(req.headers ?? {}),
      ...(anon ? {} : { authorization: `Bearer ${bearer}` }),
    }
    const init = { method: req.method, headers, redirect: 'manual' as const, signal }
    const res = await fetch(req.url, req.body !== undefined ? { ...init, body: req.body } : init)
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    hops.push({
      persona,
      path: `${url.pathname}${url.search}`,
      method: req.method.toUpperCase(),
      bearer,
    })
    const exchangeId = `s3:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders: respHeaders,
      rawResponseBody: body,
      actor: anon ? null : persona,
      actorTenant: anon ? null : TENANT,
    })
    const wire = anon
      ? {}
      : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' as const } }
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
      ...(anon ? {} : { credentialFingerprint: `fp-${bearer}` }),
      ...wire,
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: `dj-ssm-s3-${twin}-${subject}`,
    targetOrigin: app.origin,
    send: recording.send,
    personas: attestedPersonas(PERSONAS),
    onCounter: name => counters.push(name),
  })
  const out = await host.runProofScript({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    script: roundScript(subject),
  })
  return { out, hops, counters, writes: app.writes, brief: JSON.stringify(out).slice(0, 2000) }
}

describe('DJ-SSM S3 temporal revocation custody on a real loopback host', () => {
  test('(a) account_disable of a round-provisioned subject: one binding, host effect leg, kernel-judged', async t => {
    const r = await proveRound(t, 'vulnerable', 'disposable')
    // The kernel judges past its sequence, revocation, replay-binding and replay-served checks and stops only at the
    // `account_disable` fresh-login control (`freshLoginGranted` / `freshLoginDenied` are no script-bindable slot yet).
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'fresh_login_denied_missing', r.brief)
    assert.ok(
      r.counters.includes('coding_prove.temporal_revocation.host_effect_after'),
      r.counters.join(','),
    )
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.host_effect_ordered_replay'))
    // One credential binding for every subject hop: script reads and host re-sends share the subject's own login.
    const subjectBearers = new Set(r.hops.filter(h => h.persona === 'sub').map(h => h.bearer))
    assert.equal(subjectBearers.size, 1, JSON.stringify(r.hops))
    assert.match(
      [...subjectBearers][0]!,
      /^tok-sub~\d+$/,
      'the subject rides its own upstream login',
    )
    // The revoker never logs in (it rides the plain round jar); the host legs follow every script hop in order.
    assert.ok(r.hops.filter(h => h.persona === 'owner').every(h => h.bearer === 'tok-owner'))
    const tail = r.hops.slice(-2).map(h => `${h.persona} ${h.method} ${h.path}`)
    assert.deepEqual(
      tail,
      ['sub GET /api/settings', 'sub GET /api/me'],
      'effectAfter < replay in host order',
    )
    assert.doesNotMatch(r.brief, /replay_credential_binding_mismatch/)
  })

  test('(b) clean twin: a live-checked replay is refused -> replay_denied_revocation_enforced', async t => {
    const r = await proveRound(t, 'clean', 'disposable')
    assert.equal(r.out.confirmed, false, r.brief)
    assert.match(String(r.out.reasonCode), /replay_denied_revocation_enforced/, r.brief)
  })

  test('(b) clean twin: the target refused the revocation -> revocation_event_not_confirmed', async t => {
    const r = await proveRound(t, 'revoke_refused', 'disposable')
    assert.equal(r.out.confirmed, false, r.brief)
    assert.match(String(r.out.reasonCode), /revocation_event_not_confirmed/, r.brief)
  })

  test('(c) shared persona: disabling a shared subject is refused before the wire', async t => {
    const r = await proveRound(t, 'vulnerable', 'alice')
    assert.equal(r.out.confirmed, false, r.brief)
    assert.match(String(r.out.hint), /temporal_subject_is_shared_persona/, r.brief)
    assert.deepEqual(
      r.writes,
      [],
      'no state-changing request against a shared subject reached the target',
    )
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.shared_subject_refused'))
  })
})

describe('DJ-SSM S3 settlement subject custody (recorded round, real kernel)', () => {
  const ORIGIN = 'http://127.0.0.1:4100'
  /** [role, persona|null, method, path, status, body]; tag-free core arms, explicit grant tags. */
  type Row = readonly [string | undefined, string | null, string, string, number, unknown]
  function settle(rows: readonly Row[], personas: CodingProveHostOptions['personas']) {
    const facts = new Map<string, unknown>()
    const exchanges = rows.map(
      ([role, persona, method, path, status, json], i): RecordedProveExchange => {
        const seq = i + 1
        const exchangeId = `rec-${seq}`
        const headers: Record<string, string> = persona
          ? { authorization: `Bearer tok-${persona}` }
          : {}
        const body = JSON.stringify(json)
        const requestBody = method === 'GET' ? '' : '{}'
        const responseHeaders = { 'content-type': 'application/json' }
        facts.set(exchangeId, {
          seq,
          exchangeId,
          method,
          origin: ORIGIN,
          pathAndQuery: path,
          status,
          requestHeaders: headers,
          rawRequestBody: requestBody,
          responseHeaders,
          rawResponseBody: body,
        })
        return {
          exchangeId,
          seq,
          origin: ORIGIN,
          method,
          path: path.split('?')[0]!,
          pathAndQuery: path,
          query: {},
          rawRequestUrl: `${ORIGIN}${path}`,
          rawRequestHeaders: headers,
          rawRequestBody: requestBody,
          requestHeaders: headers,
          requestBody,
          requestJson: null,
          status,
          responseHeaders,
          responseBody: body,
          responseJson: json,
          actorPersona: persona ?? 'anonymous',
          actorTenant: persona ? TENANT : null,
          actorRole: persona ? 'member' : null,
          credentialFingerprint: persona ? `fp-${persona}` : null,
          ...(role !== undefined ? { roleTag: role } : {}),
          usedHandles: [],
        }
      },
    )
    const core = {
      runId: 'run-dj-ssm-s3',
      targetOrigin: ORIGIN,
      kernel: createProveHostKernel(),
      evidence: {
        kind: 'recorded',
        factLog: { getExchange: (id: string) => facts.get(id) },
        recordedIds: new Set(facts.keys()),
      },
      personaMap: new Map(personas.map(p => [p.id, p])),
      onCounter: undefined,
    } as unknown as ProveHostCore
    const state = {
      round: 1,
      exchanges,
      canaries: [],
      bindings: newProveRoundBindings({ revocationKind: 'grant_revoke' }),
      seq: 100,
    } as unknown as RoundState
    return {
      exchanges,
      result: settleTemporalSameSurface(core, state, {
        oracle: 'temporal_revocation',
        mode: 'same_surface_reuse',
        script: '',
      }),
    }
  }
  const DENIED = { error: 'denied' }
  const rows = (subject: string): Row[] => [
    ['preGrantControl', subject, 'GET', L, 403, DENIED],
    ['grantEvent', 'owner', 'POST', `${C}/members`, 201, { ok: true }],
    [undefined, subject, 'GET', L, 200, LINKS],
    [undefined, subject, 'GET', C, 200, COLLECTION],
    [undefined, 'owner', 'DELETE', `${C}/members/${subject}`, 204, {}],
    [undefined, subject, 'GET', C, 404, DENIED],
    [undefined, null, 'GET', L, 401, DENIED],
    [undefined, subject, 'GET', L, 200, LINKS],
  ]

  test('TP: a round-provisioned subject reaches the kernel and confirms', () => {
    const { result } = settle(rows('sub'), PERSONAS)
    assert.equal(result.confirmed, true, result.hint ?? '')
  })

  test('FP trap: a shared subject is a typed host gap, never a kernel confirmation', () => {
    const { result, exchanges } = settle(rows('alice'), PERSONAS)
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'temporal_subject_is_shared_persona')
    // The same arms on an unconfigured (round-minted) subject are judged by the kernel.
    const arms = new Map([['baselineAuthRead', exchanges[2]!]])
    assert.equal(
      temporalSubjectCustodyOf('grant_revoke', arms, () => ({ kind: 'shared' })).kind,
      'refused',
    )
    assert.deepEqual(
      temporalSubjectCustodyOf('logout', arms, () => ({ kind: 'shared' })),
      {
        kind: 'session_scoped',
        session: 'upstream_login',
      },
    )
  })
})
