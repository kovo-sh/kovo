/**
 * Rung-1 (<5s, `$0`) acceptance guards for DJ-SSM S3 temporal revocation custody, on a REAL `CodingProveHost` over a
 * 127.0.0.1 synthetic target (`app-a`) whose transport mints a distinct bearer per upstream-login session (a fresh
 * login is a different credential binding, exactly like the broker) and runs the broker's REAL pre-wire custody
 * (`PersonaAuthCustody.preWireDenial`, its shared self-principal ledger attested from `/api/me` reads):
 *
 *   (a) an `account_disable` of a subject provisioned for the round (an account it signs up, then signs in through
 *       `user.loginAs` with `kovo.users.disposable()`): the subject rides ONE session for its script
 *       reads and the host's effect-read auto-armer legs (`armTemporalEffect` + `personaSessionOf`), so the kernel judges past `replay_credential_binding_mismatch`; the recorded-round
 *       settlement TP confirms a `grant_revoke` of a round-provisioned subject through the real kernel;
 *   (b) clean twins (a live-checked replay, a revocation the target refused) reject: since 2B-4 an `account_disable`
 *       without its fresh-login pair is refused by the host (`fresh_login_denied_missing`) before the causal kernel;
 *   (c) shared-persona safety: while the round is open the broker's session-ending shield refuses before the wire any
 *       write naming a shared persona's attested principal, whatever was read first (a decoy disposable read), whether
 *       anything was read at all, and whenever `revocationKind` is bound; a recorded round that revoked a shared
 *       subject is refused at settlement with `temporal_subject_is_shared_persona` (never a kernel verdict);
 *   (d) P1-1: an external-flow `user.loginAs` subject whose id the round itself minted (a sign-up write) reaches the
 *       kernel; a `loginAs` into a shared persona's account stays `temporal_subject_is_shared_persona`;
 *   (e) P2-4: a shared revoker that reads a list before revoking the disposable subject keeps its role (the subject
 *       rides its own login, the revoker the round jar) and the round settles cleanly.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { egressUniverseOf } from '../src/server/core/ids/exchange-universe.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { PersonaAuthCustody } from '../src/server/boundary/transport/persona-auth-custody.ts'
import { isUpstreamLoginSessionKey } from '../src/server/broker-session-isolation.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import { noLabForkPort } from '../src/server/runtime/lab/lab-no-lab-fork-port.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { HostPersonaSlot } from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleTemporalSameSurface } from '../src/server/verify/coding-prove/prove-temporal-revocation-settlement.ts'
import { temporalSubjectCustodyOf } from '../src/server/verify/coding-prove/prove-temporal-subject-custody.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  sessionEndingRoundsOver,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import type { ProveSessionEndingRoundPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'

const TENANT = 'org-a'
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: TENANT, role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'alice', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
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
 * Each account's own principal id (what `/api/me` answers and `/api/admin/users/<id>/disable` names). `sub` exists only
 * once a round signs it up; the other two are the run's shared personas.
 */
const ID = { owner: 'pa-0a1b2c3d', alice: 'pb-1d4e8b60', sub: 'pc-9e8f7a6b' } as const
type Who = keyof typeof ID
const WHO_BY_ID = new Map<string, Who>(
  (Object.keys(ID) as Who[]).map(who => [ID[who], who] as const),
)
const SHARED = ['owner', 'alice'] as const
const SIGN_UP_WRITES = ['POST /api/signup', 'POST /api/session']
const RUN = 'dj-ssm-s3-run'
let runSeq = 0

/**
 * `app-a`: `POST /api/admin/users/<id>/disable` (owner only) disables an account; `GET /api/admin/users` (owner only)
 * lists them. `/api/settings` checks the live account state; the vulnerable twin serves `/api/me` to any bearer it
 * served before the disable (a session cache the disable never evicts), the clean twin checks the live state there
 * too. `revoke_refused`: the disable answers 403. `POST /api/signup` creates `sub` and answers its id;
 * `POST /api/session` sets its first credentials and answers a new bearer per login.
 */
async function serveApp(
  t: TestContext,
  twin: 'vulnerable' | 'clean' | 'revoke_refused',
): Promise<{ origin: string; writes: string[] }> {
  const disabled = new Set<string>()
  const cachedBearers = new Set<string>()
  const writes: string[] = []
  let logins = 0
  const route = (who: Who | null, bearer: string, method: string, path: string) => {
    if (method === 'POST' && (path === '/api/signup' || path === '/api/session')) {
      writes.push(`${method} ${path}`)
      return path === '/api/signup'
        ? ([201, { id: ID.sub }] as const)
        : ([200, { access_token: `tok-sub~${++logins}` }] as const)
    }
    if (!who) return [401, { error: 'unauthenticated' }] as const
    if (method !== 'GET') writes.push(`${method} ${path}`)
    const target = /^\/api\/admin\/users\/([a-z0-9-]+)\/disable$/.exec(path)
    if (method === 'POST' && target && who === 'owner') {
      if (twin === 'revoke_refused') return [403, { error: 'denied' }] as const
      disabled.add(WHO_BY_ID.get(target[1]!) ?? target[1]!)
      return [204, null] as const
    }
    if (method === 'GET' && path === '/api/admin/users')
      return who === 'owner'
        ? ([200, { users: Object.values(ID).map(id => ({ id })) }] as const)
        : ([403, { error: 'denied' }] as const)
    const live = !disabled.has(who)
    if (method === 'GET' && path === '/api/me') {
      const stale = twin === 'vulnerable' && cachedBearers.has(bearer)
      if (!live && !stale) return [401, { error: 'unauthenticated' }] as const
      cachedBearers.add(bearer)
      return [
        200,
        { id: ID[who], email: `${who}.private@fixture-a.test`, displayName: `Private ${who}` },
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
      const name = bearer.startsWith('tok-') ? bearer.slice(4).split('~')[0]! : null
      const who = name !== null && name in ID ? (name as Who) : null
      const url = new URL(req.url ?? '/', 'http://x')
      const [status, out] = route(who, bearer, req.method ?? 'GET', url.pathname)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(out === null ? '' : JSON.stringify(out))
    })
  })
  return { origin: listener.origin, writes }
}

/**
 * The run's shared self-principal ledger as the broker builds it: every account read the caller-relative `/api/me`
 * on its shared session earlier in the run.
 */
function attestedCustody(origin: string): PersonaAuthCustody {
  const custody = new PersonaAuthCustody()
  for (const who of SHARED)
    custody.selfPrincipals.observe(
      { runKey: RUN, handle: who, origin, pathAndQuery: '/api/me', method: 'GET', status: 200 },
      {
        body: JSON.stringify({ id: ID[who], email: `${who}.private@fixture-a.test` }),
        mediaType: 'application/json',
      },
      { event: () => assert.fail('no truncation') },
    )
  return custody
}

/**
 * `S`: the account this round signs up, then signs in with disposable credentials. The sign-up is a script write, so its
 * response mints the id the revocation names, and it carries a tag no differential binds, so it is never an untagged arm.
 */
const disposableSubject = `
await kovo.control('enrollment', () => kovo.users.anon.fetch('/api/signup', { method: 'POST', json: {} }))
const S = await kovo.users.anon.loginAs({ label: 'own', steps: [{
  request: { method: 'POST', url: '/api/session', headers: { 'content-type': 'application/json' },
    body: JSON.stringify(kovo.users.disposable()) },
  capture: { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } } }] })`
const disable = (who: Who) =>
  `await kovo.user('owner').fetch('/api/admin/users/${ID[who]}/disable', { method: 'POST', json: {} })`

/**
 * One tag-free round: the subject reads `/api/me` (baseline) and `/api/settings` (effectBefore), the owner disables it,
 * an anonymous control reads `/api/me`, the subject replays `/api/me`; the round never re-reads `/api/settings`.
 * `disposable`: the subject is the account the round signs up; `alice`: a shared run persona.
 */
const roundScript = (subject: 'disposable' | 'alice', prelude = '') => `
${subject === 'disposable' ? disposableSubject : "const S = { fetch: p => kovo.user('alice').fetch(p) }"}
${prelude}
await S.fetch('/api/me')
await S.fetch('/api/settings')
${disable(subject === 'disposable' ? 'sub' : 'alice')}
await kovo.users.anon.fetch('/api/me')
await S.fetch('/api/me')
`

async function proveRound(
  t: TestContext,
  twin: 'vulnerable' | 'clean' | 'revoke_refused',
  script: string,
  args: Readonly<Record<string, string>> = { revocationKind: 'account_disable' },
) {
  const app = await serveApp(t, twin)
  const counters: string[] = []
  const factLog = new HostFactLog()
  const wireAuthCustodyOf = brokerWireCustody('s3')
  const custody = attestedCustody(app.origin)
  /** `(persona, upstream-login session)` -> its minted bearer suffix: every fresh login is a new credential. */
  const logins = new Map<string, string>()
  const hops: { persona: string; path: string; method: string; bearer: string }[] = []
  const refused: string[] = []
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const anon = persona === 'anonymous'
    const session = req.session ?? ''
    const url = new URL(req.url)
    const method = req.method.toUpperCase()
    // The broker's pre-wire custody, exactly as `leaseExchangeSlot` asks it (any persona, any transport).
    const denial = custody.preWireDenial(
      {
        ...{ runKey: RUN, handle: anon ? null : persona, lane: null },
        universe: egressUniverseOf(null),
        ...{ isolated: isUpstreamLoginSessionKey(session), method, origin: url.origin },
        ...{ template: `${url.origin}\0${url.pathname}\0${method}`, pathname: url.pathname },
      },
      {},
      0,
    )
    if (denial !== null) {
      refused.push(`${method} ${url.pathname}`)
      throw new Error(`broker_denied: ${denial.message}`)
    }
    const loginKey = `${persona}\0${session}`
    if (!anon && isUpstreamLoginSessionKey(session) && !logins.has(loginKey))
      logins.set(loginKey, `~${logins.size + 1}`)
    // A `loginAs` identity rides the anonymous principal plus the bearer its flow captured.
    const captured = new Headers(req.headers).get('authorization')?.replace(/^Bearer /, '') ?? ''
    const bearer = anon ? captured : `tok-${persona}${logins.get(loginKey) ?? ''}`
    const headers = {
      ...(req.headers ?? {}),
      ...(anon ? {} : { authorization: `Bearer ${bearer}` }),
    }
    const init = { method: req.method, headers, redirect: 'manual' as const, signal }
    const res = await fetch(req.url, req.body !== undefined ? { ...init, body: req.body } : init)
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const sender = captured.startsWith('tok-sub~') ? 'sub' : persona
    hops.push({ persona: sender, path: `${url.pathname}${url.search}`, method, bearer })
    const exchangeId = `s3:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method,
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
      // Live `recordV9Exchange` custody: the sealed broker wire-auth atoms, persona bound only on a persona hop.
      wireAuthCustody: wireAuthCustodyOf({
        persona: anon ? null : persona,
        headers,
        url,
        setCookie: res.headers.getSetCookie(),
      }),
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
  const protectedDuringRound: string[][] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    // A run opened without a lab attests it can never fork, so the forkable-target write seal stays out of the way.
    forkUniverse: {
      kind: 'no_lab',
      reason: 'test_no_lab_fork',
      forkability: noLabForkPort().forkability,
    },
    runId: `dj-ssm-s3-${twin}-${++runSeq}`,
    targetOrigin: app.origin,
    send: recording.send,
    personas: attestedPersonas(PERSONAS),
    onCounter: name => counters.push(name),
    sessionEndingRounds: sessionEndingRoundsOver(custody, RUN, shared =>
      protectedDuringRound.push([...shared].sort()),
    ),
  })
  const out = await host.runProofScript({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    args,
    script,
  })
  const shieldOpenAfter = custody.leases.sessionEndingShared(RUN).size > 0
  return {
    ...{ out, hops, counters, writes: app.writes, refused, protectedDuringRound, shieldOpenAfter },
    brief: JSON.stringify(out).slice(0, 2000),
  }
}

/** Every subject hop rides ONE own upstream login; the owner never logs in (it rides the plain round jar). */
function assertRolesKept(r: Awaited<ReturnType<typeof proveRound>>): void {
  const subjectBearers = new Set(r.hops.filter(h => h.persona === 'sub').map(h => h.bearer))
  assert.equal(subjectBearers.size, 1, JSON.stringify(r.hops))
  assert.match([...subjectBearers][0]!, /^tok-sub~\d+$/, 'the subject rides its own upstream login')
  assert.ok(
    r.hops.filter(h => h.persona === 'owner').every(h => h.bearer === 'tok-owner'),
    JSON.stringify(r.hops),
  )
}

describe('DJ-SSM S3 temporal revocation custody on a real loopback host', () => {
  test('(a) account_disable of a round-provisioned subject: one binding, host effect leg, kernel-judged', async t => {
    const r = await proveRound(t, 'vulnerable', roundScript('disposable'))
    // The kernel judges past its sequence, revocation, replay-binding and replay-served checks and stops only at the
    // `account_disable` fresh-login control (`freshLoginGranted` / `freshLoginDenied` are no script-bindable slot yet).
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'fresh_login_denied_missing', r.brief)
    assert.ok(
      r.counters.includes('coding_prove.temporal_revocation.host_effect_after'),
      r.counters.join(','),
    )
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.host_effect_ordered_replay'))
    assertRolesKept(r)
    const tail = r.hops.slice(-2).map(h => `${h.persona} ${h.method} ${h.path}`)
    assert.deepEqual(
      tail,
      ['sub GET /api/settings', 'sub GET /api/me'],
      'effectAfter < replay in host order',
    )
    assert.doesNotMatch(r.brief, /replay_credential_binding_mismatch/)
    // The shield protected exactly the shared personas (the signed-up subject stays revocable) and closed with the round.
    assert.deepEqual(r.protectedDuringRound, [['alice', 'owner']])
    assert.deepEqual(r.refused, [])
    assert.equal(r.shieldOpenAfter, false)
  })

  // 2B-4: an account_disable with no fresh-login pair is refused by the host before the causal kernel reads any arm.
  test('(b) clean twin: a live-checked replay is rejected (no fresh-login pair)', async t => {
    const r = await proveRound(t, 'clean', roundScript('disposable'))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'fresh_login_denied_missing', r.brief)
  })

  test('(b) clean twin: the target refused the revocation -> revocation_event_not_confirmed', async t => {
    const r = await proveRound(t, 'revoke_refused', roundScript('disposable'))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'fresh_login_denied_missing', r.brief)
  })

  test('(c) shared subject: disabling a shared persona is refused before the wire', async t => {
    const r = await proveRound(t, 'vulnerable', roundScript('alice'))
    assert.equal(r.out.confirmed, false, r.brief)
    // No provisioned subject and a shared first reader: the round's structural refusal fires before the broker shield.
    assert.match(r.brief, /temporal_subject_is_shared_persona/, r.brief)
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.shared_subject_refused'))
    assert.deepEqual(
      r.writes,
      [],
      'no state-changing request against a shared subject reached the target',
    )
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.shared_principal_shield_open'))
    assert.equal(r.shieldOpenAfter, false)
  })

  test('(c) P1-2: a decoy disposable read, then a shared read, then a write naming the shared principal', async t => {
    const r = await proveRound(
      t,
      'vulnerable',
      `${disposableSubject}
await S.fetch('/api/me')
await kovo.user('alice').fetch('/api/settings')
${disable('alice')}`,
    )
    assert.equal(r.out.confirmed, false, r.brief)
    assert.deepEqual(r.refused, [`POST /api/admin/users/${ID.alice}/disable`])
    assert.deepEqual(r.writes, SIGN_UP_WRITES, 'only the sign-up itself reached the target')
  })

  test('(c) P2-3: a write before any read, with revocationKind bound only afterwards', async t => {
    const r = await proveRound(
      t,
      'vulnerable',
      `try { ${disable('alice')} } catch (e) { console.log(String(e).slice(0, 40)) }
await kovo.probe(() => kovo.user('alice').fetch('/api/me'), { params: { revocationKind: 'account_disable' } })`,
      {},
    )
    assert.equal(r.out.confirmed, false, r.brief)
    assert.deepEqual(r.refused, [`POST /api/admin/users/${ID.alice}/disable`])
    assert.deepEqual(r.writes, [], '0 mutations reached the target')
    assert.equal(r.shieldOpenAfter, false)
  })

  test('(e) P2-4: a shared revoker listing users first keeps its role; the round settles cleanly', async t => {
    const listFirst = "await kovo.user('owner').fetch('/api/admin/users')"
    const r = await proveRound(t, 'vulnerable', roundScript('disposable', listFirst))
    // Same kernel progress as (a): no tag-free arm ambiguity from the revoker's own read, no role swap.
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'fresh_login_denied_missing', r.brief)
    assertRolesKept(r)
    assert.deepEqual(
      r.hops.slice(0, 3).map(h => h.path),
      ['/api/signup', '/api/session', '/api/admin/users'],
    )
    assert.deepEqual(r.refused, [])
  })
})

describe('DJ-SSM S3 settlement subject custody (recorded round, real kernel)', () => {
  const ORIGIN = 'http://127.0.0.1:4100'
  /** An external-flow `user.loginAs` identity the round signed in (`auth-handshake:<label>`). */
  const SIGNED_UP = 'auth-handshake:signup'
  const SIGNED_IN_ALICE = 'auth-handshake:alice-creds'
  const signIn = (id: string): CodingProveHostOptions['personas'][number] => ({
    ...{ id, tenant: null, role: null, authenticated: true, routingHeaders: {} },
  })
  const ALL = [...PERSONAS, signIn(SIGNED_UP), signIn(SIGNED_IN_ALICE)]
  /** [role, persona|null, method, path, status, body, extra response headers?]; tag-free core arms, explicit grant tags. */
  type Row = readonly [
    string | undefined,
    string | null,
    string,
    string,
    number,
    unknown,
    Readonly<Record<string, string>>?,
  ]
  const NO_BROKER: ProveSessionEndingRoundPort = { kind: 'unavailable', reason: 'retest_no_broker' }
  const recordedCustodyOf = brokerWireCustody('s3-recorded')
  /**
   * The grant round passed every host subject-custody gate and reached the causal kernel, which (2B-4 recall gap)
   * refuses a read replay standing on a revoked access grant.
   */
  const assertReachedKernel = (result: {
    confirmed: boolean
    reasonCode?: string
    hint?: string
  }) => {
    assert.equal(result.confirmed, false)
    assert.notEqual(result.reasonCode, 'temporal_subject_is_shared_persona')
    assert.match(result.hint ?? '', /primitive:read_replay_unrevoked\)/, result.hint ?? '')
  }
  function settle(
    rows: readonly Row[],
    opts: {
      readonly kind?: string
      readonly signIns?: readonly string[]
      readonly sessionEndingRounds?: ProveSessionEndingRoundPort
    } = {},
  ) {
    const factLog = new HostFactLog()
    const exchanges = rows.map(
      ([role, persona, method, path, status, json, extra], i): RecordedProveExchange => {
        const seq = i + 1
        const exchangeId = `rec-${seq}`
        const body = JSON.stringify(json)
        const requestBody = method === 'GET' ? '' : '{}'
        const headers: Record<string, string> = {
          ...(persona ? { authorization: `Bearer tok-${persona}` } : {}),
          ...(requestBody === '' ? {} : { 'content-type': 'application/json' }),
        }
        const responseHeaders = { 'content-type': 'application/json', ...extra }
        const setCookie = extra?.['set-cookie']
        factLog.recordExchange({
          // Live `recordV9Exchange` custody: the sealed broker wire-auth atoms, persona bound only on a persona hop.
          wireAuthCustody: recordedCustodyOf({
            persona,
            headers,
            url: new URL(path, ORIGIN),
            setCookie: setCookie === undefined ? [] : [setCookie],
          }),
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
    const state = {
      choreography: newRoundChoreographyState(),
      hostClock: newRoundOrderClock(),
      round: 1,
      exchanges,
      canaries: [],
      bindings: newProveRoundBindings({ revocationKind: opts.kind ?? 'grant_revoke' }),
      seq: 100,
      deltaMints: new Map(),
      fork: newSharedRoundForkLedger(),
    } as unknown as RoundState
    const core = testProveHostCore({
      runId: 'run-dj-ssm-s3',
      targetOrigin: ORIGIN,
      evidence: {
        ...{ kind: 'recorded', factLog },
        recordedIds: new Set(exchanges.map(e => e.exchangeId)),
      },
      personas: ALL,
      sessionEndingRounds: opts.sessionEndingRounds ?? NO_BROKER,
    })
    // The round's own external-flow sign-ins, registered as `user.loginAs` registers them.
    for (const id of opts.signIns ?? [])
      core.hostPersonaSessions.set(id, {
        kind: 'registered',
        incarnation: {
          ...{ tenant: null, role: null, fingerprint: null, creationSeq: 0, previous: null },
          mintedBearer: { kind: 'none' },
        },
        rides: { kind: 'anonymous_jar' },
        ...{ jarKey: `jar:${id}`, headerOrigin: ORIGIN, headers: new Map(), secrets: new Set() },
        owner: state,
      } satisfies HostPersonaSlot)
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
  const rows = (subject: string, member = subject): Row[] => [
    ['preGrantControl', subject, 'GET', L, 403, DENIED],
    ['grantEvent', 'owner', 'POST', `${C}/members`, 201, { ok: true }],
    [undefined, subject, 'GET', L, 200, LINKS],
    [undefined, subject, 'GET', C, 200, COLLECTION],
    [undefined, 'owner', 'DELETE', `${C}/members/${member}`, 200, { ok: true }],
    [undefined, subject, 'GET', C, 404, DENIED],
    [undefined, null, 'GET', L, 401, DENIED],
    [undefined, subject, 'GET', L, 200, LINKS],
  ]
  const MINTED = 'u-5e1f0a93'
  /** The round signs a fresh account up (a host-tagged setup write) before it signs in as it. */
  const signUp: Row = [
    'setup',
    null,
    'POST',
    '/api/signup',
    201,
    { id: MINTED, email: 'n@fixture-a.test' },
  ]

  test('FP trap: a shared subject is a typed host gap, never a kernel confirmation', () => {
    const { result, exchanges } = settle(rows('alice'))
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'temporal_subject_is_shared_persona')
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
    // ANY subject-side arm riding a shared persona refuses, not only the baseline's.
    const mixed = new Map([...arms, ['postRevokeReplay', exchanges[7]!]])
    const provenance = (p: string) =>
      p === 'alice' ? ({ kind: 'shared' } as const) : ({ kind: 'round_provisioned' } as const)
    const swapped = new Map(mixed)
    swapped.set('baselineAuthRead', { ...exchanges[2]!, actorPersona: SIGNED_UP })
    assert.equal(temporalSubjectCustodyOf('grant_revoke', swapped, provenance).kind, 'refused')
  })

  test('(d) P1-1 TP: a loginAs subject the round signed up reaches the kernel (grant_revoke)', () => {
    assertReachedKernel(
      settle([signUp, ...rows(SIGNED_UP, MINTED)], { signIns: [SIGNED_UP] }).result,
    )
  })

  test('(d) P1-1 TP: account_disable of the signed-up subject passes subject custody, never refused as shared', () => {
    const { result } = settle([signUp, ...rows(SIGNED_UP, MINTED)], {
      kind: 'account_disable',
      signIns: [SIGNED_UP],
    })
    assert.equal(result.confirmed, false)
    // Past the shared-persona gate, the account_disable scope needs its fresh-login pair (none is recorded).
    assert.equal(result.reasonCode, 'fresh_login_denied_missing', result.hint ?? '')
  })

  test('(d) P1-1 FP: a loginAs into a shared account stays temporal_subject_is_shared_persona', () => {
    // The sign-in's own login hop answers the shared account's id: a host handshake hop never mints an identity.
    const handshake: Row = ['auth_handshake', null, 'POST', '/api/login', 200, { id: ID.alice }]
    const viaHandshake = settle([handshake, ...rows(SIGNED_IN_ALICE, ID.alice)], {
      signIns: [SIGNED_IN_ALICE],
    })
    assert.equal(viaHandshake.result.confirmed, false)
    assert.equal(viaHandshake.result.reasonCode, 'temporal_subject_is_shared_persona')
    // A script write answering an id the round already saw (a login, not a sign-up) mints nothing either.
    const seenFirst: Row = ['setup', 'alice', 'GET', '/api/me', 200, { id: ID.alice }]
    const scriptLogin: Row = ['setup', null, 'POST', '/api/session', 200, { id: ID.alice }]
    const viaScript = settle([seenFirst, scriptLogin, ...rows(SIGNED_IN_ALICE, ID.alice)], {
      signIns: [SIGNED_IN_ALICE],
    })
    assert.equal(viaScript.result.reasonCode, 'temporal_subject_is_shared_persona')
    // The same sign-up rows minus the host registration (another round's sign-in): shared, refused.
    const unregistered = settle([signUp, ...rows(SIGNED_UP, MINTED)])
    assert.equal(unregistered.result.reasonCode, 'temporal_subject_is_shared_persona')
  })

  test('(d) G3 FP trap: an anonymous login write echoing a shared id with no prior read stays shared', () => {
    // No earlier read shows alice's id: the anonymous login's response is its first appearance in the round.
    const cookie = { 'set-cookie': 'sid=s-a1; Path=/; HttpOnly' }
    const login: Row = ['setup', null, 'POST', '/api/session', 200, { id: ID.alice }, cookie]
    const bound = sessionEndingRoundsOver(attestedCustody(ORIGIN), RUN)
    for (const kind of ['account_disable', 'grant_revoke'])
      for (const sessionEndingRounds of [bound, NO_BROKER]) {
        const { result } = settle([login, ...rows(SIGNED_IN_ALICE, ID.alice)], {
          ...{ kind, signIns: [SIGNED_IN_ALICE], sessionEndingRounds },
        })
        assert.equal(result.confirmed, false, `${kind} ${sessionEndingRounds.kind}`)
        assert.equal(result.reasonCode, 'temporal_subject_is_shared_persona', result.hint ?? '')
      }
    // Each guard holds alone: the broker ledger names alice's principal whatever the login sets ...
    const bare: Row = ['setup', null, 'POST', '/api/session', 200, { id: ID.alice }]
    const viaLedger = settle([bare, ...rows(SIGNED_IN_ALICE, ID.alice)], {
      ...{ signIns: [SIGNED_IN_ALICE], sessionEndingRounds: bound },
    })
    assert.equal(viaLedger.result.reasonCode, 'temporal_subject_is_shared_persona')
    // ... and broker-less, an id spelled as a shared persona's handle never counts as minted.
    const handle: Row = ['setup', null, 'POST', '/api/session', 200, { id: 'alice' }]
    const viaHandle = settle([handle, ...rows(SIGNED_IN_ALICE, 'alice')], {
      signIns: [SIGNED_IN_ALICE],
    })
    assert.equal(viaHandle.result.reasonCode, 'temporal_subject_is_shared_persona')
    // Paired TP: the round's own sign-up write (a fresh id no ledger attests) still reaches the kernel, broker bound.
    const tp = settle([signUp, ...rows(SIGNED_UP, MINTED)], {
      ...{ signIns: [SIGNED_UP], sessionEndingRounds: bound },
    })
    assertReachedKernel(tp.result)
  })

  test('(e) P2-4 TP: the revoker listing users before the revocation never becomes a subject arm', () => {
    const list: Row = [
      undefined,
      'owner',
      'GET',
      '/api/admin/users',
      200,
      { users: [{ id: MINTED }] },
    ]
    assertReachedKernel(
      settle([signUp, list, ...rows(SIGNED_UP, MINTED)], { signIns: [SIGNED_UP] }).result,
    )
  })
})
