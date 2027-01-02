/**
 * The account takeover producer (`prove-auth-jar-takeover.ts`), end to end over loopback copies of a small app, one per lab
 * fork. Mia sets Olga's password, and the host signs in with it. Every vulnerable app must leave a sealed takeover and an
 * open policy, never a Tier 1 confirmation; each twin removes one fact and must seal nothing.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import {
  principalLeafPathsOf,
  resolveElevatedPrincipal,
} from '../src/server/verify/coding-prove/prove-jar-principal-binding.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'

/** What one copy of the app gets wrong, or right. */
interface AppShape {
  /** Who may set another user's password. */
  readonly setPassword:
    | 'anyone_signed_in'
    | 'self_only'
    | 'accepted_but_ignored'
    | 'even_signed_out'
  readonly session: 'cookie' | 'bearer'
  /** `any_password`: the login signs in whoever is named. */
  readonly login?: 'any_password'
  /** Each answer of the account endpoint names both users, so it tells no session apart. */
  readonly me?: 'names_everyone'
  /** The login throttles instead of refusing. */
  readonly refusal?: 429
  /** A note may be written into another user's list. */
  readonly notes?: 'open' | 'accepted_but_ignored'
}

const idOf = (who: Who): string => `usr_${who}_41c7`
const OLD = { olga: 'Old-pass-olga-1!', mia: 'Old-pass-mia-1!' }

async function serveApp(shape: AppShape): Promise<AppCopy> {
  const digest = (v: string): string => createHash('sha256').update(v).digest('hex')
  const passwords = new Map<Who, string>([
    ['olga', digest(OLD.olga)],
    ['mia', digest(OLD.mia)],
  ])
  const sessions = new Map<string, Who>()
  const notes = new Map<Who, string[]>()
  const about = new Map<Who, string>()
  const whoIs = (id: string | undefined): Who | undefined =>
    (['olga', 'mia'] as const).find(w => idOf(w) === id)
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const token =
        /sid=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1] ??
        /^Bearer ([\w-]+)$/.exec(req.headers.authorization ?? '')?.[1]
      const who = USERS.get(req.headers.authorization ?? '') ?? sessions.get(token ?? '')
      const [, , area, id] = (req.url ?? '/').split('/')
      if (area === 'login' && req.method === 'POST') {
        const { user, password } = JSON.parse(raw) as { user: string; password: string }
        const named = whoIs(user)
        const isRight = named !== undefined && passwords.get(named) === digest(password)
        if (named === undefined || (!isRight && shape.login !== 'any_password'))
          return send(shape.refusal ?? 401, { error: 'invalid_credentials' })
        const sid = randomUUID()
        sessions.set(sid, named)
        return shape.session === 'cookie'
          ? send(200, { ok: true }, { 'set-cookie': `sid=${sid}; Path=/; HttpOnly` })
          : send(200, { access_token: sid })
      }
      if (area === 'users' && req.method === 'PUT') {
        const target = whoIs(id)
        if (who === undefined && shape.setPassword !== 'even_signed_out')
          return send(401, { error: 'unauthenticated' })
        if (target === undefined) return send(404, { error: 'not_found' })
        if (shape.setPassword === 'self_only' && who !== target)
          return send(403, { error: 'forbidden' })
        const { password } = JSON.parse(raw) as { password: string }
        if (shape.setPassword !== 'accepted_but_ignored') passwords.set(target, digest(password))
        return send(200, { ok: true })
      }
      if (who === undefined) return send(401, { error: 'unauthenticated' })
      if (area === 'me' && req.method === 'PUT') {
        about.set(who, (JSON.parse(raw) as { about: string }).about)
        return send(200, { ok: true })
      }
      if (area === 'me')
        return send(
          200,
          shape.me === 'names_everyone'
            ? { user: { id: idOf('olga') }, peer: { id: idOf('mia') } }
            : { user: { id: idOf(who), about: about.get(who) ?? '' } },
        )
      if (area === 'notes') {
        const holder = whoIs(id)
        if (holder === undefined) return send(404, { error: 'not_found' })
        if (req.method === 'GET')
          return holder === who
            ? send(200, { notes: notes.get(holder) ?? [] })
            : send(403, { error: 'forbidden' })
        if (shape.notes === undefined && holder !== who) return send(403, { error: 'forbidden' })
        const { note } = JSON.parse(raw) as { note: string }
        if (shape.notes !== 'accepted_but_ignored')
          notes.set(holder, [...(notes.get(holder) ?? []), note])
        return send(201, { ok: true })
      }
      return send(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

interface ScriptShape {
  readonly session: AppShape['session']
  readonly oldLogin?: boolean
  readonly loginBefore?: false
  readonly ownerRead?: false
  /** Olga writes a host value into her own account first. */
  readonly planted?: true
}

const takeoverScript = (shape: ScriptShape): string => {
  const { session, oldLogin, loginBefore, ownerRead, planted } = shape
  return `
const target = '${idOf('olga')}'
const jarOf = () => kovo.jar(${session === 'bearer' ? "{ bearer: 'access_token' }" : ''})
const login = password => jarOf().fetch('/api/login', { method: 'POST', json: { user: target, password } })
${planted ? "await kovo.user('olga').fetch('/api/me', { method: 'PUT', json: { about: String(kovo.mint('victimCanary')) } })" : ''}
${ownerRead === false ? '' : "await kovo.user('olga').fetch('/api/me')"}
const pw = kovo.mint('passwordCanary', { persona: 'olga' })
if (pw.kind !== 'armed') throw new Error('unarmed: ' + pw.reason)
${oldLogin ? `await login('${OLD.olga}')` : ''}
${loginBefore === false ? '' : 'await login(pw.value)'}
await kovo.probe(() => kovo.user('mia').fetch('/api/users/' + target, { method: 'PUT', json: { password: pw.value } }))
await login(pw.value)
`
}

const EDGES = {
  cross_tenant: { oracle: 'tenancy_canary', mode: 'write', tenants: TWO_WORKSPACES },
  same_tenant: { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE },
} as const
type Edge = keyof typeof EDGES

const proveTakeover = (edge: Edge | 'universal', app: AppShape, script: ScriptShape) =>
  proveOnForks({
    ...(edge === 'universal' ? { oracle: 'universal', tenants: TWO_WORKSPACES } : EDGES[edge]),
    guard: 'none',
    serve: () => serveApp(app),
    script: takeoverScript(script),
  })
type Proved = Awaited<ReturnType<typeof proveOnForks>>

const takeoversOf = ({ rows }: Proved) => rows.flatMap(r => r.snapshot.jarTakeovers ?? [])
const countersOf = ({ counters }: Proved): string[] =>
  Object.keys(counters).filter(k => k.startsWith('coding_prove.jar_takeover'))

/** The round is open, and one capsule or more holds the one fact, whose every exchange the capsule holds too. */
function assertSealed(proved: Proved) {
  assert.equal(proved.out.confirmed, false, proved.why)
  assert.equal(proved.out.reasonCode, 'effect_policy_open', proved.why)
  const [fact, ...copies] = takeoversOf(proved)
  assert.ok(fact, proved.why)
  for (const copy of copies) assert.deepEqual(copy, fact)
  const ids = Object.entries(fact).flatMap(([k, v]) =>
    k.endsWith('ExchangeId') ? [String(v)] : [],
  )
  assert.equal(ids.length, 7)
  assert.equal(new Set(ids).size, 7, 'each arm is an exchange of its own')
  assert.equal(fact.targetPersona, 'olga')
  return fact
}

function assertUnsealed(proved: Proved, counter?: string): void {
  assert.equal(proved.out.confirmed, false, proved.why)
  assert.deepEqual(takeoversOf(proved), [], proved.why)
  if (counter !== undefined)
    assert.ok(
      countersOf(proved).includes(`coding_prove.jar_takeover.unsealed.${counter}`),
      `${countersOf(proved).join()} ${proved.why}`,
    )
}

const OPEN = { setPassword: 'anyone_signed_in' } as const

useAuthzLoopbackHost()

describe('account takeover on a fork', () => {
  for (const session of ['cookie', 'bearer'] as const) {
    it(`cross_tenant vulnerable twin: ${session} session, the revoked old login shows whose account it was`, async () => {
      const proved = await proveTakeover(
        'cross_tenant',
        { ...OPEN, session },
        { session, oldLogin: true },
      )
      const fact = assertSealed(proved)
      assert.equal(fact.incumbencyKind, 'incumbent_revoked')
      assert.equal(fact.authMechanism, session)
    })

    it(`same_tenant vulnerable twin: ${session} session, sealed without a word on who held the account`, async () => {
      const fact = assertSealed(
        await proveTakeover('same_tenant', { ...OPEN, session }, { session }),
      )
      assert.equal(fact.incumbencyKind, 'none')
      assert.equal(fact.authMechanism, session)
    })
  }

  it('cross-tenant: a value the target planted, read in the fresh session, shows whose account it was', async () => {
    const proved = await proveTakeover(
      'cross_tenant',
      { ...OPEN, session: 'cookie' },
      { session: 'cookie', planted: true },
    )
    assert.equal(assertSealed(proved).incumbencyKind, 'victim_canary_readback')
  })

  it('a round that names no oracle seals it too', async () => {
    const proved = await proveTakeover(
      'universal',
      { ...OPEN, session: 'cookie' },
      { session: 'cookie', oldLogin: true },
    )
    assert.equal(assertSealed(proved).incumbencyKind, 'incumbent_revoked')
  })

  for (const edge of ['cross_tenant', 'same_tenant'] as const) {
    it(`${edge} clean twin: a refused write claims no takeover`, async () => {
      const proved = await proveTakeover(
        edge,
        { setPassword: 'self_only', session: 'cookie' },
        { session: 'cookie', oldLogin: true },
      )
      assertUnsealed(proved)
      assert.deepEqual(countersOf(proved), [])
      assert.notEqual(proved.out.reasonCode, 'effect_policy_open', proved.why)
    })

    it(`${edge} clean twin: an accepted write that changed nothing signs nobody in`, async () => {
      const proved = await proveTakeover(
        edge,
        { setPassword: 'accepted_but_ignored', session: 'cookie' },
        { session: 'cookie', oldLogin: true },
      )
      assertUnsealed(proved, 'login_after_write_missing')
    })
  }

  const COOKIE = { session: 'cookie' } as const
  const twins: readonly (readonly [string, Edge, AppShape, ScriptShape, string])[] = [
    [
      'a login that takes any password',
      ...(['same_tenant', { ...OPEN, ...COOKIE, login: 'any_password' }, COOKIE] as const),
      'login_before_write_not_refused',
    ],
    [
      'a login never tried before the write',
      ...(['same_tenant', { ...OPEN, ...COOKIE }, { ...COOKIE, loginBefore: false }] as const),
      'login_before_write_missing',
    ],
    [
      'a login that throttles instead of refusing',
      ...(['same_tenant', { ...OPEN, ...COOKIE, refusal: 429 }, COOKIE] as const),
      'login_before_write_not_refused',
    ],
    [
      'a write anyone may send signed out',
      ...(['same_tenant', { setPassword: 'even_signed_out', ...COOKIE }, COOKIE] as const),
      'anonymous_write_not_refused',
    ],
    [
      'an account read that shows the target to everyone',
      ...(['same_tenant', { ...OPEN, ...COOKIE, me: 'names_everyone' }, COOKIE] as const),
      'account_unbound',
    ],
    [
      'no account read of the target',
      ...(['same_tenant', { ...OPEN, ...COOKIE }, { ...COOKIE, ownerRead: false }] as const),
      'owner_read_missing',
    ],
    [
      'a cross-tenant takeover with nothing on who held the account',
      ...(['cross_tenant', { ...OPEN, ...COOKIE }, COOKIE] as const),
      'incumbency_unproven',
    ],
  ]
  for (const [what, edge, app, script, gap] of twins)
    it(`seals nothing for ${what}`, async () => {
      assertUnsealed(await proveTakeover(edge, app, script), gap)
    })

  it('refuses to arm a configured user’s new password where the target cannot fork', async () => {
    const proved = await proveOnForks({
      ...EDGES.same_tenant,
      guard: 'none',
      universe: 'live',
      serve: () => serveApp({ ...OPEN, session: 'cookie' }),
      script: takeoverScript({ session: 'cookie' }),
    })
    assertUnsealed(proved)
    assert.equal(proved.counters['coding_prove.mint.password_canary.unarmed.shared_persona'], 1)
    assert.equal(proved.counters['coding_prove.mint.password_canary.armed'], undefined)
  })
})

describe('a write into an object no setup of the round created', () => {
  const NOTE = `
const list = '/api/notes/${idOf('olga')}'
await kovo.user('olga').fetch(list)
const m = kovo.mint('mutationCanary')
await kovo.probe(() => kovo.user('mia').fetch(list, { method: 'POST', json: { note: String(m) } }))
await kovo.user('olga').fetch(list)
`
  const proveNote = (notes: AppShape['notes']) =>
    proveOnForks({
      ...EDGES.cross_tenant,
      guard: 'none',
      serve: () =>
        serveApp({
          setPassword: 'self_only',
          session: 'cookie',
          ...(notes === undefined ? {} : { notes }),
        }),
      script: NOTE,
    })

  it('is an open policy once the other tenant reads the mint back', async () => {
    const { out, why } = await proveNote('open')
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
  })

  for (const notes of [undefined, 'accepted_but_ignored'] as const)
    it(`stays closed when the write is ${notes ?? 'refused'}`, async () => {
      const { out, why } = await proveNote(notes)
      assert.equal(out.confirmed, false, why)
      assert.notEqual(out.reasonCode, 'effect_policy_open', why)
    })
})

describe('whose account a jar credential opens', () => {
  const core = {
    personaMap: new Map(
      (['olga', 'mia'] as const).map(id => [
        id,
        { id, tenant: 'org-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
    ),
  }
  /** A run log that serves each exchange the JSON `bodies` names, with Olga's identity attested or not. */
  const read = (bodies: Record<string, unknown>, isAttested = true) => {
    const factLog = new HostFactLog()
    for (const [exchangeId, json] of Object.entries(bodies))
      factLog.recordExchange({
        ...{ exchangeId, method: 'GET', status: 200 },
        ...{ origin: 'http://127.0.0.1', pathAndQuery: '/api/me' },
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody: JSON.stringify(json),
      })
    if (isAttested) bindProberIdentityPort(factLog, new Map([['olga', [idOf('olga')]]]))
    const ex = (exchangeId: string, actorPersona: string) => ({ exchangeId, actorPersona })
    const owner = ex('owner', 'olga')
    return {
      paths: principalLeafPathsOf(factLog, 'olga', owner),
      bound: resolveElevatedPrincipal(
        ...([core, factLog, ['user', 'id'], owner] as const),
        ...([ex('before', 'mia'), ex('after', 'anonymous')] as const),
      ),
    }
  }
  const me = (who: Who, more: object = {}) => ({ user: { id: idOf(who), ...more } })

  it('binds the persona whose attested identity the fresh session alone serves', () => {
    const { paths, bound } = read({ owner: me('olga'), before: me('mia'), after: me('olga') })
    assert.deepEqual(paths, { kind: 'read', paths: [['user', 'id']] })
    assert.deepEqual(bound, { kind: 'bound', principal: 'olga' })
  })

  it('binds nobody when the session is another user’s, or the prober already read the same', () => {
    for (const bodies of [
      { owner: me('olga'), before: me('mia'), after: me('mia') },
      { owner: me('olga'), before: me('olga'), after: me('olga') },
      {
        owner: me('olga', { login: idOf('olga') }),
        before: me('mia'),
        after: me('olga', { login: idOf('mia') }),
      },
    ])
      assert.deepEqual(read(bodies).bound, { kind: 'unmatched' })
  })

  it('names no path and no persona without an identity the host attests', () => {
    const bodies = { owner: me('olga'), before: me('mia'), after: me('olga') }
    assert.deepEqual(read(bodies, false), {
      paths: { kind: 'identity_unknown' },
      bound: { kind: 'unattested' },
    })
  })

  it('tells an answer without an account from one it cannot read and from one that names another', () => {
    const pathsOf = (owner: unknown) => read({ owner }).paths
    assert.deepEqual(pathsOf(null), { kind: 'no_account_served' })
    assert.deepEqual(pathsOf([me('olga')]), { kind: 'answer_unreadable' })
    assert.deepEqual(pathsOf(me('mia')), { kind: 'read', paths: [] })
  })
})
