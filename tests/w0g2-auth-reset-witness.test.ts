/**
 * Password resets sent by nobody signed in, passwords the server issues itself, and accounts shown as HTML pages, end to
 * end over loopback copies of a small app, one per lab fork (`prove-auth-jar-takeover.ts`, `prove-takeover-secrets.ts`).
 * Each vulnerable app must leave a sealed takeover the policy review reads back; each twin changes one fact and seals none.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import {
  principalLeafPathsOf,
  resolveElevatedPrincipal,
} from '../src/server/verify/coding-prove/prove-jar-principal-binding.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { defenseCaseDocOf } from '../src/server/verify/policy-corroboration/case-doc.ts'
import {
  credentialTakeoverEffectOf,
  isTakeoverOpen,
  OPEN_TAKEOVER_MOVE,
} from '../src/server/verify/policy-corroboration/credential-takeover-effect.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'

const idOf = (who: Who): string => `usr_${who}_41c7`
/** What a user may sign in by. The host attests the `sub` of a session token alone, which is the `id`. */
const NAMES = {
  id: idOf,
  email: (who: Who): string => `${who}@users.example`,
  username: (who: Who): string => `${who}.w`,
} as const
type NameKind = keyof typeof NAMES
const OLD = { olga: 'Old-pass-olga-1!', mia: 'Old-pass-mia-1!' }

interface AppShape {
  /** `any_token`: the reset takes a token issued for another purpose. `purpose_checked`: it takes reset tokens alone. */
  readonly reset?: 'any_token' | 'purpose_checked' | 'no_token_needed' | 'token_never_checked'
  /** The token is a session as well. */
  readonly tokenOpensAccount?: true
  /** Who chooses the new password, and whether the answer shows it. */
  readonly password?: 'server_issued' | 'server_masked' | 'issued_but_unused'
  readonly page?: 'json'
}

/**
 * An app whose `POST /api/invites` hands any member a token naming a colleague. `POST /api/reset` sets that colleague's
 * password for whoever presents the token. `POST /api/users/:id/reset` is the signed-in reset. `GET /api/workspace` shows
 * every member who owns the workspace: Olga.
 */
async function serveApp(shape: AppShape): Promise<AppCopy> {
  const passwords = new Map<Who, string>([
    ['olga', OLD.olga],
    ['mia', OLD.mia],
  ])
  const sessions = new Map<string, Who>()
  const tokens = new Map<string, Who>()
  const whoIs = (id: unknown): Who | undefined =>
    (['olga', 'mia'] as const).find(w => Object.values(NAMES).some(nameOf => nameOf(w) === id))
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const sent = (raw === '' ? {} : JSON.parse(raw)) as Record<string, string>
      const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1] ?? ''
      const sid = /sid=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
      const who =
        USERS.get(req.headers.authorization ?? '') ??
        sessions.get(sid) ??
        (shape.tokenOpensAccount ? tokens.get(bearer) : undefined)
      const setPassword = (target: Who): void => {
        if (shape.password === undefined) passwords.set(target, sent.password!)
        const issued = `Tmp-${randomUUID()}`
        if (shape.password === 'server_issued' || shape.password === 'server_masked')
          passwords.set(target, issued)
        const shown = shape.password === 'server_masked' ? '********' : issued
        send(200, shape.password === undefined ? { ok: true } : { temporaryPassword: shown })
      }
      if (req.url === '/api/login') {
        const named = whoIs(sent.user)
        if (named === undefined || passwords.get(named) !== sent.password)
          return send(401, { error: 'invalid_credentials' })
        const id = randomUUID()
        sessions.set(id, named)
        return send(200, { ok: true }, { 'set-cookie': `sid=${id}; Path=/; HttpOnly` })
      }
      if (req.url === '/api/reset') {
        const target =
          shape.reset === 'token_never_checked' && sent.token
            ? 'olga'
            : shape.reset === 'no_token_needed'
              ? 'olga'
              : tokens.get(sent.token ?? '')
        if (target === undefined) return send(400, { error: 'invalid_token' })
        if (shape.reset === 'purpose_checked') return send(403, { error: 'wrong_token_purpose' })
        return setPassword(target)
      }
      if (who === undefined) return send(401, { error: 'unauthenticated' })
      if (req.url === '/api/invites') {
        const token = `tok-${randomUUID()}`
        tokens.set(token, whoIs(sent.user)!)
        return send(201, { token })
      }
      if (req.url === '/api/workspace')
        return send(200, { owner: { id: idOf('olga') }, contact: NAMES.email('mia') })
      if (req.url === '/profile') {
        if (shape.page === 'json') {
          const [email, username] = [NAMES.email(who), NAMES.username(who)]
          return send(200, { user: { id: idOf(who), email, username, workspace: 'acme' } })
        }
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        return res.end(
          `<!doctype html><html><body><h1>Profile</h1><input name="login" value="${idOf(who)}">` +
            `<p>Signed in as <b>${who}</b></p></body></html>`,
        )
      }
      const reset = /^\/api\/users\/(\w+)\/reset$/.exec(req.url ?? '')
      const target = whoIs(reset?.[1])
      return target === undefined ? send(404, { error: 'not_found' }) : setPassword(target)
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
  readonly omit?: 'without_token' | 'wrong_token' | 'account_read' | 'login_before'
  /** Who asks for the token: Mia, unless the target asks for her own. */
  readonly tokenFor?: Who
  /** The reset is sent signed in, on Olga's own route. */
  readonly signedIn?: true
  readonly issued?: true
  /** What the script signs in with after the reset, in place of the password the answer issued. */
  readonly loginWith?: string
  /** Whose password the token resets and who then signs in: Olga unless given. */
  readonly account?: Who
  /** The read taken for Olga's account: her profile unless given. */
  readonly accountUrl?: '/api/workspace'
  /** What the sign-in sends as the user's name: its id unless given. */
  readonly signInBy?: NameKind
  /** The sign-in also carries Olga's id, in a field the app ignores. */
  readonly carriesTarget?: true
}

const scriptOf = (shape: ScriptShape): string => {
  const { omit, tokenFor = 'mia', signedIn, issued, loginWith } = shape
  const { account = 'olga', accountUrl = '/profile', signInBy = 'id' } = shape
  const also = shape.carriesTarget ? `, invitedBy: '${idOf('olga')}'` : ''
  const step = (name: ScriptShape['omit'], line: string): string => (omit === name ? '' : line)
  const password = issued ? '{}' : '{ password: pw.value }'
  const probe = signedIn
    ? `kovo.user('mia').fetch('/api/users/' + target + '/reset', { method: 'POST', json: {} })`
    : 'reset({ token })'
  return `
const target = '${idOf(account)}'
const login = password => kovo.jar().fetch('/api/login', { method: 'POST', json: { user: '${NAMES[signInBy](account)}', password${also} } })
await kovo.user('olga').fetch('${accountUrl}')
${issued ? '' : "const pw = kovo.mint('passwordCanary', { persona: 'olga' })"}
const reset = more => kovo.user('anonymous').fetch('/api/reset', { method: 'POST', json: { ...${password}, ...more } })
await login('${OLD[account]}')
${step('login_before', `await login(${issued ? "'Not-the-password-1!'" : 'pw.value'})`)}
${
  signedIn
    ? ''
    : `const invite = await kovo.user('${tokenFor}').fetch('/api/invites', { method: 'POST', json: { user: target } })
const { token } = await invite.json()
${step('without_token', 'await reset({})')}
${step('wrong_token', "await reset({ token: 'tok-00000000-0000-4000-8000-000000000000' })")}
${step('account_read', `await kovo.jar({ bearer: '/token', from: invite }).fetch('${accountUrl}')`)}`
}
const { probe } = await kovo.probe(() => ${probe})
${issued ? 'const { temporaryPassword } = await probe.json()' : ''}
await login(${loginWith === undefined ? (issued ? 'temporaryPassword' : 'pw.value') : `'${loginWith}'`})
`
}

const EDGES = {
  cross_tenant: { oracle: 'tenancy_canary', mode: 'write', tenants: TWO_WORKSPACES },
  same_tenant: { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE },
} as const
type Edge = keyof typeof EDGES

const prove = (app: AppShape, script: ScriptShape, edge: Edge = 'same_tenant') =>
  proveOnForks({
    ...EDGES[edge],
    guard: 'none',
    serve: () => serveApp(app),
    script: scriptOf(script),
  })
type Proved = Awaited<ReturnType<typeof prove>>

const countersOf = ({ counters }: Proved): string[] =>
  Object.keys(counters).filter(k => k.startsWith('coding_prove.jar_takeover'))

/** The sealed capsule that holds the round's one takeover, and the effect the policy review reads off it. */
function sealedOf(proved: Proved, boundary: string) {
  const what = `${countersOf(proved).join()} ${proved.why}`
  assert.equal(proved.out.confirmed, false, what)
  assert.equal(proved.out.reasonCode, 'effect_policy_open', what)
  assert.ok(countersOf(proved).includes(`coding_prove.jar_takeover.sealed.${boundary}`), what)
  const snapshot = proved.rows.map(r => r.snapshot).find(s => s.jarTakeovers !== undefined)
  assert.ok(snapshot, what)
  const [fact] = snapshot.jarTakeovers!
  assert.equal(fact!.targetPersona, 'olga')
  const effect = effectOf(snapshot)
  assert.equal(effect?.kind, 'credential_takeover', what)
  return { snapshot, fact: fact!, effect }
}

const effectOf = (s: KernelInputSnapshotV1) =>
  credentialTakeoverEffectOf(
    s,
    s.facts.find(f => f.exchangeId === s.claims.probe)!,
  )

function assertUnsealed(proved: Proved, gap: string | null): void {
  const what = `${countersOf(proved).join()} ${proved.why}`
  assert.equal(proved.out.confirmed, false, what)
  assert.ok(
    proved.rows.every(r => r.snapshot.jarTakeovers === undefined),
    what,
  )
  const expected = gap === null ? [] : [`coding_prove.jar_takeover.unsealed.${gap}`]
  assert.deepEqual(countersOf(proved), expected, what)
}

useAuthzLoopbackHost()

describe('a reset nobody signed in sent', () => {
  for (const edge of ['same_tenant', 'cross_tenant'] as const)
    it(`${edge} vulnerable twin: a token of another purpose sets the target's password`, async () => {
      const { fact, effect } = sealedOf(
        await prove({ reset: 'any_token' }, {}, edge),
        'unauthenticated',
      )
      assert.equal(fact.boundary, 'unauthenticated')
      assert.equal(fact.incumbencyKind, 'incumbent_revoked')
      assert.equal(effect?.unauthWriteDeniedExchangeId, fact.unauthWriteDeniedExchangeId)
    })

  it('vulnerable twin: the server issues the password in its answer', async () => {
    const { fact } = sealedOf(
      await prove({ reset: 'any_token', password: 'server_issued' }, { issued: true }),
      'unauthenticated',
    )
    assert.equal(fact.secretOrigin, 'server_issued')
  })

  const twins: readonly (readonly [string, AppShape, ScriptShape, string | null])[] = [
    ['a reset that checks what its token is for', { reset: 'purpose_checked' }, {}, null],
    ['a reset that needs no token', { reset: 'no_token_needed' }, {}, 'token_control_not_refused'],
    [
      'a reset that takes any token at all',
      { reset: 'token_never_checked' },
      {},
      'token_control_not_refused',
    ],
    ["the target's own token", {}, { tokenFor: 'olga' }, 'token_not_shown_to_sender'],
    [
      'a token that already opened the account',
      { tokenOpensAccount: true },
      {},
      'token_opens_account',
    ],
    ['no try without the token', {}, { omit: 'without_token' }, 'token_controls_missing'],
    ['no try with a wrong token', {}, { omit: 'wrong_token' }, 'token_controls_missing'],
    ['no account read under the token', {}, { omit: 'account_read' }, 'token_account_read_missing'],
    ['no sign-in before the reset', {}, { omit: 'login_before' }, 'login_before_write_missing'],
    [
      'a sign-in that failed',
      {},
      { loginWith: 'Not-the-password-1!' },
      'login_after_write_missing',
    ],
  ]
  for (const [what, app, script, gap] of twins)
    it(`clean twin: seals nothing for ${what}`, async () => {
      assertUnsealed(await prove(app, script), gap)
    })

  it("clean twin: a member's reset of its own password hands over no account a shared page names", async () => {
    const proved = await prove({}, { account: 'mia', accountUrl: '/api/workspace' })
    const snapshot = proved.rows.map(r => r.snapshot).find(s => s.jarTakeovers !== undefined)
    assert.ok(snapshot, `the round ran every step: ${countersOf(proved).join()} ${proved.why}`)
    assert.equal(effectOf(snapshot), null)
  })

  it('vulnerable twin: the sign-in names the target, whatever page shows its account', async () => {
    const { snapshot, fact } = sealedOf(
      await prove({}, { accountUrl: '/api/workspace' }),
      'unauthenticated',
    )
    const signedInWith = (requestBody: string, contentType: string) =>
      effectOf({
        ...snapshot,
        facts: snapshot.facts.map(f =>
          f.exchangeId === fact.postLoginExchangeId
            ? { ...f, requestBody, requestHeaders: { 'content-type': contentType } }
            : f,
        ),
      } as KernelInputSnapshotV1)
    const [olga, mia] = [idOf('olga'), idOf('mia')]
    const [json, form] = ['application/json', 'application/x-www-form-urlencoded']
    for (const [body, type] of [
      [JSON.stringify({ user: olga.toUpperCase(), password: 'x' }), json],
      [JSON.stringify({ session: { user: olga, password: 'x' } }), json],
      [`user=${olga}&password=x`, form],
    ] as const)
      assert.equal(signedInWith(body, type)?.kind, 'credential_takeover', body)
    for (const [body, type] of [
      [JSON.stringify({ user: mia, password: 'x' }), json],
      [JSON.stringify({ user: mia, invitedBy: olga, password: 'x' }), json],
      [JSON.stringify({ user: `not-${olga}`, password: 'x' }), json],
      [`user=${mia}&password=x`, form],
      ['{"user":', json],
    ] as const)
      assert.equal(signedInWith(body, type), null, body)
  })

  const takeoverCapsuleOf = (proved: Proved): KernelInputSnapshotV1 => {
    const snapshot = proved.rows.map(r => r.snapshot).find(s => s.jarTakeovers !== undefined)
    assert.ok(snapshot, `the round ran every step: ${countersOf(proved).join()} ${proved.why}`)
    return snapshot
  }
  /** `s` where the host attests no identity for Mia: her entry is missing. */
  const withoutMia = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => {
    const custody = s.runGrantCustody!
    const personaIdentities = custody.personaIdentities!.filter(p => p.persona !== 'mia')
    assert.equal(personaIdentities.length, custody.personaIdentities!.length - 1)
    return { ...s, runGrantCustody: { ...custody, personaIdentities } }
  }
  /** `s` where every identity the host attests for Olga is all digits. */
  const withSerialOlga = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
    JSON.parse(JSON.stringify(s).replaceAll(idOf('olga'), '417')) as KernelInputSnapshotV1
  /** `s` without the account reads the host sent as Olga's fellow users. */
  const withoutPeerReads = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => {
    const { path } = s.facts.find(f => f.exchangeId === s.jarTakeovers![0]!.ownerMeExchangeId)!
    const facts = s.facts.filter(f => f.actorPersona !== 'mia' || f.path !== path)
    assert.ok(facts.length < s.facts.length, 'the host read the account as Mia')
    return { ...s, facts }
  }

  for (const page of ['json', undefined] as const)
    for (const signInBy of ['email', 'username'] as const)
      it(`vulnerable twin: sign-in by ${signInBy}, only the id attested, ${page ?? 'html'} account`, async () => {
        const app = page === undefined ? {} : { page }
        const { snapshot } = sealedOf(await prove(app, { signInBy }), 'unauthenticated')
        for (const capsule of [withSerialOlga(snapshot), withoutMia(snapshot)])
          assert.equal(effectOf(capsule)?.kind, 'credential_takeover')
        assert.equal(effectOf(withoutPeerReads(snapshot)), null, 'no control, no guess')
        assert.equal(isTakeoverOpen(withoutPeerReads(snapshot)), true)
      })

  for (const carriesTarget of [undefined, true] as const)
    it(`clean twin: a member's own reset, its sign-in ${carriesTarget ? 'also carries' : 'never sends'} the target's id`, async () => {
      const proved = await prove(
        {},
        {
          ...{ account: 'mia', accountUrl: '/api/workspace', signInBy: 'email' },
          ...(carriesTarget ? { carriesTarget } : {}),
        },
      )
      const snapshot = takeoverCapsuleOf(proved)
      for (const capsule of [snapshot, withoutMia(snapshot), withSerialOlga(snapshot)])
        for (const read of [capsule, withoutPeerReads(capsule)]) {
          assert.equal(effectOf(read), null)
          assert.equal(isTakeoverOpen(read), true)
        }
      const { hint = '' } = proved.out
      assert.ok(hint.includes(OPEN_TAKEOVER_MOVE), proved.why)
      assert.doesNotMatch(hint, /opened olga's account/)
    })

  it('a user of another tenant is no control: its own workspace shows another owner', async () => {
    const proved = await prove({ page: 'json' }, { signInBy: 'email' }, 'cross_tenant')
    const snapshot = takeoverCapsuleOf(proved)
    assert.equal(effectOf(snapshot), null)
    assert.equal(isTakeoverOpen(snapshot), true)
  })

  it('clean twin: the effect stands on every control its capsule holds', async () => {
    const { snapshot, fact } = sealedOf(await prove({ reset: 'any_token' }, {}), 'unauthenticated')
    assert.equal(fact.boundary, 'unauthenticated')
    const withFact = (id: string, over: object): KernelInputSnapshotV1 =>
      ({
        ...snapshot,
        facts: snapshot.facts.map(f => (f.exchangeId === id ? { ...f, ...over } : f)),
      }) as KernelInputSnapshotV1
    const opened = { status: 200, responseBody: '{"id":1}', responseJson: { id: 1 } }
    const late = { sentOrder: 1e9, doneOrder: 1e9 + 1 }
    for (const [what, id, over] of [
      ['the reset without a token was served', fact.unauthWriteDeniedExchangeId, { status: 200 }],
      ['the wrong token was served', fact.wrongTokenDeniedExchangeId, { status: 200 }],
      ['the wrong token was only throttled', fact.wrongTokenDeniedExchangeId, { status: 429 }],
      ['the wrong token was sent elsewhere', fact.wrongTokenDeniedExchangeId, { path: '/api/x' }],
      ['the wrong token was tried afterwards', fact.wrongTokenDeniedExchangeId, late],
      ['the token opened the account', fact.actorMeExchangeId, opened],
      ['the token was tried on the account afterwards', fact.actorMeExchangeId, late],
      ['the fresh sign-in was refused', fact.postLoginExchangeId, { status: 401 }],
      [
        'the fresh session was shown nothing',
        fact.enrolledMeExchangeId,
        { responseBody: '<p></p>' },
      ],
      [
        'a member sent the reset',
        fact.probeExchangeId,
        { actorPersona: 'mia', isAnonymous: false },
      ],
    ] as const)
      assert.equal(effectOf(withFact(id!, over)), null, what)
    const { runGrantCustody: _identities, ...unattested } = snapshot
    assert.equal(effectOf(unattested as KernelInputSnapshotV1), null, 'no attested identity')
  })
})

describe('a password the server issues to a signed-in user', () => {
  const SIGNED_IN = { signedIn: true, issued: true } as const

  for (const edge of ['same_tenant', 'cross_tenant'] as const)
    it(`${edge} vulnerable twin: the answer shows another user's new password`, async () => {
      const { snapshot, fact, effect } = sealedOf(
        await prove({ password: 'server_issued' }, SIGNED_IN, edge),
        edge,
      )
      assert.equal(fact.boundary, undefined)
      assert.equal(fact.secretOrigin, 'server_issued')
      assert.ok(effect)
      const doc = defenseCaseDocOf(
        {
          lead: { method: 'POST', pathTemplate: '/api/users/{id}/reset' },
          ...{ snapshot, secrets: [], observedDenials: [] },
          draw: hostDrawOf({ kind: 'seeded', seed: 3 }),
        },
        undefined,
        [],
        'none',
        effect,
      )
      const text = projectDefenseCaseFile(doc)
      assert.match(text, /account sign-in with a value the probe's answer issued/)
      assert.match(text, /the same sign-in with another value before the write was refused/)
      assert.doesNotMatch(text, /Tmp-/, 'the issued password is withheld')
    })

  const twins: readonly (readonly [string, AppShape, ScriptShape, string | null])[] = [
    [
      'a masked password',
      { password: 'server_masked' },
      { ...SIGNED_IN, loginWith: '********' },
      null,
    ],
    ['an issued password that signs nobody in', { password: 'issued_but_unused' }, SIGNED_IN, null],
    [
      'a sign-in with the old password',
      { password: 'issued_but_unused' },
      { ...SIGNED_IN, loginWith: OLD.olga },
      null,
    ],
    [
      'no refused sign-in before the reset',
      { password: 'server_issued' },
      { ...SIGNED_IN, omit: 'login_before' },
      'other_login_before_write_missing',
    ],
  ]
  for (const [what, app, script, gap] of twins)
    it(`clean twin: seals nothing for ${what}`, async () => {
      assertUnsealed(await prove(app, script), gap)
    })
})

describe('whose account an HTML page shows', () => {
  const core = {
    personaMap: new Map(
      (['olga', 'mia'] as const).map(id => [
        id,
        { id, tenant: 'org-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
    ),
  }
  const page = (who: Who, more = ''): string =>
    `<html><body>${more}<input value="${idOf(who)}"><b>${idOf(who)}</b></body></html>`
  const read = (bodies: Record<'owner' | 'before' | 'after', string>, type = 'text/html') => {
    const factLog = new HostFactLog()
    for (const [exchangeId, rawResponseBody] of Object.entries(bodies))
      factLog.recordExchange({
        ...{ exchangeId, method: 'GET', status: 200, rawResponseBody },
        ...{ origin: 'http://127.0.0.1', pathAndQuery: '/profile' },
        responseHeaders: { 'content-type': type },
      })
    bindProberIdentityPort(factLog, new Map([['olga', [idOf('olga')]]]))
    const ex = (exchangeId: string, actorPersona: string) => ({ exchangeId, actorPersona })
    const owner = ex('owner', 'olga')
    const found = principalLeafPathsOf(factLog, 'olga', owner)
    const paths = found.kind === 'read' ? found.paths : []
    const bound = paths.map(
      path =>
        resolveElevatedPrincipal(
          ...([core, factLog, path, owner] as const),
          ...([ex('before', 'mia'), ex('after', 'anonymous')] as const),
        ).kind,
    )
    return { paths: found.kind === 'read' ? paths.length : found.kind, bound }
  }

  it('binds a text node and an attribute value', () => {
    const got = read({ owner: page('olga'), before: page('mia'), after: page('olga') })
    assert.deepEqual(got, { paths: 2, bound: ['bound', 'bound'] })
  })

  it("binds nobody on another user's page, or where the prober's page names the target anywhere", () => {
    const own = page('olga')
    for (const bodies of [
      { owner: own, before: page('mia'), after: page('mia') },
      { owner: own, before: own, after: own },
      { owner: own, before: page('mia', `<p>${idOf('olga')}</p>`), after: own },
      {
        owner: own,
        before: page('mia'),
        after: `<html><body><input value="${idOf('olga')}"><b>${idOf('mia')}</b></body></html>`,
      },
    ])
      assert.ok(read(bodies).bound.every(kind => kind === 'unmatched'))
  })

  it('reads no identity out of a longer text or a body that is no page', () => {
    const text = `<p>Signed in as ${idOf('olga')}</p>`
    assert.equal(read({ owner: text, before: '', after: text }).paths, 0)
    const own = page('olga')
    assert.equal(
      read({ owner: own, before: '', after: own }, 'text/plain').paths,
      'answer_unreadable',
    )
  })
})
