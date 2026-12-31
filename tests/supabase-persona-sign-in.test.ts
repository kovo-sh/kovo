/**
 * An email-and-password account of a Supabase app signs in through `kovo persona test`. `supabase-js` signs its password
 * request with the lab's public key and sends it to the gateway, an origin of its own:
 *   - `kovo lab boot` registers the gateway with the exact header lines it minted, and the sign-in browser lets those leave
 *     there; any other credential is refused as before;
 *   - an account signs in and is checked at the app's origin, whatever order the project lists its origins in;
 *   - a request the account's own origins do not cover is listed, and never reads as a wrong password.
 *
 * Hermetic: the real store, RPC handlers, route guard and write gate, and the CLI against a loopback server. The same page in
 * a real Chromium: `tests/ui/supabase-sign-in-real-browser.test.ts`; the real gateway: `tests/lab-supabase-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { LabPublicHeader } from '../src/domain.ts'
import { listenDisposable } from './helpers/disposable.ts'

const DATA = mkdtempSync(join(tmpdir(), 'kovo-supabase-sign-in-'))
process.env.KOVO_DATA_DIR = DATA
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
after(() => rmSync(DATA, { recursive: true, force: true }))

const domain = await import('../src/domain.ts')
const { createActionContext } = await import('../src/server/app/action-context.ts')
const { personasRpc } = await import('../src/server/app/rpc/personas.ts')
const { projectsRpc } = await import('../src/server/app/rpc/projects.ts')
const { store } = await import('../src/server/store.ts')
const { redact } = await import('../src/server/redact.ts')
const { personaSignIn } = await import('../src/server/boundary/custody/lab-sign-in-providers.ts')
const { createAuthWireObserver } = await import('../src/server/boundary/auth/auth-wire-observer.ts')
const { resolveAuthOriginPolicy } =
  await import('../src/server/boundary/auth/auth-origin-policy.ts')
const { installFormLoginRouteGuard } =
  await import('../src/server/boundary/auth/persona-auth-browser.ts')
const { createSignInBlockRecorder } =
  await import('../src/server/boundary/auth/sign-in-blocked-requests.ts')
const { blockedSignInReason, withCause } = await import('./helpers/sign-in-cause.ts')
const { SignInCustodyGate } = await import('../src/server/boundary/auth/form-login-write-guard.ts')
const { readSignInRequest } = await import('../src/server/boundary/auth/sign-in-write-surface.ts')
const { LabVendorSession } = await import('../src/server/boundary/egress/lab-vendor-route.ts')
const { asRawCallerHeaders } = await import('../src/server/core/http/header-planes.ts')
type AuthBrowserContext =
  import('../src/server/boundary/auth/auth-browser-driver.ts').AuthBrowserContext

const cli = (name: string) =>
  import(pathToFileURL(join(resolve(import.meta.dirname, '../packages/cli/src'), name)).href)
const repos: any = await import(
  pathToFileURL(resolve(import.meta.dirname, 'helpers/lab-supabase-repo.mjs')).href
)
const supabase: any = await cli('lab-supabase.mjs')
const { registerLabProject }: any = await cli('lab-register.mjs')
const { cmdPersonaAdd, cmdPersonaTest }: any = await cli('persona.mjs')
const { personaOrigins }: any = await cli('persona-scan.mjs')
const { createContext }: any = await cli('util.mjs')
const wire: any = await cli('wire.mjs')
const { signJwt }: any = await cli('lab-supabase-checks.mjs')

const APP: string = repos.ORIGIN
const GATEWAY: string = repos.URL_
const TOKEN_URL = `${GATEWAY}/auth/v1/token?grant_type=password`
const EMAIL = 'ada@app-a.test'
const PASSWORD = 'lab-ada$1'
const SECRET = { kind: 'secret', typed: PASSWORD, account: EMAIL } as const
const BODY = JSON.stringify({ email: EMAIL, password: PASSWORD, gotrue_meta_security: {} })

/** What `kovo lab boot` calls, on the real store: each handler behind the validator `src/actions.ts` gives it. */
const HANDLERS: Record<string, [{ parse: (data: unknown) => unknown }, unknown]> = {
  createProject: [domain.newProject, projectsRpc.createProject],
  addProjectAsset: [domain.projectAsset, projectsRpc.addProjectAsset],
  removeProjectAsset: [domain.projectAssetReference, projectsRpc.removeProjectAsset],
  registerLabGateway: [domain.registerLabGatewaySchema, personasRpc.registerLabGateway],
}
const rpc = async (name: string, data: unknown): Promise<unknown> => {
  const ctx = createActionContext()
  if (name === 'workspaceData') return projectsRpc.workspaceData(ctx)
  if (name === 'projectData') return projectsRpc.projectData(ctx, data as { projectId: string })
  const [schema, handler] = HANDLERS[name] ?? assert.fail(name)
  return (handler as (ctx: unknown, data: unknown) => unknown)(ctx, schema.parse(data))
}

/** A lab with Supabase, its keys minted and its project registered. */
async function bootedLab(t: TestContext) {
  const world = repos.lab(t, repos.block())
  const on = world.read()
  supabase.mintLabSupabase(world.repo, on, repos.NOW)
  const gateway = supabase.supabaseGateway(world.repo, on)
  const registered = await registerLabProject(rpc, null, APP, 'app-a', gateway)
  assert.equal(registered.kind, 'registered', JSON.stringify(registered))
  const projectId: string = registered.projectId
  const config = { adapter: 'browser_session', email: EMAIL } as const
  const { publicHeaders } = personaSignIn(store(), projectId, config, EMAIL)
  return { projectId, gateway, publicHeaders, keys: world.secrets() }
}

/** The page's password request with `authorization`, as the gate rules on it. */
async function ruling(
  lab: readonly LabPublicHeader[],
  authorization: string,
  { url = TOKEN_URL, body = BODY } = {},
) {
  const gate = new SignInCustodyGate({ allowLocalLab: true })
  const asked = await readSignInRequest({
    ...{ id: 'hop-1', method: 'POST', url: new URL(url), destination: 'exact' },
    target: 'subresource',
    headers: asRawCallerHeaders({ 'Content-Type': 'application/json', authorization }),
    body: { kind: 'bytes', bytes: Buffer.from(body) },
    declaredHeaders: { operator: asRawCallerHeaders({}), lab },
  })
  return await gate.withSubmit(SECRET, 5, () => gate.onBeforeRequest(asked))
}

describe("the lab's public keys", () => {
  test('sign the password request to the gateway, and nothing else does', async t => {
    const { publicHeaders, keys } = await bootedLab(t)
    const anon = keys.KOVO_SUPABASE_ANON_KEY
    const publishable = keys.KOVO_SUPABASE_PUBLISHABLE_KEY
    for (const key of [anon, publishable])
      assert.deepEqual(await ruling(publicHeaders, `Bearer ${key}`), { kind: 'continue' })

    const claims = { iss: 'supabase', role: 'authenticated', sub: randomUUID(), email: EMAIL }
    const flipped = anon.at(-1) === 'A' ? 'B' : 'A'
    for (const [what, value] of Object.entries({
      'the service_role key': `Bearer ${keys.KOVO_SUPABASE_SERVICE_ROLE_KEY}`,
      'the secret key': `Bearer ${keys.KOVO_SUPABASE_SECRET_KEY}`,
      "a signed-in user's token": `Bearer ${signJwt(keys.KOVO_SUPABASE_JWT_SECRET, claims)}`,
      'another anon token of this lab': `Bearer ${signJwt(keys.KOVO_SUPABASE_JWT_SECRET, { iss: 'supabase', role: 'anon' })}`,
      'an anon key with another last character': `Bearer ${anon.slice(0, -1)}${flipped}`,
      'an anon key cut short': `Bearer ${anon.slice(0, -1)}`,
      'an anon key with more behind it': `Bearer ${anon}x`,
      'the anon key in another scheme': `Token ${anon}`,
      'two tokens in one line': `Bearer ${anon}, Bearer ${keys.KOVO_SUPABASE_SERVICE_ROLE_KEY}`,
    })) {
      const refused = await ruling(publicHeaders, value)
      assert.ok(refused.kind === 'refuse', what)
      assert.match(refused.lostSignIn ?? '', /signed with a credential header/, what)
    }
    const elsewhere = await ruling(publicHeaders, `Bearer ${anon}`, { url: `${APP}/login` })
    assert.equal(elsewhere.kind, 'refuse', "the app's own origin is not the gateway")
    assert.equal((await ruling([], `Bearer ${anon}`)).kind, 'refuse', 'a lab nobody registered')
  })

  test('are the only values that reach the server, and are gone with the gateway', async t => {
    const { projectId, gateway, publicHeaders, keys } = await bootedLab(t)
    const sent = JSON.stringify(gateway)
    for (const [name, value] of Object.entries(keys)) {
      const open = name.endsWith('ANON_KEY') || name.endsWith('PUBLISHABLE_KEY')
      assert.equal(sent.includes(String(value)), open, name)
    }
    assert.ok(publicHeaders.length > 0 && publicHeaders.every(h => h.origin === GATEWAY))
    const again = await registerLabProject(rpc, projectId, APP, 'app-a', { kind: 'none' })
    const oldGateway = { kind: 'removed', origin: GATEWAY }
    assert.deepEqual(again, { kind: 'registered', projectId, oldGateway })
    assert.deepEqual(store().boundaryRows.projectLabGateway(projectId), { kind: 'none' })
  })

  test("are registered only for a lab, on one of the project's own origins", async t => {
    const { projectId, gateway } = await bootedLab(t)
    const register = (id: string, origin: string) =>
      rpc('registerLabGateway', {
        ...{ requestId: randomUUID(), projectId: id, gateway: { ...gateway, origin } },
      })
    await assert.rejects(register(projectId, 'http://app-b-supabase:8000'), /own origins/)
    const seeds = ['https://app-a.example']
    const live = store().createProject({
      ...{ requestId: randomUUID(), name: 'live', seeds, environment: 'public' },
    })
    await assert.rejects(register(live.id, seeds[0]!), /Only a local-lab project/)
  })

  test("are never kept as the account's session, and never replace its own token", async t => {
    const { publicHeaders, keys } = await bootedLab(t)
    const observer = createAuthWireObserver({
      policy: policyOf([APP, GATEWAY]),
      ...{ exactOriginHeadersOnly: false, recordCustody: false, onNavigationOrigin: undefined },
      publicHeaders,
      provenHeaderNames: new Set(),
    })
    const send = (token: string) =>
      observer.observeRouted({
        url: () => `${GATEWAY}/rest/v1/notes`,
        headers: () => ({ authorization: `Bearer ${token}` }),
      })
    send(keys.KOVO_SUPABASE_ANON_KEY)
    assert.deepEqual([...observer.snapshot().wireBearers], [])
    const own = signJwt(keys.KOVO_SUPABASE_JWT_SECRET, { role: 'authenticated' })
    send(own)
    send(keys.KOVO_SUPABASE_ANON_KEY)
    assert.deepEqual(observer.snapshot().wireBearers.get(GATEWAY), {
      Authorization: `Bearer ${own}`,
    })
  })
})

function policyOf(allowlist: string[]) {
  return resolveAuthOriginPolicy({
    ...{ profile: 'form_login', targetUrl: new URL(APP), allowlist, allowLocalLab: true },
    ...{ idpOrigins: [], assetOrigins: [], scopePolicy: undefined, custodyManifest: undefined },
    declaredRefreshUrl: undefined,
  })
}

/** What the sign-in browser's router did with the page's requests while the password was being submitted. */
async function routed(allowlist: string[], asked: { url: string; type: string; body?: string }[]) {
  const policy = policyOf(allowlist)
  const blocks = createSignInBlockRecorder()
  // What this router lets go, the CDP gate judges next; here nothing comes after it.
  const cdp = { send: async () => ({}), on: () => undefined, detach: async () => undefined }
  let onRoute: Parameters<AuthBrowserContext['route']>[1] | undefined
  await installFormLoginRouteGuard(
    { timeoutMs: 1_000, browserHostSafety: async () => ({ safe: true, addresses: [] }) },
    {
      route: async (_url: string, handler: typeof onRoute) => void (onRoute = handler),
      browser: () => ({ newBrowserCDPSession: async () => cdp }),
      newCDPSession: async () => cdp,
      cookies: async () => [],
    } as unknown as AuthBrowserContext,
    {
      ...{ policy, pinnedHosts: new Map() },
      observer: createAuthWireObserver({
        ...{ policy, exactOriginHeadersOnly: false, recordCustody: false },
        ...{ onNavigationOrigin: undefined, publicHeaders: [] },
        provenHeaderNames: new Set(),
      }),
      vendor: { routes: { kind: 'none' }, session: new LabVendorSession(), secrets: [] },
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
      ...{ onRefusedWrite: blocks.onRefusedWrite, onRefusedHop: blocks.onRefusedHop },
      hidden: () => [],
      listedOrigins: new Set(),
    },
  )
  const told: string[] = []
  await policy.signInWrites?.withSubmit(SECRET, 5, async () => {
    for (const { url, type, body } of asked)
      await onRoute?.({
        request: () => ({
          ...{ url: () => url, method: () => (body === undefined ? 'GET' : 'POST') },
          ...{ resourceType: () => type, headers: () => ({ 'content-type': 'application/json' }) },
          postDataBuffer: () => (body === undefined ? null : Buffer.from(body)),
        }),
        abort: async code => void told.push(`abort:${code}`),
        continue: async () => void told.push('continue'),
      })
  })
  return { told, blocked: blocks.blockedRequests([PASSWORD]) }
}
const SIGN_IN = { url: TOKEN_URL, type: 'fetch', body: BODY }
const ANALYTICS = { url: 'https://stats.example.test/a.js?u=1', type: 'script' }

describe("a request the account's origins do not cover", () => {
  test('is listed; the one that carried the password is the cause', async () => {
    const { told, blocked } = await routed([APP], [ANALYTICS, ANALYTICS, SIGN_IN])
    assert.deepEqual(told, Array(3).fill('abort:blockedbyclient'))
    assert.deepEqual(
      blocked.map(({ url, code, needed, refusedBy }) => [url, code, needed, refusedBy]),
      [
        [`${GATEWAY}/auth/v1/token`, 'scope_denied', true, 'origin_limit'],
        ['https://stats.example.test/a.js', 'scope_denied', false, 'origin_limit'],
      ],
    )
    const said = blockedSignInReason(blocked) ?? ''
    assert.ok(said.includes(`${GATEWAY}/auth/v1/token`), said)
    assert.match(
      said,
      /did not let the sign-in page send the credentials .* The app never got them/,
    )
    assert.doesNotMatch(said, /Kovo problem|rejected|CAPTCHA/)
    assert.equal(redact(said, []), said, 'its path is no secret')
  })

  test('explains nothing when the password went where it should', async () => {
    const { told, blocked } = await routed([APP, GATEWAY], [ANALYTICS, SIGN_IN])
    assert.deepEqual(told, ['abort:blockedbyclient', 'continue'])
    assert.deepEqual(
      blocked.map(b => b.needed),
      [false],
    )
    assert.equal(blockedSignInReason(blocked), null, 'so a wrong password still reads as one')
  })
})

test('a refused request keeps the words of its path; values stay redacted', () => {
  const blocks = createSignInBlockRecorder()
  const url = `${GATEWAY}/auth/v1/token?grant_type=password&code=q-secret-1`
  blocks.attach({
    on: (_event: string, listener: (request: unknown) => void) =>
      listener({ url: () => url, resourceType: () => 'fetch' }),
  } as unknown as Parameters<typeof blocks.attach>[0])
  blocks.onDenied({
    ...{ url, origin: GATEWAY, code: 'scope_denied' },
    reason: 'it was signed with a credential header ("authorization") of h-secret-1',
  })
  const said = blockedSignInReason(blocks.blockedRequests(['h-secret-1'])) ?? ''
  assert.equal(redact(said, []), said)
  assert.match(said, /needs, \/auth\/v1\/token \(it was signed .* of \[redacted\]\)/)
  assert.doesNotMatch(said, /secret-1/)
})

/** `kovo persona …` against a server that has the two origins and answers a sign-in check with `answer`. */
async function personaCommand(
  t: TestContext,
  run: (ctx: unknown, conn: object) => Promise<number>,
  { assets = [GATEWAY, APP], answer = {} as object, personas = [] as object[] } = {},
) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const registered: any[] = []
  const server = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const name = names.get(new URL(req.url ?? '/', 'http://x').pathname.split('/').at(-1))
    let result: unknown = {
      project: { labGateway: { kind: 'gateway', origin: GATEWAY, publicHeaders: [] } },
      assets: assets.map(origin => ({ origin, thirdParty: false })),
      personas: [...personas, ...registered],
    }
    if (name === 'registerPersona') {
      registered.push({ id: 'id-ada', ...wire.decodePayload(JSON.parse(raw)).data })
      result = { id: 'id-ada', handle: 'ada' }
    }
    if (name === 'testPersonaAuthAction') result = answer
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })
  const home = mkdtempSync(join(tmpdir(), 'kovo-persona-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  let stdout = ''
  const out = { stdout: (text: string) => (stdout += text), stderr: () => {} }
  const ctx = createContext({ ...{ env: {}, homedir: home, cwd: home }, ...out })
  const project = randomUUID()
  const url = `http://127.0.0.1:${server.port}`
  const code = await run(ctx, { dir: home, url, token: 'a'.repeat(64), project, json: true })
  return { code, registered, envelope: JSON.parse(stdout) }
}

describe('an account of a lab with a gateway', () => {
  test("signs in and is checked at the app's origin, though the gateway comes first", async t => {
    const io = {
      readStdin: async () => ({ kind: 'text', text: PASSWORD }),
      prompt: async () => assert.fail('no prompt'),
      fetch,
    }
    const add = (origin?: string[]) =>
      personaCommand(t, (ctx, conn) => {
        const flags = { handle: 'ada', kind: 'login', email: EMAIL, 'secret-stdin': true }
        return cmdPersonaAdd(ctx, { ...conn, ...flags, ...(origin ? { origin } : {}) }, [], io)
      })
    for (const named of [undefined, [GATEWAY, APP]]) {
      const { code, registered, envelope } = await add(named)
      assert.equal(code, 0, JSON.stringify(envelope))
      assert.deepEqual(registered[0].originAllowlist, [APP, GATEWAY])
    }
    assert.deepEqual((await add([APP])).registered[0].originAllowlist, [APP])
  })

  test("the lab's current app origin goes before an older one, and the user's own order stands", () => {
    const old = 'http://app-a-0123abcd-old:3000'
    const detail = {
      project: { labGateway: { kind: 'gateway', origin: GATEWAY } },
      assets: [GATEWAY, old, APP].map(origin => ({ origin, thirdParty: false })),
    }
    assert.deepEqual(personaOrigins(detail, [], APP), [APP, old, GATEWAY])
    assert.deepEqual(personaOrigins(detail, [], null), [old, APP, GATEWAY])
    assert.deepEqual(personaOrigins(detail, [old, APP], APP), [old, APP])
  })

  test('with the app alone, the test names the origin to add and leaves the secret alone', async t => {
    const { blocked } = await routed([APP], [SIGN_IN])
    const inputs = { identifier: true, password: true, oneTimeCode: false, ssoLink: false }
    const signIn = withCause({
      ...{ step: 'completion', url: `${APP}/login`, httpStatus: 200, inputs },
      ...{ errorResponses: [], blockedRequests: blocked, providerControl: null },
    })
    const authHint = blockedSignInReason(blocked)
    const answer = { outcome: 'failed', origin: APP, path: '/', status: null, authHint, signIn }
    const loginConfig = { adapter: 'browser_session', email: EMAIL }
    const row = { id: 'id-ada', handle: 'ada', authKind: 'login', loginConfig }
    const { envelope } = await personaCommand(
      t,
      (ctx, conn) => cmdPersonaTest(ctx, conn, ['ada']),
      { answer, personas: [{ ...row, originAllowlist: [APP] }] },
    )
    assert.equal(envelope.status, 'error', JSON.stringify(envelope))
    assert.deepEqual(envelope.data.check.signIn.blockedRequests, blocked)
    assert.doesNotMatch(JSON.stringify(envelope), /refused these credentials|CAPTCHA|kovo upgrade/)
    assert.match(
      envelope.remediation[0].message,
      new RegExp(`The secret is not .*--origin ${GATEWAY}`),
    )
    assert.match(envelope.remediation[0].command, /^kovo persona remove ada /)
  })
})
