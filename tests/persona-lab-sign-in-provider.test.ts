/**
 * A lab running Clerk in test mode signs its test accounts in at the Clerk Frontend API, an outside multi-tenant origin
 * R4-H-3 never admits as a persona origin. `kovo lab boot` (and `kovo persona add` in the lab's repo) registers it as
 * the project's sign-in provider; the server derives the origin from the publishable key, attaches it to credential
 * personas as an auth-only origin (`loginConfig.idpOrigins`), and refuses any other identity-provider origin by hand.
 *
 * The CLI half runs `kovo persona add` against the real server functions behind a loopback HTTP server: each one is
 * the exact validator schema and RPC handler `src/actions.ts` wires (pinned below against its source; TanStack's
 * compiler, which a plain `node --test` lacks, only adds the HTTP routing), over a real store. Only the HTTP transport
 * codec is the CLI's own.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { z } from 'zod'
import { inFormField } from './helpers/auth-browser-driver-fake.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { SignInFailed, succeeded } from './helpers/sign-in-result.ts'

const DATA = mkdtempSync(join(tmpdir(), 'kovo-lab-sign-in-data-'))
process.env.KOVO_DATA_DIR = DATA
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
after(() => rmSync(DATA, { recursive: true, force: true }))

const domain = await import('../src/domain.ts')
const { createActionContext } = await import('../src/server/app/action-context.ts')
const { personasRpc } = await import('../src/server/app/rpc/personas.ts')
const { projectsRpc } = await import('../src/server/app/rpc/projects.ts')
const { store } = await import('../src/server/store.ts')
const { listProjectPersonas } = await import('../src/server/boundary/custody/vault.ts')
const { personaSignIn } = await import('../src/server/boundary/custody/lab-sign-in-providers.ts')
const { resolveAuthOriginPolicy } =
  await import('../src/server/boundary/auth/auth-origin-policy.ts')
const { PersonaAuthManager } = await import('../src/server/boundary/auth/persona-auth.ts')
const { testPersonaAuth } = await import('../src/server/boundary/auth/persona-auth-probe.ts')
const { RequestBroker } = await import('../src/server/boundary/transport/broker.ts')

const ROOT = resolve(import.meta.dirname, '..')
const load = (rel: string) => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', rel)).href)
const clerk = await load('lab-clerk.mjs')
const lab = await load('lab-boot.mjs')
const wire = await load('wire.mjs')
const { runCli } = await load('cli.mjs')

type ServerFn = {
  readonly wiring: string
  readonly schema: z.ZodType
  readonly handler: (ctx: never, data: never) => unknown
}

/** A made-up development key pair: the publishable key encodes a made-up Frontend API host, as Clerk's do. */
const FAPI = 'happy-lab-12.clerk.accounts.dev'
const FAPI_ORIGIN = `https://${FAPI}`
const PK = `pk_test_${Buffer.from(`${FAPI}$`).toString('base64')}`
const SK = 'sk_test_KovoLabFakeSecretA1b2C3d4E5f6G7h8'
const LAB_ORIGIN = 'http://app-a-web:3000'
/** The asset host Clerk's service file declares (`vendor.assetHosts`). */
const CLERK_ASSETS = 'cdn.protect.clerk.com'
const TOKEN = 'b'.repeat(64)

/** The server functions `kovo persona add` calls, each as `src/actions.ts` wires it (`wiring` is its source text). */
const SERVER_FNS: Record<string, ServerFn> = {
  projectData: {
    wiring: `.validator(z.object({ projectId: id }))\n  .handler(({ data }) => projectsRpc.projectData(actionContext(), data))`,
    schema: z.object({ projectId: domain.id }),
    handler: projectsRpc.projectData as ServerFn['handler'],
  },
  registerPersona: {
    wiring: `.validator(createPersona)\n  .handler(({ data }) => personasRpc.registerPersona(actionContext(), data))`,
    schema: domain.createPersona,
    handler: personasRpc.registerPersona as ServerFn['handler'],
  },
  removePersona: {
    wiring: `.validator(deletePersona)\n  .handler(({ data }) => personasRpc.removePersona(actionContext(), data))`,
    schema: domain.deletePersona,
    handler: personasRpc.removePersona as ServerFn['handler'],
  },
  registerLabSignInProvider: {
    wiring: `.validator(registerLabSignInProviderSchema)\n  .handler(({ data }) => personasRpc.registerLabSignInProvider(actionContext(), data))`,
    schema: domain.registerLabSignInProviderSchema,
    handler: personasRpc.registerLabSignInProvider as ServerFn['handler'],
  },
}

/** One server function call as production runs it: the validator, then the handler with the app context. */
async function serverFn(name: string, data: unknown): Promise<unknown> {
  const fn = SERVER_FNS[name]
  if (fn === undefined) throw new Error(`no server function ${name} in this test`)
  const parsed = await fn.schema.parseAsync(data)
  return await fn.handler(createActionContext() as never, parsed as never)
}

test('the test server functions are the validators and handlers src/actions.ts wires', () => {
  const source = readFileSync(join(resolve(import.meta.dirname, '..'), 'src', 'actions.ts'), 'utf8')
  for (const [name, fn] of Object.entries(SERVER_FNS)) {
    assert.ok(source.includes(`export const ${name} = createServerFn(`), name)
    assert.ok(source.includes(fn.wiring), `${name}: ${fn.wiring}`)
  }
})

/** The real server functions behind `/_serverFn/<id>`, speaking the CLI's wire format. */
async function kovoServer(): Promise<{ url: string; calls: string[]; close: () => Promise<void> }> {
  const byId = new Map(
    Object.keys(wire.SERVER_FNS).map((name: string) => [wire.serverFnId(name), name]),
  )
  const calls: string[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', async () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const name = byId.get(/^\/_serverFn\/([0-9a-f]{64})$/.exec(url.pathname)?.[1] ?? '')
      if (name === undefined) return res.writeHead(404).end('{}')
      calls.push(name)
      const raw =
        req.method === 'GET'
          ? url.searchParams.get('payload')
          : Buffer.concat(chunks).toString('utf8')
      const { data } = wire.decodePayload(JSON.parse(raw ?? 'null'))
      let body: unknown
      try {
        body = { result: JSON.parse(JSON.stringify((await serverFn(name, data)) ?? null)) }
      } catch (error) {
        body = { error: { message: error instanceof Error ? error.message : String(error) } }
      }
      res
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify(wire.encodePayload(body).t))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
  const close = () =>
    new Promise<void>(r => {
      server.closeAllConnections()
      server.close(() => r())
    })
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, calls, close }
}

function labProject(name: string, environment: 'local-lab' | 'public' = 'local-lab'): string {
  const seed = environment === 'local-lab' ? LAB_ORIGIN : 'https://app-a.example'
  return store().createProject({ requestId: randomUUID(), name, seeds: [seed], environment }).id
}

/** A repo whose lab runs Clerk in test mode on a development app Kovo created, booted into `projectId`. */
async function clerkLabRepo(t: { after(fn: () => void): void }, projectId: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-sign-in-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const home = join(root, 'home')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(join(home, 'labs'), { recursive: true })
  const vendors = { clerk: { uses: ['users', 'frontend_api'], use: 'test', decidedBy: 'user' } }
  writeFileSync(join(repo, '.kovo', 'lab.json'), `${JSON.stringify({ vendors })}\n`)
  const project = lab.labProjectName(repo)
  writeFileSync(
    join(home, 'labs', `${project}.json`),
    JSON.stringify({ projectId, origin: LAB_ORIGIN, restore: null, hostPorts: [] }),
  )
  const accountless = async (url: string) =>
    url.endsWith('/v1/accountless_applications')
      ? Response.json({
          publishable_key: PK,
          secret_key: SK,
          claim_url: 'https://dashboard.clerk.com/apps/claim?token=x',
        })
      : Response.json({ errors: [{ code: 'resource_not_found' }] }, { status: 404 })
  const reports = [
    { vendor: 'clerk', use: 'test', decidedBy: 'user', untested: [], note: '', routes: [] },
  ]
  const prepared = await clerk.prepareLabClerk(
    { fetch: accountless, now: () => 0 },
    { home, project, repo, vendors: reports },
  )
  assert.equal(prepared.kind, 'kovo_app')
  return { root, repo, home }
}

async function cli(cwd: string, home: string, argv: string[], personaIo: unknown) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: { KOVO_HOME: home, KOVO_DISABLE_UPDATE_CHECK: '1' },
    homedir: home,
    cwd,
    sleep: async () => {},
    pollMs: 1,
    runner: async () => ({ code: 127, stdout: '', stderr: 'not installed (test runner)' }),
    setup: {},
    stdout: (s: string) => (stdout += s),
    stderr: (s: string) => (stderr += s),
    personaIo,
  })
  return { code, stdout, stderr, envelope: JSON.parse(stdout || 'null') }
}

const loginPersona = (
  projectId: string,
  handle: string,
  loginConfig: Record<string, unknown>,
  origins = [LAB_ORIGIN],
) => ({
  requestId: randomUUID(),
  projectId,
  handle,
  roleLabel: handle,
  originAllowlist: origins,
  authKind: 'login',
  loginConfig: { adapter: 'browser_session', ...loginConfig },
  secret: 'LabOnlyPassword!42',
  canaryMarkers: [],
})

test('kovo persona add --create-in-clerk against the real server: provider registered from the key, persona signs in there', async t => {
  const projectId = labProject('Lab · clerk e2e')
  const { repo, home } = await clerkLabRepo(t, projectId)
  const server = await kovoServer()
  t.after(server.close)
  const clerkCalls: Array<{ url: string; body: string }> = []
  const io = {
    readStdin: async () => assert.fail('no secret is read'),
    prompt: async () => assert.fail('no secret is prompted'),
    fetch: async (url: string, init: RequestInit) => {
      clerkCalls.push({ url, body: String(init.body) })
      return Response.json({ id: 'user_1' })
    },
  }
  const r = await cli(
    repo,
    home,
    [
      'persona',
      'add',
      '--handle',
      'ada',
      '--tenant',
      'org-a',
      '--kind',
      'login',
      '--email',
      'ada@example.com',
      '--create-in-clerk',
      '--origin',
      LAB_ORIGIN,
      '--url',
      server.url,
      '--token',
      TOKEN,
      '--json',
    ],
    io,
  )
  assert.equal(r.code, 0, r.stdout + r.stderr)
  assert.equal(r.envelope.status, 'ok')
  assert.deepEqual(
    server.calls.filter(n => n !== 'projectData'),
    ['registerLabSignInProvider', 'registerPersona'],
  )
  assert.deepEqual(store().boundaryRows.projectLabSignInProviders(projectId), [
    {
      vendor: 'clerk',
      origin: FAPI_ORIGIN,
      devApp: 'kovo',
      assetOrigins: [`https://${CLERK_ASSETS}`],
    },
  ])

  const [stored] = listProjectPersonas(store(), projectId)
  assert.deepEqual(
    stored!.originAllowlist,
    [LAB_ORIGIN],
    'the Clerk Frontend API is never a credential origin',
  )
  assert.deepEqual(stored!.loginConfig?.idpOrigins, [FAPI_ORIGIN])
  assert.equal(stored!.loginConfig?.email, 'ada+clerk_test@example.com')
  assert.equal(clerkCalls.length, 1)
  assert.deepEqual(JSON.parse(clerkCalls[0]!.body).email_address, ['ada+clerk_test@example.com'])
  assert.deepEqual(
    personaSignIn(store(), projectId, stored!.loginConfig!, 'ada+clerk_test@example.com'),
    {
      idpOrigins: [FAPI_ORIGIN, 'https://happy-lab-12.accounts.dev'],
      assetOrigins: [`https://${CLERK_ASSETS}`],
      listedOrigins: [],
      emailCode: { kind: 'vendor_test_code', code: '424242' },
      vendorRoutes: { kind: 'none' },
      publicHeaders: [],
      gateway: { kind: 'none' },
    },
  )
  for (const secret of [SK, PK]) assert.ok(!r.stdout.includes(secret) && !r.stderr.includes(secret))

  // A persona registered from outside the lab's repo (no lab vendor state at hand) still gets the lab's provider.
  const outside = mkdtempSync(join(tmpdir(), 'kovo-outside-repo-'))
  t.after(() => rmSync(outside, { recursive: true, force: true }))
  const byHand = await cli(
    outside,
    home,
    [
      'persona',
      'add',
      '--project',
      projectId,
      '--handle',
      'bob',
      '--kind',
      'login',
      '--email',
      'bob@example.com',
      '--secret-stdin',
      '--origin',
      LAB_ORIGIN,
      '--url',
      server.url,
      '--token',
      TOKEN,
      '--json',
    ],
    { ...io, readStdin: async () => ({ kind: 'text', text: 'LabOnlyPassword!42\n' }) },
  )
  assert.equal(byHand.code, 0, byHand.stdout + byHand.stderr)
  const bob = listProjectPersonas(store(), projectId).find(p => p.handle === 'bob')
  assert.deepEqual(bob?.loginConfig?.idpOrigins, [FAPI_ORIGIN])
  assert.equal(
    personaSignIn(store(), projectId, bob!.loginConfig!, 'bob@example.com').emailCode.kind,
    'none',
    'the fixed development code is only for a +clerk_test address',
  )
})

test('the server refuses a hand-typed identity-provider origin, a non-lab project and a key that is no Clerk development key', async () => {
  const projectId = labProject('Lab · refusals')
  await serverFn('registerLabSignInProvider', {
    requestId: randomUUID(),
    projectId,
    vendor: 'clerk',
    publishableKey: PK,
    devApp: 'kovo',
    assetHosts: [CLERK_ASSETS],
  })

  await assert.rejects(
    serverFn(
      'registerPersona',
      loginPersona(projectId, 'mallory', {
        email: 'm@example.com',
        idpOrigins: ['https://idp-b.example'],
      }),
    ),
    /Sign-in provider "https:\/\/idp-b\.example" is not one Kovo registered for this project/,
  )
  // R4-H-3 is untouched: the provider is still never a persona (credential) origin.
  await assert.rejects(
    serverFn(
      'registerPersona',
      loginPersona(projectId, 'eve', { email: 'e@example.com' }, [LAB_ORIGIN, FAPI_ORIGIN]),
    ),
    /outside the project scope/,
  )
  await serverFn(
    'registerPersona',
    loginPersona(projectId, 'carol', { email: 'c@example.com', idpOrigins: [FAPI_ORIGIN] }),
  )
  assert.equal(
    listProjectPersonas(store(), projectId).find(p => p.handle === 'carol')?.loginConfig
      ?.idpOrigins?.[0],
    FAPI_ORIGIN,
  )

  const register = (pid: string, publishableKey: string) =>
    serverFn('registerLabSignInProvider', {
      requestId: randomUUID(),
      projectId: pid,
      vendor: 'clerk',
      publishableKey,
      devApp: 'user',
      assetHosts: [],
    })
  await assert.rejects(register(labProject('Public', 'public'), PK), /Only a local-lab project/)
  for (const host of ['idp-b.example', `${FAPI}.idp-b.example`, `a.b.clerk.accounts.dev`]) {
    await assert.rejects(
      register(projectId, `pk_test_${Buffer.from(`${host}$`).toString('base64')}`),
      /not a Clerk development key/,
    )
  }
  await assert.rejects(
    register(projectId, `pk_live_${Buffer.from(`${FAPI}$`).toString('base64')}`),
    /not a Clerk development key/,
  )
  // No provider registered: a hand-typed one is refused too, and a persona gets none.
  const bare = labProject('Lab · no provider')
  await assert.rejects(
    serverFn(
      'registerPersona',
      loginPersona(bare, 'dave', { email: 'd@example.com', idpOrigins: [FAPI_ORIGIN] }),
    ),
    /it has none/,
  )
})

test('form login: a registered provider is auth-only HTTPS egress; without it the IdP hop is the refused CONNECT', () => {
  const policy = (idpOrigins: string[]) =>
    resolveAuthOriginPolicy({
      profile: 'form_login',
      targetUrl: new URL(`${LAB_ORIGIN}/sign-in`),
      allowlist: [LAB_ORIGIN],
      allowLocalLab: true,
      idpOrigins,
      assetOrigins: undefined,
      scopePolicy: undefined,
      custodyManifest: undefined,
      declaredRefreshUrl: undefined,
    })
  const egress = (p: ReturnType<typeof policy>, method: string, raw: string) => {
    const url = new URL(raw)
    return p.evaluateEgress({ origin: url.origin, method, url }).allowed
  }
  // The persona registered by hand before this fix: `/sign-in` redirects to the Clerk handshake, and Chromium's
  // CONNECT to the Frontend API is refused (ERR_TUNNEL_CONNECTION_FAILED at the lab URL).
  const before = policy([])
  assert.equal(egress(before, 'CONNECT', `${FAPI_ORIGIN}/`), false)

  const signIn = policy([FAPI_ORIGIN])
  assert.equal(egress(signIn, 'CONNECT', `${FAPI_ORIGIN}/`), true)
  assert.equal(signIn.connectAllowed(FAPI, 443), true)
  assert.equal(egress(signIn, 'GET', `${FAPI_ORIGIN}/v1/client/handshake`), true)
  assert.equal(egress(signIn, 'POST', `${FAPI_ORIGIN}/v1/client/sign_ins`), true)
  assert.equal(
    egress(signIn, 'POST', `http://${FAPI}/v1/client/sign_ins`),
    false,
    'never plaintext',
  )
  assert.equal(egress(signIn, 'POST', 'https://idp-b.example/login'), false)
  assert.equal(egress(signIn, 'POST', `${LAB_ORIGIN}/sign-in`), true)
  // Auth-only: never a credential origin (no cookie/storage/bearer capture, no lab plaintext grant).
  assert.equal(signIn.isExactAllowlisted(FAPI_ORIGIN), false)
  assert.equal(signIn.isInScope(FAPI_ORIGIN), false)
  assert.deepEqual([...signIn.personaOrigins], [LAB_ORIGIN])
  assert.deepEqual([...signIn.idpOrigins], [FAPI_ORIGIN])
})

/**
 * A Clerk-style sign-in page, rendered client-side: each step's inputs appear `renderDelayMs` after the page (or the
 * step) loads, as Clerk's widget renders its form 1-2 s after load. `one_page`: identifier and password together;
 * `stepped`: the identifier, then a password page, each its own render. Either way an email-code step on a new device
 * follows. `renders: false`: the form never renders. Locator waits poll the rendered state like Playwright's.
 */
type SignInLayout = 'one_page' | 'stepped'
type RoutedRequest = { url: string; method: string; resourceType: string }
function clerkSignInBrowser(
  opts: { layout: SignInLayout; renderDelayMs: number; renders?: boolean } = {
    layout: 'one_page',
    renderDelayMs: 0,
  },
) {
  const filled: Array<{ selector: string; value: string }> = []
  type Step = 'credentials' | 'identifier' | 'password' | 'email_code' | 'done'
  // The step on screen (null before the widget mounts) and the one it turns into at `nextAt`: like a client-rendered
  // widget, a step stays mounted (its submit pending) until the next one renders.
  let shown: Step | null = null
  let next: Step = opts.layout === 'one_page' ? 'credentials' : 'identifier'
  let nextAt = Number.POSITIVE_INFINITY
  let url = `${LAB_ORIGIN}/sign-in`
  let routeHandler: ((route: unknown) => Promise<void>) | undefined
  let pinned: ReadonlyMap<string, readonly string[]> | undefined
  const current = (): Step | null => {
    if (Date.now() >= nextAt) {
      shown = next
      nextAt = Number.POSITIVE_INFINITY
    }
    return shown
  }
  const show = (step: Step) => {
    next = step
    nextAt = opts.renders === false ? Number.POSITIVE_INFINITY : Date.now() + opts.renderDelayMs
    current()
  }
  const rendered = (): ReadonlySet<string> => {
    const step = current()
    const byStep: Record<Step, string[]> = {
      credentials: ['identifier', 'password'],
      identifier: ['identifier'],
      password: ['password'],
      email_code: ['otp'],
      done: [],
    }
    return new Set(step === null ? [] : byStep[step])
  }
  const kindOf = (selector: string) => {
    if (selector.includes('one-time-code')) return 'otp'
    if (selector.includes('password')) return 'password'
    if (selector.includes('type="email"') || selector.includes('identifier')) return 'identifier'
    if (selector.includes('button[type="submit"]')) return 'submit'
    return 'other'
  }
  const present = (selector: string) => {
    const kind = kindOf(selector)
    const now = rendered()
    return kind === 'submit' ? now.size > 0 : now.has(kind)
  }
  const locator = (selector: string) => ({
    count: async () => (present(selector) ? 1 : 0),
    isVisible: async () => present(selector),
    first() {
      return this
    },
    and() {
      return this
    },
    filter() {
      return this
    },
    waitFor: async ({ state, timeout }: { state: string; timeout: number }) => {
      const deadline = Date.now() + timeout
      const want = state === 'attached' || state === 'visible'
      while (present(selector) !== want) {
        if (Date.now() >= deadline) throw new Error(`Timeout ${timeout}ms exceeded.`)
        await new Promise(r => setTimeout(r, 5))
      }
    },
    fill: async (value: string) => {
      // Clearing a field types nothing.
      if (value !== '') filled.push({ selector, value })
    },
    evaluateAll: inFormField.evaluateAll,
    elementHandle: inFormField.elementHandle,
    pressSequentially: async (value: string) => {
      filled.push({ selector, value })
    },
    click: async () => {
      const step = current()
      if (rendered().size === 0 || nextAt !== Number.POSITIVE_INFINITY) return
      const has = (kind: string, value?: string) =>
        filled.some(f => kindOf(f.selector) === kind && (value === undefined || f.value === value))
      if (step === 'credentials' && has('password')) show('email_code')
      else if (step === 'identifier' && has('identifier')) show('password')
      else if (step === 'password' && has('password')) show('email_code')
      else if (step === 'email_code' && has('otp', '424242')) {
        show('done')
        url = `${LAB_ORIGIN}/dashboard`
      }
    },
    press: async () => undefined,
  })
  const page = {
    goto: async (to: string) => {
      url = to
      show(next)
      return { status: () => 200 }
    },
    waitForTimeout: async () => undefined,
    waitForLoadState: async () => undefined,
    url: () => url,
    frames: () => [{ url: () => url }],
    evaluate: async (fn: () => unknown) =>
      /localStorage|sessionStorage/.test(fn.toString()) ? {} : [],
    locator,
    getByRole: fakeRoleButtons,
    close: async () => undefined,
  }
  const context = {
    route: async (_pattern: string, handler: (route: unknown) => Promise<void>) => {
      routeHandler = handler
    },
    addInitScript: async () => undefined,
    routeWebSocket: async () => undefined,
    newPage: async () => page,
    storageState: async () => ({ cookies: [], origins: [] }),
    cookies: async () =>
      current() === 'done'
        ? [
            {
              name: '__session',
              value: 'lab-session-cookie-value-123456',
              domain: 'app-a-web',
              path: '/',
            },
          ]
        : [],
    close: async () => undefined,
  }
  /** What the sign-in browser's request guard does with one request: `continue` or `abort`. */
  const route = async (req: RoutedRequest): Promise<'continue' | 'abort'> => {
    if (routeHandler === undefined) throw new Error('no route guard installed')
    let verdict: 'continue' | 'abort' | undefined
    await routeHandler({
      request: () => ({
        url: () => req.url,
        method: () => req.method,
        resourceType: () => req.resourceType,
      }),
      abort: async () => {
        verdict = 'abort'
      },
      continue: async () => {
        verdict = 'continue'
      },
    })
    if (verdict === undefined) throw new Error('the route guard settled nothing')
    return verdict
  }
  return {
    browser: { newContext: async () => context, close: async () => undefined } as never,
    launch: async (hosts?: ReadonlyMap<string, readonly string[]>) => {
      pinned = hosts
      return { newContext: async () => context, close: async () => undefined } as never
    },
    pinnedHosts: () => pinned,
    route,
    filled,
  }
}

/** Sign in as a fresh persona of `projectId` through `mock` (`timeoutMs`: the sign-in step budget). */
async function signInThrough(
  projectId: string,
  handle: string,
  email: string,
  mock: ReturnType<typeof clerkSignInBrowser>,
  timeoutMs?: number,
) {
  const { id } = (await serverFn(
    'registerPersona',
    loginPersona(projectId, handle, { email }),
  )) as {
    id: string
  }
  const manager = new PersonaAuthManager({
    launchBrowser: mock.launch,
    resolveHost: async host =>
      host === FAPI || host === CLERK_ASSETS ? ['93.184.216.34'] : ['10.0.0.5'],
    ...(timeoutMs === undefined ? {} : { timeoutMs }),
  })
  const result = await manager
    .authenticatePersona(store(), projectId, id)
    .then(succeeded)
    .catch((error: unknown) => error)
  return { result, filled: mock.filled }
}

async function kovoClerkLab(name: string): Promise<string> {
  const projectId = labProject(name)
  await serverFn('registerLabSignInProvider', {
    requestId: randomUUID(),
    projectId,
    vendor: 'clerk',
    publishableKey: PK,
    devApp: 'kovo',
    assetHosts: [CLERK_ASSETS],
  })
  return projectId
}

test('sign-in answers the email-code step with the development code only for a +clerk_test persona, on a Kovo-created or user-owned app', async () => {
  const projectId = await kovoClerkLab('Lab · email code')
  const signIn = (handle: string, email: string) =>
    signInThrough(projectId, handle, email, clerkSignInBrowser())
  const tested = await signIn('ada', 'ada+clerk_test@example.com')
  assert.ok(!(tested.result instanceof Error), String(tested.result))
  assert.ok(tested.filled.some(f => f.selector.includes('one-time-code') && f.value === '424242'))

  const other = await signIn('bob', 'bob@example.com')
  assert.ok(other.result instanceof SignInFailed)
  assert.deepEqual([other.result.kind, other.result.by], ['blocked', 'second_factor'])
  assert.ok(
    !other.filled.some(f => f.selector.includes('one-time-code')),
    'no code is guessed for a real address',
  )

  // The user's own development app accepts the same fixed code, for a test address only.
  await serverFn('registerLabSignInProvider', {
    requestId: randomUUID(),
    projectId,
    vendor: 'clerk',
    publishableKey: PK,
    devApp: 'user',
    assetHosts: [CLERK_ASSETS],
  })
  const own = await signIn('carol', 'carol+clerk_test@example.com')
  assert.ok(!(own.result instanceof Error), String(own.result))
  assert.ok(own.filled.some(f => f.selector.includes('one-time-code') && f.value === '424242'))

  const ownPlain = await signIn('dave', 'dave@example.com')
  assert.ok(ownPlain.result instanceof SignInFailed)
  assert.deepEqual([ownPlain.result.kind, ownPlain.result.by], ['blocked', 'second_factor'])
  assert.ok(!ownPlain.filled.some(f => f.selector.includes('one-time-code')))
})

for (const layout of ['one_page', 'stepped'] as const) {
  test(`sign-in waits for a ${layout} form that renders after load, through the email-code step`, async () => {
    const projectId = await kovoClerkLab(`Lab · late ${layout}`)
    const mock = clerkSignInBrowser({ layout, renderDelayMs: 60 })
    const late = await signInThrough(projectId, 'ada', 'ada+clerk_test@example.com', mock)
    assert.ok(!(late.result instanceof Error), String(late.result))
    const kinds = late.filled.map(f =>
      f.selector.includes('one-time-code')
        ? 'code'
        : f.selector.includes('password')
          ? 'password'
          : 'identifier',
    )
    assert.deepEqual(kinds, ['identifier', 'password', 'code'])
    assert.ok(late.filled.some(f => f.selector.includes('one-time-code') && f.value === '424242'))
  })
}

test('a sign-in form that never renders fails at the sign-in step budget with what the browser saw', async () => {
  const projectId = await kovoClerkLab('Lab · no form')
  const mock = clerkSignInBrowser({ layout: 'one_page', renderDelayMs: 0, renders: false })
  const started = Date.now()
  const { result, filled } = await signInThrough(projectId, 'ada', 'ada@example.com', mock, 150)
  assert.ok(result instanceof SignInFailed, String(result))
  assert.equal(result.kind, 'not_completed')
  assert.match(result.message, /Could not locate an email\/username or password input/)
  assert.ok(Date.now() - started >= 150, 'it waited the sign-in step budget for the form')
  assert.deepEqual(result.observation, {
    step: 'open_sign_in',
    url: `${LAB_ORIGIN}/`,
    httpStatus: 200,
    pageLoad: 'finished',
    inputs: { identifier: false, password: false, oneTimeCode: false, ssoLink: false },
    errorResponses: [],
    blockedRequests: [],
    providerControl: null,
    notRunning: null,
    forms: null,
    cause: { kind: 'no_form', scriptHosts: [] },
  })
  assert.deepEqual(filled, [], 'nothing is typed into a page without a form')
})

test('persona test returns what the failed sign-in saw: the step, the page, its status and the rendered inputs', async () => {
  const projectId = await kovoClerkLab('Lab · persona test observed')
  const check = async (
    handle: string,
    email: string,
    mock: ReturnType<typeof clerkSignInBrowser>,
  ) => {
    const { id } = (await serverFn(
      'registerPersona',
      loginPersona(projectId, handle, { email }),
    )) as {
      id: string
    }
    const manager = new PersonaAuthManager({
      launchBrowser: mock.launch,
      resolveHost: async host =>
        host === FAPI || host === CLERK_ASSETS ? ['93.184.216.34'] : ['10.0.0.5'],
      timeoutMs: 150,
    })
    const broker = new RequestBroker({
      transport: async () => assert.fail('a failed sign-in sends no probe request'),
    })
    return await testPersonaAuth(store(), broker, { projectId, personaId: id }, manager)
  }
  const none = { identifier: false, password: false, oneTimeCode: false, ssoLink: false }
  const noForm = await check(
    'ada',
    'ada@example.com',
    clerkSignInBrowser({ layout: 'one_page', renderDelayMs: 0, renders: false }),
  )
  assert.equal(noForm.outcome, 'failed')
  assert.deepEqual([noForm.path, noForm.status], ['/', null], 'the check page was never opened')
  assert.deepEqual(noForm.signIn, {
    step: 'open_sign_in',
    url: `${LAB_ORIGIN}/`,
    httpStatus: 200,
    pageLoad: 'finished',
    inputs: none,
    errorResponses: [],
    blockedRequests: [],
    providerControl: null,
    notRunning: null,
    forms: null,
    cause: { kind: 'no_form', scriptHosts: [] },
  })
  assert.match(noForm.authHint, /Could not locate an email\/username or password input/)

  // A code step Kovo may not answer (a real address) is the app blocking the sign-in, at that step.
  const coded = await check('bob', 'bob@example.com', clerkSignInBrowser())
  assert.equal(coded.outcome, 'blocked')
  assert.equal(coded.signIn?.step, 'one_time_code')
  assert.deepEqual(coded.signIn?.inputs, { ...none, oneTimeCode: true })
})

test("the sign-in browser loads the provider's declared asset hosts as subresources only, and refuses any other host", async () => {
  const projectId = await kovoClerkLab('Lab · assets')
  assert.deepEqual(store().boundaryRows.projectLabSignInProviders(projectId)[0]?.assetOrigins, [
    `https://${CLERK_ASSETS}`,
  ])
  const mock = clerkSignInBrowser()
  const { result } = await signInThrough(projectId, 'ada', 'ada+clerk_test@example.com', mock)
  assert.ok(!(result instanceof Error), String(result))
  assert.deepEqual(mock.pinnedHosts()?.get(CLERK_ASSETS), ['93.184.216.34'])
  const asset = `https://${CLERK_ASSETS}/v1/script.js`
  assert.equal(await mock.route({ url: asset, method: 'GET', resourceType: 'script' }), 'continue')
  assert.equal(
    await mock.route({ url: asset, method: 'GET', resourceType: 'document' }),
    'abort',
    'never a navigation',
  )
  assert.equal(
    await mock.route({ url: asset, method: 'POST', resourceType: 'fetch' }),
    'abort',
    'never a submit',
  )
  assert.equal(
    await mock.route({
      url: `http://${CLERK_ASSETS}/v1/script.js`,
      method: 'GET',
      resourceType: 'script',
    }),
    'abort',
    'never plaintext',
  )
  assert.equal(
    await mock.route({
      url: 'https://cdn.idp-b.example/x.js',
      method: 'GET',
      resourceType: 'script',
    }),
    'abort',
    'an undeclared host is refused',
  )

  // Never a credential origin: no cookie, storage or bearer scope there.
  const policy = resolveAuthOriginPolicy({
    profile: 'form_login',
    targetUrl: new URL(`${LAB_ORIGIN}/sign-in`),
    allowlist: [LAB_ORIGIN],
    allowLocalLab: true,
    idpOrigins: [FAPI_ORIGIN],
    assetOrigins: [`https://${CLERK_ASSETS}`],
    scopePolicy: undefined,
    custodyManifest: undefined,
    declaredRefreshUrl: undefined,
  })
  assert.equal(policy.isExactAllowlisted(`https://${CLERK_ASSETS}`), false)
  assert.equal(policy.isInScope(`https://${CLERK_ASSETS}`), false)
  assert.equal(policy.idpOrigins.has(`https://${CLERK_ASSETS}`), false)
})

test('the server refuses a declared asset host that is no bare DNS name', async () => {
  const projectId = labProject('Lab · asset refusals')
  for (const host of [
    '10.0.0.5',
    'cdn.example:8443',
    'cdn.example/x',
    'localhost',
    FAPI,
    'CDN.example',
  ]) {
    await assert.rejects(
      serverFn('registerLabSignInProvider', {
        requestId: randomUUID(),
        projectId,
        vendor: 'clerk',
        publishableKey: PK,
        devApp: 'kovo',
        assetHosts: [host],
      }),
      /is not a bare DNS host name/,
      host,
    )
  }
  assert.deepEqual(store().boundaryRows.projectLabSignInProviders(projectId), [])
})
