/**
 * C57 Rung-3 final blockers:
 *  - clean-replay `$.personas[0].whoami` 401: a drifted exploration probe must not leave its `Set-Cookie` in the
 *    dirty session jar (later probes would authenticate on a session the replayed recipe never establishes), and a
 *    whoami status drift names the auth carriers it actually sent (a whoami rides the persona session: jar,
 *    learned header carriers, `extraHeaders`), so the synthesizer can repair the recipe until the replay answers 200;
 *  - stack-private named volumes under the lab-substituted non-root user (`65534:65534`) are writable by that uid:gid
 *    while the hardened SANDBOX-RULE argv (`--cap-drop ALL`, `no-new-privileges`, `--read-only`) stays intact.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { parseSeedRecipe, type SeedRecipeStep } from '../src/domain/seed-recipe.ts'
import { buildLabContainerRunArgs, DEFAULT_UNPRIVILEGED_LAB_USER } from '../src/server/lab-proxy.ts'
import type { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { provisionLabNamedVolumes } from '../src/server/runtime/lab/lab-runner-base.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { applySeedRecipe, createSeedExploreSession } from '../src/server/runtime/lab/seed-apply.ts'
import { verifySeededState } from '../src/server/runtime/lab/seed-verify.ts'
import { listenDisposable } from './helpers/disposable.ts'

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: {},
}

const NO_LAB_EXT = {
  origins: new Map<string, string>(),
  extHost: {} as LabExternalServicesHost,
  containerExec: { kind: 'denied', reason: 'no --allow-exec in this test' },
  browser: { kind: 'unavailable', reason: 'no browser hook in this test' },
} as const

/**
 * Generic sign-in app: `POST /login` answers `303` + a session cookie AND a bearer token body; `GET /me` accepts either
 * carrier; `POST /items` needs one. Nothing here is target-specific: it is the cookie-or-bearer shape both blockers hit.
 */
async function startApp(t: TestContext): Promise<string> {
  const users = new Map<string, { id: string; password: string }>()
  const sessions = new Map<string, string>()
  const json = (res: ServerResponse, status: number, body: unknown, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(body))
  }
  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const body = (
      chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}
    ) as Record<string, string>
    const sid = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
    const bearer = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1] ?? ''
    const principal = sessions.get(sid) ?? sessions.get(bearer)
    if (req.method === 'POST' && req.url === '/signup') {
      const id = `u${randomBytes(3).toString('hex')}`
      users.set(body.email ?? '', { id, password: body.password ?? '' })
      return json(res, 201, { id })
    }
    if (req.method === 'POST' && req.url === '/login') {
      const user = users.get(body.email ?? '')
      if (!user || user.password !== body.password) return json(res, 401, { error: 'bad_login' })
      const session = randomBytes(12).toString('hex')
      const token = randomBytes(12).toString('hex')
      sessions.set(session, user.id)
      sessions.set(token, user.id)
      return json(
        res,
        303,
        { token },
        { location: '/', 'set-cookie': `sid=${session}; Path=/; HttpOnly` },
      )
    }
    if (principal === undefined) return json(res, 401, { error: 'signed_out' })
    if (req.method === 'GET' && req.url === '/me') return json(res, 200, { id: principal })
    if (req.method === 'POST' && req.url === '/items') return json(res, 201, { id: 'item-1' })
    return json(res, 404, { error: 'no_route' })
  }
  const server = await listenDisposable(t, (req, res) => {
    handler(req, res).catch((err: unknown) => json(res, 500, { error: String(err) }))
  })
  return server.origin
}

function persona(extraHeaders: Record<string, string> | null) {
  return {
    handle: 'alice',
    roleLabel: 'member',
    authKind: 'bearer',
    tenantRef: 'acme',
    privilege: 'member',
    whoami: {
      method: 'GET',
      path: '/me',
      expectStatus: 200,
      principalIdCapture: { pointer: '/id', capture: 'alice.principal' },
    },
    ...(extraHeaders === null ? {} : { extraHeaders }),
  }
}

const signup = {
  kind: 'http',
  id: 'signup-alice',
  as: 'alice',
  method: 'POST',
  path: '/signup',
  body: { email: '$ref(mint:email:alice)', password: '$ref(mint:secret:alice)' },
  expectStatus: 201,
}
const login = (id: string, expectStatus: number, capture: boolean) => ({
  kind: 'http',
  id,
  // An anonymous sign-in carrying alice's minted credentials hands its session (the `sid` cookie) to alice's jar.
  as: null,
  method: 'POST',
  path: '/login',
  body: { email: '$ref(mint:email:alice)', password: '$ref(mint:secret:alice)' },
  expectStatus,
  ...(capture ? { capture: { 'alice.token': '/token' } } : {}),
})
const meAssert = (id: string) => ({
  kind: 'assert',
  id,
  as: 'alice',
  method: 'GET',
  path: '/me',
  expectStatus: 200,
  expectContains: ['"id"'],
})

function probe(step: Record<string, unknown>) {
  const draft = { boot: { env: {} }, personas: [persona(null)], objects: [] }
  const recipe = parseSeedRecipe({ version: 1, pin: PIN, ...draft, steps: [step] })
  const { boot, personas, objects } = recipe
  return { step: recipe.steps[0] as SeedRecipeStep, draft: { boot, personas, objects } }
}

async function replay(origin: string, recipe: unknown) {
  const signal = AbortSignal.timeout(3000)
  const state = await applySeedRecipe({
    ...NO_LAB_EXT,
    recipeText: JSON.stringify(recipe),
    applyKey: randomBytes(16).toString('hex'),
    observedPin: PIN,
    baseOrigin: origin,
    signal,
  })
  return verifySeededState(state, { kind: 'skip', reason: 'clean-replay regression' })
}

describe('C57 rung-3 clean-replay whoami', () => {
  it('a drifted exploration probe leaves no cookie behind: the dirty session mirrors the clean replay', async t => {
    const origin = await startApp(t)
    const session = createSeedExploreSession({
      ...NO_LAB_EXT,
      observedPin: PIN,
      baseOrigin: origin,
    })
    const signal = AbortSignal.timeout(3000)
    const run = (step: Record<string, unknown>) => session.runStep({ ...probe(step), signal })
    assert.equal((await run(signup)).kind, 'completed')
    // Logging in as alice with the wrong expected status drifts (303): the step is NOT recorded...
    const drifted = await run({ ...login('login-wrong', 200, false), as: 'alice' })
    assert.equal(drifted.kind, 'drift')
    assert.ok(
      drifted.cookies.some(c => c.name === 'sid'),
      'the drifted Set-Cookie is still a registered needle',
    )
    // ...so its session cookie must not authenticate a later probe (the clean replay would answer 401 here).
    const leaked = await run(meAssert('me-after-drift'))
    assert.equal(leaked.kind, 'drift')
    if (leaked.kind !== 'drift') return
    assert.equal(leaked.site.reason, 'STATUS_MISMATCH')
    assert.match(leaked.site.detail, /got 401 \(sent cookies: \[\]; sent headers: \[\]\)/)
    // Recording the login with its real status establishes the session exactly as the replay will.
    assert.equal((await run({ ...login('login-ok', 303, false), as: 'alice' })).kind, 'completed')
    const me = await run(meAssert('me-after-login'))
    assert.equal(me.kind, 'completed')
    if (me.kind === 'completed') assert.equal(me.status, 200)
  })

  it('a sign-in that only reaches step headers / the anonymous jar still authenticates whoami', async t => {
    const origin = await startApp(t)
    const item = {
      kind: 'http',
      id: 'create-item',
      as: 'alice',
      method: 'POST',
      path: '/items',
      headers: { authorization: 'Bearer $ref(capture:alice.token)' },
      body: { name: 'first' },
      expectStatus: 201,
    }
    const recipe = (extraHeaders: Record<string, string> | null) => ({
      version: 1,
      pin: PIN,
      boot: { env: {} },
      personas: [persona(extraHeaders)],
      objects: [],
      steps: [signup, login('login-alice', 303, true), item],
    })
    // The anonymous login's cookie moved into alice's jar and the step bearer is a learned persona carrier: whoami 200.
    const learned = await replay(origin, recipe(null))
    assert.equal(learned.counters['seed.verify.whoami_distinct_ok'], 1)
    assert.equal(learned.authProbe.get('alice'), 'ok')
    // A declared bearer on the persona verifies the same way.
    const report = await replay(
      origin,
      recipe({ authorization: 'Bearer $ref(capture:alice.token)' }),
    )
    assert.equal(report.counters['seed.verify.whoami_distinct_ok'], 1)
    assert.equal(report.authProbe.get('alice'), 'ok')
    assert.match(report.principals.get('alice') ?? '', /^u[0-9a-f]{6}$/)
  })
})

describe('C57 rung-3 stack-private volumes under the substituted non-root user', () => {
  const service = {
    name: 'app',
    image: 'registry.example/app:1',
    namedVolumes: [
      { name: 'config', target: '/etc/app', readOnly: false },
      { name: 'assets', target: '/srv/assets', readOnly: true },
    ],
  }
  const provision = async (containerUser: string) => {
    const calls: string[][] = []
    const docker = async (args: string[]): Promise<string> => {
      assertSandboxRuleArgv(args, 'lab')
      calls.push(args)
      return ''
    }
    const volumes: string[] = []
    const mountArgs = await provisionLabNamedVolumes(docker, {
      runId: 'run-rung3',
      service,
      containerUser,
      overlayTargets: [],
      volumes,
      signal: undefined,
    })
    return { calls, volumes, mountArgs }
  }
  const runArgs = (mountArgs: string[], user: string) =>
    buildLabContainerRunArgs({
      containerName: 'kovo-lab-app-1',
      networkName: 'kovo-lab-net',
      runId: 'run-rung3',
      serviceName: 'app',
      imageName: 'registry.example/app:1',
      cmd: [],
      internalPort: 3000,
      mountArgs,
      env: {},
      extraEnv: {},
      memoryLimit: '512m',
      cpus: '1',
      pidsLimit: 256,
      user,
      readOnly: true,
      resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
      networkIdentity: { kind: 'service_aliases' },
      writableTmpfs: [],
    })

  it('lowers a writable mount to a 65534-owned tmpfs; the hardened argv stays SANDBOX-RULE strict', async () => {
    assert.equal(DEFAULT_UNPRIVILEGED_LAB_USER, '65534:65534')
    const { calls, volumes, mountArgs } = await provision(DEFAULT_UNPRIVILEGED_LAB_USER)
    // A fresh volume root would be root:root 0755 (EACCES on mkdir); the tmpfs is owned by the container uid:gid.
    assert.deepEqual(mountArgs.slice(0, 2), [
      '--tmpfs',
      '/etc/app:rw,nosuid,nodev,uid=65534,gid=65534,mode=0700',
    ])
    // A read-only mount is never written: it keeps the image-seeded named volume.
    assert.equal(volumes.length, 1)
    assert.equal(calls.length, 1)
    assert.deepEqual(mountArgs.slice(2), [
      '--mount',
      `type=volume,source=${volumes[0]},target=/srv/assets,readonly`,
    ])
    const args = runArgs(mountArgs, DEFAULT_UNPRIVILEGED_LAB_USER)
    assertSandboxRuleArgv(args, 'lab')
    assert.equal(args[args.indexOf('--user') + 1], '65534:65534')
    for (const flag of ['--read-only', 'ALL', 'no-new-privileges'])
      assert.ok(args.includes(flag), flag)
    assert.ok(!args.some(a => a.includes('docker.sock')))
    assert.ok(!args.includes('--privileged') && !args.includes('host'))
  })

  it('keeps fresh named volumes for an image-declared non-root user (they inherit its ownership)', async () => {
    const { volumes, mountArgs } = await provision('1000:1000')
    assert.equal(volumes.length, 2)
    assert.ok(!mountArgs.includes('--tmpfs'))
    assert.deepEqual(mountArgs, [
      '--mount',
      `type=volume,source=${volumes[0]},target=/etc/app`,
      '--mount',
      `type=volume,source=${volumes[1]},target=/srv/assets,readonly`,
    ])
    assertSandboxRuleArgv(runArgs(mountArgs, '1000:1000'), 'lab')
  })
})
