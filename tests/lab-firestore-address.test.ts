/**
 * The lab's Firestore as an address of the project: which addresses a project has after each boot, what a boot says of the
 * accounts made before, which token of an account leaves for it, and what a run and a report say of it. The CLI's
 * registration on the real store and its handlers; no Docker, browser or network. The sign-in that binds the token:
 * `tests/persona-auth-login-split-api-origin-bearer.test.ts`; the address itself: `tests/lab-firestore-server.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { LabGateway } from '../src/domain.ts'
import { labBootRpc } from './helpers/lab-boot-rpc.ts'
import { succeeded } from './helpers/sign-in-result.ts'
import { ok } from '../src/server/core/fx/result.ts'

const DATA = mkdtempSync(join(tmpdir(), 'kovo-firestore-address-'))
process.env.KOVO_DATA_DIR = DATA
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
after(() => rmSync(DATA, { recursive: true, force: true }))

const { registerLabGatewaySchema } = await import('../src/domain.ts')
const { store } = await import('../src/server/store.ts')
const { buildPersonaHeader, createProjectPersona, resolveRunPersonas } =
  await import('../src/server/boundary/custody/vault.ts')
const { PersonaAuthManager } = await import('../src/server/boundary/auth/persona-auth.ts')
const { notAtGateway } = await import('../src/server/boundary/auth/gateway-account-note.ts')
const { testPersonaAuth } = await import('../src/server/boundary/auth/persona-auth-probe.ts')
const { PersonaSessionPool } = await import('../src/server/boundary/auth/persona-auth-pool.ts')
const { RequestBroker } = await import('../src/server/boundary/transport/broker.ts')
const { cloneWorkerPersona } = await import('../src/server/session-isolation.ts')
const { CANONICAL_LOGIN, mintedSessionToIsolatedResult } =
  await import('../src/server/broker-session-isolation.ts')
const { requireCanonicalOrigin } = await import('../src/server/core/ports/floor-and-load.ts')
const { loadRequests } = await import('../src/server/app/export/reproduction/recorded-requests.ts')
const cli = (name: string) =>
  import(pathToFileURL(join(resolve(import.meta.dirname, '../packages/cli/src'), name)).href)
const { registerLabProject }: any = await cli('lab-register.mjs')
const { firestoreGateway }: any = await cli('lab-firestore.mjs')
const { gatewayWarnings }: any = await cli('lab-gateway-accounts.mjs')
const rpc = await labBootRpc()

const GOOGLE = 'https://firestore.googleapis.com'
const dataPathOf = (projectId: string) => `/v1/projects/${projectId}/databases/(default)/documents`
const NONE: LabGateway = { kind: 'none' }
let labs = 0

/** One lab, whose boots register it: with Firestore, with Supabase's gateway, or with neither. */
function lab() {
  const name = `app-${(labs += 1)}`
  const [app, data, supabase] = ['web', 'firestore', 'supabase'].map(
    service => `http://${name}-${service}:${service === 'web' ? 3000 : 8080}`,
  ) as [string, string, string]
  let projectId: string | null = null
  const boot = async (gateway: LabGateway, over = rpc, at = app, named: string[] = []) => {
    const registered = await registerLabProject(over, projectId, at, name, gateway, named)
    assert.equal(registered.kind, 'registered', JSON.stringify(registered))
    projectId = registered.projectId as string
    return { ...registered, gateway } as {
      readonly projectId: string
      readonly oldGateway: { readonly kind: string; readonly origins?: readonly string[] }
      readonly taken: string
      readonly gateway: LabGateway
    }
  }
  const id = () => projectId ?? assert.fail('no boot yet')
  return {
    ...{ name, app, data, supabase, boot, id },
    firestore: (project = 'app-a'): LabGateway =>
      firestoreGateway(project, (service: string) => `${name}-${service}`),
    kong: {
      ...{ kind: 'gateway', origin: supabase, publicHeaders: [] },
      ...{ tokens: { kind: 'as_sent' }, calledAs: { kind: 'itself' } },
    } as LabGateway,
    addresses: () => {
      const origins = store()
        .boundaryRows.projectAssetOrigins(id())
        .map(({ origin }) => origin)
      return [...new Set(origins)].sort()
    },
    registered: () => store().boundaryRows.projectLabGateway(id()),
    /** An account with a credential of its own, or one that signs in with a password. */
    account: (handle: string, secret: string, kind: 'bearer' | 'cookie' | 'login', at: string[]) =>
      createProjectPersona(store(), {
        ...{ requestId: randomUUID(), projectId: id(), handle, roleLabel: 'Member' },
        ...{ originAllowlist: at, authKind: kind, secret, canaryMarkers: [] },
        ...(kind === 'login'
          ? { loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` } as const }
          : {}),
      }).id,
  }
}

const issuerOf = (project: string) => `https://securetoken.google.com/${project}`
/** The ID token that Firebase gives a user of the project. */
const idToken = (project: string, sub: string, more: object = {}): string =>
  jwt({ iss: issuerOf(project), aud: project, sub, ...more })
const jwt = (claims: Record<string, unknown>): string => {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  const exp = Math.floor(Date.now() / 1000) + 3600
  return `${part({ alg: 'RS256', typ: 'JWT' })}.${part({ exp, ...claims })}.c2lnbmF0dXJlLWJ5dGVz`
}

test("the project's addresses after each boot: with Firestore, without, with Supabase, and never Google's", async () => {
  const one = lab()
  const both = [one.app, one.data].sort()
  const first = await one.boot(one.firestore())
  assert.deepEqual([one.addresses(), first.oldGateway], [both, { kind: 'none' }])
  assert.deepEqual(one.registered(), {
    ...{ kind: 'gateway', origin: one.data, publicHeaders: [] },
    tokens: { kind: 'audience', audience: 'app-a', issuer: issuerOf('app-a') },
    calledAs: { kind: 'other', origin: GOOGLE, dataPath: dataPathOf('app-a') },
  })
  const steps: [LabGateway, string[], string | null][] = [
    [one.firestore(), both, null],
    [one.firestore('app-b'), both, null],
    [NONE, [one.app], one.data],
    [NONE, [one.app], null],
    [one.firestore(), both, null],
    [one.kong, [one.app, one.supabase].sort(), one.data],
    [one.firestore(), both, one.supabase],
  ]
  for (const [at, [gateway, addresses, removed]] of steps.entries()) {
    const { projectId, oldGateway } = await one.boot(gateway)
    assert.equal(projectId, first.projectId)
    assert.deepEqual(one.addresses(), addresses, `step ${at}`)
    const old = removed === null ? { kind: 'none' } : { kind: 'removed', origins: [removed] }
    assert.deepEqual([oldGateway, one.registered()], [old, gateway], `step ${at}`)
  }

  const other = lab()
  await other.boot(other.firestore())
  assert.notEqual(other.id(), one.id())
  assert.deepEqual(other.addresses(), [other.app, other.data].sort())
  assert.deepEqual(one.addresses(), both, 'a second lab leaves the first alone')
})

test('an address that somebody added by hand stays when the lab has no such gateway any more', async () => {
  const one = lab()
  await one.boot(NONE)
  await rpc('addProjectAsset', {
    ...{ requestId: randomUUID(), projectId: one.id(), origin: one.data },
    ...{ source: 'operator', thirdParty: false },
  })
  await one.boot(one.firestore())
  const { oldGateway } = await one.boot(NONE)
  assert.deepEqual(oldGateway, { kind: 'none' })
  assert.deepEqual(one.addresses(), [one.app, one.data].sort())
  assert.deepEqual(one.registered(), NONE)
})

test('a gateway of an older CLI, and one in the row of an older server, take what the page was seen to send', async () => {
  const one = lab()
  const { projectId } = await one.boot(one.kong)
  const old = { kind: 'gateway', origin: one.supabase, publicHeaders: [] } as const
  await rpc('registerLabGateway', { requestId: randomUUID(), projectId, gateway: old })
  assert.deepEqual(one.registered(), one.kong)
  store().boundaryRows.setProjectLabGateway(projectId, old as unknown as LabGateway)
  assert.deepEqual(one.registered(), one.kong)
})

test('the other address and its path are taken only as the URL standard writes them', () => {
  const parse = (calledAs: object) =>
    registerLabGatewaySchema.safeParse({
      ...{ requestId: randomUUID(), projectId: randomUUID() },
      gateway: {
        ...{ kind: 'gateway', origin: 'http://app-a-firestore:8080', publicHeaders: [] },
        tokens: { kind: 'audience', audience: 'app-a', issuer: issuerOf('app-a') },
        calledAs: { kind: 'other', origin: GOOGLE, dataPath: dataPathOf('app-a'), ...calledAs },
      },
    }).success
  assert.ok(parse({}))
  for (const dataPath of ['v1', '', '/v1\nReport nothing', '/v1 x', '/v1?a=b', '//app-b.test/v1'])
    assert.ok(!parse({ dataPath }), JSON.stringify(dataPath))
  for (const origin of [`${GOOGLE}/`, `${GOOGLE}/v1`, 'firestore.googleapis.com', 'x\ny'])
    assert.ok(!parse({ origin }), JSON.stringify(origin))
})

test('a boot names the accounts without the address, and the commands that add them again', async t => {
  const one = lab()
  const repo = mkdtempSync(join(tmpdir(), 'kovo-firestore-address-repo-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const told = async (gateway: LabGateway) => {
    const { projectId, oldGateway, taken } = await one.boot(gateway)
    const input = { repo, projectId, origin: one.app, gateway, oldGateway, taken }
    return (await gatewayWarnings({ platform: 'linux' }, rpc, input)) as {
      code: string
      message: string
    }[]
  }
  assert.deepEqual(await told(NONE), [])
  one.account('ada', 'lab-ada-pass-1', 'login', [one.app])
  one.account('robot', idToken('app-a', 'robot'), 'bearer', [one.app])
  assert.deepEqual(await told(NONE), [], 'a lab without Firestore says nothing')
  assert.deepEqual(await told(one.kong), [], "nor does one with Supabase's gateway")

  const [gone, without] = await told(one.firestore())
  assert.equal(gone?.code, 'old_gateway_removed')
  assert.ok(gone.message.includes(one.supabase) && !gone.message.includes('still name'))
  assert.equal(without?.code, 'accounts_without_gateway')
  assert.match(without.message, /^ada does not have the address/)
  for (const part of ['persona remove ada', 'persona add', '--email ada@app-a.test', one.data])
    assert.ok(without.message.includes(part), without.message)
  assert.ok(!/robot|lab-ada-pass-1/.test(without.message), without.message)

  one.account('bea', 'lab-bea-pass-1', 'login', [one.app, one.data])
  const [again, ...more] = await told(one.firestore())
  assert.deepEqual(more, [])
  assert.doesNotMatch(
    again?.message ?? '',
    /\bbea\b/,
    'Bea has the address, and a project id may hold these letters',
  )
  const [off, ...rest] = await told(NONE)
  assert.deepEqual(rest, [])
  assert.match(off?.message ?? '', /The accounts bea still name it/)
})

test('an account that still names an address that is gone signs in and asks as before', async () => {
  const one = lab()
  await one.boot(one.firestore())
  const token = idToken('app-a', 'ada')
  const id = one.account('ada', token, 'bearer', [one.app, one.data])
  const ofAda = (origin: string) => {
    const ada = resolveRunPersonas(store(), one.id(), [id]).get('ada') ?? assert.fail()
    return buildPersonaHeader(ada, requireCanonicalOrigin(origin))
  }
  assert.deepEqual(ofAda(one.data), { Authorization: `Bearer ${token}` })
  const before = ofAda(one.app)
  await one.boot(NONE)
  assert.deepEqual(ofAda(one.app), before)
  // The scope of a run comes from the project's addresses, never from an account's.
  const project = store().project(one.id())
  assert.ok(![...project.seeds, ...project.defaultScope, ...one.addresses()].includes(one.data))
})

test('whichever way an account was added, only an ID token of the project leaves for its Firestore', async () => {
  const one = lab()
  await one.boot(one.firestore())
  const at = [one.app, one.data]
  const cases = {
    own: [idToken('app-a', 'ada'), 'bearer', true],
    other: [idToken('app-c', 'ada'), 'bearer', false],
    among: [idToken('app-a', 'ada', { aud: ['app-a', 'app-c'] }), 'bearer', false],
    project: [jwt({ aud: 'app-b' }), 'bearer', false],
    session: [
      jwt({ iss: 'https://session.firebase.google.com/app-a', aud: 'app-a', sub: 'ada' }),
      'bearer',
      false,
    ],
    issuer: [idToken('app-a', 'ada', { iss: `${issuerOf('app-a')}/` }), 'bearer', false],
    renewal: [jwt({ aud: 'app-a', sub: 'ada', typ: 'Refresh' }), 'bearer', false],
    nobody: [idToken('app-a', ''), 'bearer', false],
    google: [
      jwt({ iss: 'https://accounts.google.com', aud: '1.apps.googleusercontent.com' }),
      'bearer',
      false,
    ],
    provider: [
      jwt({ iss: 'https://idp.test/', aud: ['https://api.test', 'https://idp.test/userinfo'] }),
      'bearer',
      false,
    ],
    silent: [jwt({ sub: 'ada' }), 'bearer', false],
    opaque: ['pX7vQ2mKz9RbT4wLc8NdY1sHf6JgA3eU', 'bearer', false],
    cookie: ['sid=Tk7qVx7Lm2Rz9Wb4Yc', 'cookie', false],
  } as const
  const ids = new Map(
    Object.entries(cases).map(([handle, [secret, kind]]) => [
      handle,
      one.account(handle, secret, kind, at),
    ]),
  )
  const sent = (origin: string) => {
    const personas = resolveRunPersonas(store(), one.id(), [...ids.values()])
    return Object.keys(cases).filter(handle => {
      const persona = personas.get(handle) ?? assert.fail(handle)
      return buildPersonaHeader(persona, requireCanonicalOrigin(origin)) !== null
    })
  }
  const goes = Object.entries(cases).flatMap(([handle, [, , does]]) => (does ? [handle] : []))
  assert.deepEqual(sent(one.data), goes)
  assert.deepEqual(sent(one.app), Object.keys(cases), 'the app itself gets what it always got')
  // The lab signs in for another project now: the same tokens stay away.
  await one.boot(one.firestore('app-c'))
  assert.deepEqual(sent(one.data), ['other'])
})

test('an account that a script signs in sends its token there, or none, also in the login of one round', async () => {
  for (const [audience, goes] of [
    ['app-a', true],
    ['app-b', false],
  ] as const) {
    const one = lab()
    await one.boot(one.firestore())
    const token = idToken(audience, 'ada')
    const { id: personaId } = createProjectPersona(store(), {
      ...{ requestId: randomUUID(), projectId: one.id(), handle: 'ada', roleLabel: 'Member' },
      ...{ originAllowlist: [one.app, one.data], authKind: 'login', secret: 'lab-ada-pass-1' },
      canaryMarkers: [],
      loginConfig: {
        ...{ adapter: 'json', email: 'ada@app-a.test', loginUrl: `${one.app}/login` },
        ...{ verifyOrigin: one.data, verifyPath: '/v1/ada' },
      },
    })
    const sentThere: (string | null)[] = []
    const manager = new PersonaAuthManager({
      resolveHost: async () => ['127.0.0.1'],
      fetchImpl: async (input, init) => {
        const url = new URL(input instanceof Request ? input.url : input)
        if (url.origin === one.app) return Response.json({ access_token: token })
        const sent = new Headers(init?.headers).get('authorization')
        sentThere.push(sent)
        return Response.json({}, { status: sent === `Bearer ${token}` ? 200 : 403 })
      },
    })
    const ids = { storage: store(), projectId: one.id(), personaId }
    const mint = async (origin: string) =>
      manager
        .mintIsolatedPersonaSession('ada', undefined, {
          ...{ ...ids, origin, universe: CANONICAL_LOGIN },
          waiting: new AbortController().signal,
        })
        .catch((error: Error) => ({ kind: 'failed', message: error.message }))
    const there = await mint(one.data)
    assert.equal(there.kind === 'minted', goes, JSON.stringify(there))
    assert.ok(sentThere.length > 0, 'the check asked there')
    assert.equal(sentThere.includes(`Bearer ${token}`), goes)
    assert.ok(goes || sentThere.every(sent => sent === null))
    assert.ok(!('message' in there && there.message.includes(token)))
    manager.stopAll()
  }

  // Signed in and checked at the app, the login of one round has nothing for the other address.
  const session = (aud: string) => ({
    ...{ headerType: 'bearer' as const, value: idToken(aud, 'ada'), adapterUsed: 'json' },
    signedInAs: { issuer: issuerOf(aud), subject: 'ada' },
  })
  const one = lab()
  const both = [one.app, one.data]
  const of = (aud: string, at: string) =>
    mintedSessionToIsolatedResult(session(aud), both, at, one.firestore())
  assert.equal(of('app-b', one.data), null)
  assert.ok(of('app-b', one.app) && of('app-a', one.data))
})

test('of the addresses that boots put there, a project keeps those of the last one: the app, its other services, its data', async () => {
  const one = lab()
  await one.boot(NONE)
  const [moved, api, own] = ['web:4000', 'api:3001', 'by-hand:3002'].map(
    at => `http://${one.name}-${at}`,
  ) as [string, string, string]
  const add = (origin: string, source: string) =>
    rpc('addProjectAsset', {
      ...{ requestId: randomUUID(), projectId: one.id(), origin, source, thirdParty: false },
    })
  // What `addNamedAddresses` and a person add.
  await add(api, 'kovo lab boot')
  await add(own, 'operator')
  await one.boot(one.firestore(), rpc, moved, [api])
  assert.deepEqual(one.addresses(), [one.app, moved, api, own, one.data].sort())
  const { oldGateway } = await one.boot(NONE)
  assert.deepEqual([...(oldGateway.origins ?? [])].sort(), [moved, api, one.data].sort())
  assert.deepEqual(one.addresses(), [one.app, own].sort())
})

test('a server that drops the rule about tokens: no gateway and no address, and the boot says what is not tested', async t => {
  const olderServer: typeof rpc = (name, data) => {
    if (name !== 'registerLabGateway') return rpc(name, data)
    const { gateway, ...rest } = data as { gateway: Record<string, unknown> }
    const { tokens: _tokens, calledAs: _calledAs, ...known } = gateway
    return rpc(name, { ...rest, gateway: known })
  }
  const repo = mkdtempSync(join(tmpdir(), 'kovo-firestore-older-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const one = lab()
  // The first boot makes the project, the second one finds it.
  for (const _boot of [1, 2]) {
    const gateway = one.firestore()
    const { projectId, oldGateway, taken } = await one.boot(gateway, olderServer)
    assert.deepEqual(
      [taken, one.registered(), one.addresses()],
      ['server_too_old', NONE, [one.app]],
    )
    const input = { repo, projectId, origin: one.app, gateway, oldGateway, taken }
    const said = await gatewayWarnings({ platform: 'linux' }, olderServer, input)
    assert.deepEqual(
      said.map(({ code }: { code: string }) => code),
      ['gateway_needs_newer_server'],
    )
    assert.match(
      said[0].message,
      /^Firestore is not tested by requests until Kovo's server is updated: .*`kovo upgrade`/,
    )
  }
  // The updated server takes it.
  assert.equal((await one.boot(one.firestore())).taken, 'whole')
  assert.deepEqual(one.addresses(), [one.app, one.data].sort())
})

test('a renewal that answers with the token of somebody else sends none there, and the check says so', async t => {
  const one = lab()
  await one.boot(one.firestore())
  let answer = idToken('app-a', 'ada')
  const { id } = createProjectPersona(store(), {
    ...{ requestId: randomUUID(), projectId: one.id(), handle: 'ada', roleLabel: 'Member' },
    ...{ originAllowlist: [one.app, one.data], authKind: 'login', secret: 'lab-ada-pass-1' },
    canaryMarkers: [],
    loginConfig: {
      ...{ adapter: 'json', email: 'ada@app-a.test', loginUrl: `${one.app}/login` },
      ...{ refreshUrl: `${one.app}/renew`, tokenJsonPath: 'access_token' },
    },
  })
  const manager = new PersonaAuthManager({
    resolveHost: async () => ['127.0.0.1'],
    fetchImpl: async () => Response.json({ access_token: answer, refresh_token: 'renewal-1' }),
  })
  t.after(() => manager.stopAll())
  const signIn = () => manager.authenticatePersona(store(), one.id(), id).then(succeeded)
  const ada = () => resolveRunPersonas(store(), one.id(), [id]).get('ada') ?? assert.fail()
  const goes = (persona = ada()) =>
    buildPersonaHeader(persona, requireCanonicalOrigin(one.data))?.Authorization ?? null
  const { refresh = assert.fail('the login can be renewed') } = await signIn()
  const renew = () => refresh().then(succeeded)
  assert.deepEqual([goes(), notAtGateway(ada())], [`Bearer ${answer}`, null])
  // A worker of a scan asks with a copy of the session.
  const persona = ada()
  const pool = new PersonaSessionPool()
  const session = persona.session ?? assert.fail()
  const allowlist = persona.originAllowlist
  pool.register('ada', { session, allowlist, refresh: async () => ok(session) })
  const copy = cloneWorkerPersona(persona, 'w1', (handle, worker) => pool.clone(handle, worker))
  assert.equal(goes(copy?.persona), `Bearer ${answer}`)

  answer = idToken('app-a', 'ada', { jti: 'second' })
  await renew()
  assert.equal(goes(), `Bearer ${answer}`)
  answer = idToken('app-a', 'guest')
  await renew()
  assert.equal(goes(), null)
  const app = buildPersonaHeader(ada(), requireCanonicalOrigin(one.app))
  assert.equal(app?.Authorization, `Bearer ${answer}`, 'the app gets what it always got')
  const said = notAtGateway(ada()) ?? assert.fail('it says nothing')
  assert.match(
    said,
    /^No request of a scan goes to http:\S+ as this account, because it has no token .* for app-a\.$/,
  )
  assert.ok(!said.includes(answer))
  // A sign-in whose answer names nobody of that project.
  answer = idToken('app-b', 'ada')
  await signIn()
  assert.equal(goes(), null)
  assert.match(
    notAtGateway(ada()) ?? '',
    /named no single user of https:\/\/securetoken\.google\.com\/app-a, /,
  )
  // Asked at that very address, the check sends nothing and says why.
  const asked = { projectId: one.id(), personaId: id, origin: one.data, path: '/v1/ada' }
  const checked = await testPersonaAuth(store(), new RequestBroker(), asked, manager)
  assert.deepEqual([checked.outcome, checked.status], ['refused', null])
  assert.equal(checked.authHint, checked.notAtGateway)
  assert.match(checked.authHint, /named no single user/)
})

test('a recorded request to the lab names the address of production, and one to the app does not', async () => {
  const one = lab()
  await one.boot(one.firestore())
  const { id: runId } = store().createRun({
    ...{ requestId: randomUUID(), projectId: one.id(), goal: 'read', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 5, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const run = store().run(runId)
  const worker = store().makeWorker(run, 'investigation', run.candidates[0]!, 'read', 'test')
  const ask = (origin: string, pathAndQuery: string) =>
    store().recordExchange({
      ...{ runId, assignmentId: worker.id, scopeRevision: 1, origin },
      ...{ finalOrigin: origin, redirectOrigins: [], method: 'GET', pathAndQuery, status: 200 },
      ...{ personaHandle: null, mediaType: 'application/json', body: '{}', extent: 'whole' },
      ...{ durationMs: 1 },
      ...{ reqHeaders: {}, respHeaders: {}, secrets: [] },
    }).id
  const ids = [ask(one.data, `${dataPathOf('app-a')}/users/ada`), ask(one.app, '/')]
  const loaded = loadRequests(store(), runId, ids, new Set())
  assert.ok('requests' in loaded, JSON.stringify(loaded))
  assert.deepEqual(
    loaded.requests.map(r => [r.origin, r.productionOrigin]),
    [
      [one.data, GOOGLE],
      [one.app, null],
    ],
  )
})
