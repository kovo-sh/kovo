/**
 * State proof 3.1: a login made when a run resumes, or after a scope edit, must reach the broker's view of the account.
 *
 * Real: `Execution`, `Store`, the run commands, the persona sign-in, its session pool, the custody binding, the broker and
 * the live session with its `kovo-run` tool. Scripted: the app's answers, its login endpoint, the model's replies, the clock
 * the broker reads and the worker container. Each step waits for the model's next question, so nothing here sleeps.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test, { type TestContext } from 'node:test'
import type { SynthPolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthRouter, handleSynthRequest } from '../scripts/lib/synth-llm/server.ts'
import { serverResponseSink } from '../scripts/lib/synth-llm/wire.ts'
import { runCommand } from '../src/domain.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { poolReauthOf } from '../src/server/app/compose/compose-app.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { withEnv } from './helpers/with-env.ts'
import { SIM_GATE_NO_CHROMIUM } from './sim/cassette-replay-harness.ts'
import { simWorkerBackend } from './sim/sim-engine-exec.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app.persona-lab.example'
const PASSWORD = 'AlicePassword!42'
const ADDRESS = '93.184.216.34'
/** Longer than the fence waits before it lets one request through, as any person who fixes a login takes. */
const OPERATOR_MS = 60_000

/** The app: a login that hands out bearer tokens, a check page and some pages for members only. */
function memberApp() {
  const live = new Set<string>()
  let logins = 0
  const state = { takesPassword: true }
  const login: typeof fetch = async (input, init) => {
    const { pathname } = new URL(input instanceof Request ? input.url : String(input))
    const sent = new Headers(init?.headers).get('authorization')?.replace('Bearer ', '') ?? ''
    if (pathname !== '/api/login') return Response.json({}, { status: answer(pathname, sent) })
    if (!state.takesPassword) return Response.json({ error: 'locked' }, { status: 401 })
    const token = `member-token-${(logins += 1)}-4f8e2a91c7d05b63`
    live.add(token)
    return Response.json({ access_token: token })
  }
  const answer = (pathname: string, token: string): number =>
    live.has(token) ? (pathname.startsWith('/api/') ? 200 : 404) : 401
  return { state, live, login, answer, logins: () => logins }
}

/** A model behind a loopback socket that answers only when the test says what to do next. */
async function heldModel(t: TestContext) {
  const waiting: { readonly go: () => void; readonly gone: Promise<void> }[] = []
  let arrived = Promise.withResolvers<void>()
  let path = ''
  const policy: SynthPolicy = {
    id: 'scripted',
    plan: () => ({
      kind: 'tool_calls',
      label: path,
      calls: [{ name: 'http_send', arguments: { principalId: 'alice', method: 'GET', path } }],
    }),
  }
  const router = createSynthRouter({ policy, seed: 1 })
  const { origin } = await listenDisposable(t, (request, response) => {
    const go = Promise.withResolvers<void>()
    const gone = Promise.withResolvers<void>()
    const question = { go: go.resolve, gone: gone.promise }
    waiting.push(question)
    response.once('close', () => {
      const at = waiting.indexOf(question)
      if (at >= 0) waiting.splice(at, 1)
      gone.resolve()
    })
    arrived.resolve()
    void go.promise.then(async () => {
      const chunks: Buffer[] = []
      for await (const chunk of request) chunks.push(chunk as Buffer)
      await handleSynthRequest(
        router,
        {
          ...{ method: request.method ?? 'GET', url: request.url ?? '/', headers: request.headers },
          readBody: async () => Buffer.concat(chunks).toString('utf8'),
        },
        serverResponseSink(response, {}),
        { sleep: async () => {}, now: Date.now },
      )
    })
  })
  /** The session asks the model what to do: whatever it did before is over. */
  const asked = async (): Promise<void> => {
    while (waiting.length === 0) {
      arrived = Promise.withResolvers<void>()
      await arrived.promise
    }
  }
  return {
    endpoint: `${origin}/v1`,
    asked,
    /** Let the session read `page` as alice, and return once it is done with it. */
    read: async (page: string): Promise<void> => {
      await asked()
      path = page
      waiting.shift()!.go()
      await asked()
    },
    /** The session that waits for an answer now has hung up. */
    hungUp: async (): Promise<void> => void (await Promise.all(waiting.map(({ gone }) => gone))),
  }
}

type Seen = { readonly path: string; readonly status: number; readonly invalid: string | null }

/** The run's broker, which also notes what it gave back for each request of the session. */
class WatchedBroker extends RequestBroker {
  readonly seen: Seen[] = []

  override async executeHttp(
    ...args: Parameters<RequestBroker['executeHttp']>
  ): ReturnType<RequestBroker['executeHttp']> {
    const path = args[0].pathAndQuery
    try {
      const result = await super.executeHttp(...args)
      this.seen.push({ path, status: result.status, invalid: result.evidenceInvalid ?? null })
      return result
    } catch (error) {
      // The refusal's own code: what stands before the first colon of its message.
      const [code] = (error instanceof Error ? error.message : String(error)).split(':')
      const invalid = `refused: ${code}`
      this.seen.push({ path, status: 0, invalid })
      throw error
    }
  }
}

async function scan(t: TestContext) {
  const env = withEnv({
    ...{ KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_WORKER_CONCURRENCY: '1' },
    ...{ PLAYWRIGHT_BROWSERS_PATH: SIM_GATE_NO_CHROMIUM, KOVO_OFFLINE: undefined },
    ...{ KOVO_NETWORK_FIXTURE: undefined, DOCKER_HOST: 'unix:///nonexistent/docker.sock' },
  })
  const closesStore: (() => void)[] = []
  const stored = realRunStore(close => void closesStore.push(close))
  const { store } = stored
  const app = memberApp()
  const model = await heldModel(t)
  let offsetMs = 0
  const personaAuth = new PersonaAuthManager({
    fetchImpl: app.login,
    resolveHost: async () => [ADDRESS],
    sessionPoolOptions: { now: () => Date.now() + offsetMs },
  })
  const wire: string[] = []
  const broker = new WatchedBroker({
    storage: store,
    runtime: liveRuntimeAtWall(() => Date.now() + offsetMs),
    resolve: async () => [{ address: ADDRESS, family: 4 }],
    transport: async (url, _address, _signal, options) => {
      const headers = new Headers(options?.headers)
      const token = headers.get('authorization')?.replace('Bearer ', '') ?? ''
      wire.push(`${url.pathname} ${token}`)
      const status = app.answer(url.pathname, token)
      const body = status === 200 ? `{"id":"usr_alice","page":"${url.pathname}"}` : '{}'
      return { status, headers: { 'content-type': 'application/json' }, body }
    },
  })
  // As `composeExecutionServices` wires the broker it makes itself.
  broker.setReauth(poolReauthOf(personaAuth))
  const execution = new Execution(store, { broker, personaAuth, backend: simWorkerBackend() })
  t.after(async () => {
    await execution.stop()
    for (const close of closesStore) close()
    env[Symbol.dispose]()
  })
  await saveModelProfile(
    {
      ...{ name: 'held', endpoint: model.endpoint, model: 'kovo-synth', protocol: 'responses' },
      ...{ key: 'fixture-provider-key-0001', priority: 100, enabled: true },
      ...{ contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'off', roleAffinity: 'any' },
      ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
    },
    store,
    { skipConnectionCheck: true },
  )
  const { runId, assetIds, personaIds } = await setupApprovedRun(store, {
    ...{ environment: 'public', seeds: [ORIGIN], tier: 2 },
    personas: [
      {
        ...{ handle: 'alice', roleLabel: 'member', authKind: 'login', secret: PASSWORD },
        loginConfig: {
          ...{ adapter: 'json', email: 'alice@app-a.test', loginUrl: `${ORIGIN}/api/login` },
          ...{ tokenJsonPath: 'access_token', verifyPath: '/api/me' },
        },
      },
    ],
  })
  for (const pathTemplate of ['/api/me', '/api/notes', '/api/files'])
    store.upsertEndpoint({ runId, origin: ORIGIN, method: 'GET', pathTemplate, source: 'openapi' })
  const ctx = createActionContext({ store: () => store, execution: () => execution })
  const command = (data: object) =>
    runsRpc.commandRun(ctx, runCommand.parse({ requestId: randomUUID(), runId, ...data }))
  /** A command that ends the session under way; the next question to the model is the next session's. */
  const endSessionBy = async (data: object): Promise<void> => {
    const hungUp = model.hungUp()
    await command(data)
    await hungUp
  }
  const count = (kind: string) => stored.events(kind).length
  return {
    ...{ app, command, count, wire },
    pause: () => endSessionBy({ action: 'pause' }),
    start: () => execution.wake(),
    /** The operator's whole scope review, unchanged but for the request budget. */
    editScope: () =>
      endSessionBy({
        ...{ action: 'scope', assetIds, approvedPersonaIds: personaIds, consent: true },
        ...{ expectedScopeRevision: store.run(runId).scopeRevision, budgetRequests: 900 },
      }),
    operatorTakesTime: () => void (offsetMs += OPERATOR_MS),
    /** What the session got for `pages`, read one after the other as alice. */
    read: async (...pages: string[]): Promise<Seen[]> => {
      const mark = broker.seen.length
      for (const page of pages) await model.read(page)
      return broker.seen.slice(mark)
    },
  }
}

/** Every page as a living session is served it: sent, answered, and good as evidence. */
const served = (...pages: string[]): Seen[] =>
  pages.map(path => ({ path, status: 200, invalid: null }))

const PAGES = ['/api/files', '/api/notes', '/api/files?page=2'] as const

/** The account's session ends and the app takes its password no more: the scan gives the account up. */
async function loseAccount(s: Awaited<ReturnType<typeof scan>>): Promise<void> {
  s.start()
  assert.deepEqual(await s.read('/api/notes'), served('/api/notes'))
  s.app.live.clear()
  s.app.state.takesPassword = false
  const [refused] = await s.read('/api/notes')
  assert.equal(refused?.status, 401)
  assert.equal(s.count('broker.persona_auth.degraded'), 1)
  // The operator repairs the account at the app, which takes a while.
  s.app.state.takesPassword = true
  s.operatorTakesTime()
}

/** The new login worked, so the account is back: nothing is refused, nothing is tagged, and the run hears of it once. */
async function assertAccountIsBack(s: Awaited<ReturnType<typeof scan>>): Promise<void> {
  const mark = s.wire.length
  const got = await s.read(...PAGES)
  assert.equal(s.app.logins(), 2, 'the run signed in again')
  assert.equal(s.count('persona.authenticated'), 2, 'and the timeline says so')
  assert.ok(s.wire[mark]?.includes(' member-token-2-'), 'the new login is the one that is sent')
  assert.deepEqual(
    { got, healed: s.count('broker.persona_auth.healed') },
    { got: served(...PAGES), healed: 1 },
    'the login made by the run itself ends the degraded state and the old session',
  )
}

test('BUG 3.1: after pause and resume, requests on the new login are sent and count as evidence', async t => {
  const s = await scan(t)
  await loseAccount(s)
  await s.pause()
  await s.command({ action: 'resume' })
  await assertAccountIsBack(s)
})

test('BUG 3.1: after a scope edit, requests on the new login are sent and count as evidence', async t => {
  const s = await scan(t)
  await loseAccount(s)
  await s.editScope()
  await assertAccountIsBack(s)
})

test('normal: a pause and resume of a healthy account signs in again and every request counts', async t => {
  const s = await scan(t)
  s.start()
  assert.deepEqual(await s.read('/api/notes'), served('/api/notes'))
  await s.pause()
  s.operatorTakesTime()
  await s.command({ action: 'resume' })
  assert.deepEqual(await s.read(...PAGES), served(...PAGES))
  assert.equal(s.app.logins(), 2)
})

test('normal: a renewal that the session itself asks for is announced, and every request counts', async t => {
  const s = await scan(t)
  s.start()
  assert.deepEqual(await s.read('/api/notes'), served('/api/notes'))
  s.app.live.clear()
  assert.deepEqual(await s.read(...PAGES), served(...PAGES))
  assert.equal(s.app.logins(), 2)
  assert.equal(s.count('broker.persona_auth.pool_rotation_synced'), 1)
  assert.equal(s.count('broker.persona_auth.degraded'), 0)
})
