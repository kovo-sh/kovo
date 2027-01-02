/**
 * A run exists, a retest or verification starts, and a test account is checked only for an app on this computer or in a local
 * lab; a run also needs readable source before it is created. Real store, commands, RPC handlers and execution (<5s); only the
 * work behind each gate is counted instead of done.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  newRun,
  projectAsset,
  registerLabSignInProviderSchema,
  registerLabVendorRoutesSchema,
} from '../src/domain.ts'
import { tierMetaOf } from '../src/components/run-state.ts'
import { capabilityTierLabel } from '../src/report-summary.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { checkGrant, type CheckScope } from '../src/server/boundary/auth/persona-check-ask.ts'
import { payPersonaCheckout } from '../src/server/boundary/auth/persona-checkout.ts'
import { registerLabSignInProvider } from '../src/server/boundary/custody/lab-sign-in-providers.ts'
import { registerLabVendorRoutes } from '../src/server/boundary/custody/lab-vendor-routes.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { evaluateScopeRequest } from '../src/server/core/scope/policy.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { Store } from '../src/server/store.ts'
import { testPersonaAuth } from '../src/server/worker-session-reader.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import {
  cdpSessionStandIn,
  contextStandIn,
  standInEvents,
} from './helpers/sign-in-browser-stand-in.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'
import { err } from '../src/server/core/fx/result.ts'

const labCa = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/lab-ca.mjs')).href
)
const LAB = 'http://127.0.0.1:9'
const OUTSIDE = ['https://app-a.example', 'http://10.0.0.5:8080']
const REFUSED = /only an app on this computer or in a local lab, not /

function openStore(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w1a-gates-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, store }
}

const projectOn = (store: Store, origin: string): string =>
  store.createProject({
    ...{ requestId: randomUUID(), name: 'App A', seeds: [origin] },
  }).id

// --- Creating a run ---

async function creation(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const { dir, store } = openStore(t)
  await seedEnabledModelProfile(store)
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(() => execution.stop())
  const ctx = createActionContext({ store: () => store, execution: () => execution })
  const create = (projectId: string) =>
    runsRpc.createRun(ctx, newRun.parse({ requestId: randomUUID(), projectId, goal: 'g' }))
  const runs = () => store.client.prepare('SELECT count(*) AS n FROM runs').get()!.n
  return { dir, store, create, runs }
}

test('a draft project without source is kept, but no run of it is created until its source is readable', async t => {
  const { dir, store, create, runs } = await creation(t)
  const projectId = projectOn(store, LAB)
  await assert.rejects(create(projectId), { code: 'source_missing' })

  const repo = join(projectReposDir(dir, projectId), 'acme', 'app')
  mkdirSync(join(repo, '.git'), { recursive: true })
  await assert.rejects(create(projectId), { code: 'source_missing' })
  // root lists any directory, so the unreadable case needs an ordinary user.
  if (process.getuid?.() !== 0) {
    chmodSync(repo, 0o000)
    await assert.rejects(create(projectId), { code: 'source_unreadable' })
    chmodSync(repo, 0o700)
  }
  assert.equal(runs(), 0)
  assert.equal(store.project(projectId).name, 'App A')

  mountSourceRepo(dir, projectId)
  const { id, reviewError } = await create(projectId)
  assert.equal(reviewError, null)
  assert.equal(store.run(id).phase, 'review')
  assert.equal(runs(), 1)
})

test('no run is created while any seed of the project is outside the local labs', async t => {
  const { dir, store, create, runs } = await creation(t)
  for (const outside of OUTSIDE) {
    const projectId = projectOn(store, LAB)
    mountSourceRepo(dir, projectId)
    // As an older Kovo stored it: today's project form refuses such a mix.
    store.client
      .prepare('UPDATE projects SET seeds = ? WHERE id = ?')
      .run(JSON.stringify([LAB, outside]), projectId)
    await assert.rejects(create(projectId), { code: 'target_not_local_lab', message: REFUSED })
  }
  assert.equal(runs(), 0)
})

test('no run is created while the project has no seed, even if its default scope still approves a host', async t => {
  const { dir, store, create, runs } = await creation(t)
  const projectId = projectOn(store, LAB)
  mountSourceRepo(dir, projectId)
  const added = { requestId: randomUUID(), projectId, origin: 'http://127.0.0.1:10' }
  store.addProjectAsset(
    projectAsset.parse({ ...added, source: 'Added by hand', thirdParty: false }),
  )
  const seed = store.client
    .prepare('SELECT id FROM project_assets WHERE project_id = ? AND origin = ?')
    .get(projectId, LAB)
  store.projectsRepo.deleteProjectAsset({
    requestId: randomUUID(),
    projectId,
    assetId: String(seed!.id),
  })
  const { seeds, defaultScope } = store.project(projectId)
  assert.deepEqual([seeds, defaultScope], [[], ['http://127.0.0.1:10']])
  await assert.rejects(create(projectId), {
    name: 'RunIntakeRefusedError',
    code: 'target_missing',
    message: /has no address to scan/,
  })
  assert.equal(runs(), 0)
})

test('no run is created while the default scope approves a host outside the local labs', async t => {
  const { dir, store, create, runs } = await creation(t)
  for (const outside of OUTSIDE) {
    const projectId = projectOn(store, LAB)
    mountSourceRepo(dir, projectId)
    store.client
      .prepare('UPDATE projects SET default_scope = ? WHERE id = ?')
      .run(JSON.stringify([LAB, outside]), projectId)
    await assert.rejects(create(projectId), { code: 'target_not_local_lab', message: REFUSED })
  }
  assert.equal(runs(), 0)
})

// --- Retests and verifications of a run that is already there ---

/** A run approved on `origin`, without source, as an older Kovo can have left it. */
function oldRun(t: TestContext, origin: string) {
  const { store } = openStore(t)
  const projectId = projectOn(store, LAB)
  const { id: runId } = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId, goal: 'g' }),
  )
  const asset = { id: randomUUID(), origin, source: 'Project seed', thirdParty: false }
  store.updateRun(runId, { candidates: [asset], approved: [asset.id] })
  return { store, runId, asset }
}

/** The execution over the store, which counts the retests and verifications it starts. */
function counted(t: TestContext, store: Store) {
  const started: string[] = []
  const execution = new Execution(store, { deterministicOnly: true })
  execution.verifier.runRetestJob = async job => {
    started.push('retest')
    placeWorker(store, job.assignment.id, { status: 'complete' })
  }
  execution.driveVerification = () => void started.push('verification')
  t.after(() => execution.stop())
  return { execution, started }
}

test('Verify Fix queues a retest only for a run whose approved hosts are all in a lab', t => {
  for (const origin of [LAB, ...OUTSIDE]) {
    const { store, runId, asset } = oldRun(t, origin)
    const run = store.run(runId)
    const author = store.makeWorker(run, 'investigation', asset, 'Author', 'Author')
    const findingId = randomUUID()
    const request = { origin, method: 'GET' as const, pathAndQuery: '/a', followRedirects: false }
    const finding = {
      ...{ id: findingId, origin, title: 'Cross-tenant read', cwe: 'CWE-639' },
      ...{ category: 'broken-access-control' as const, severity: 'high' as const },
      ...{ severityRationale: 's', impact: 'i', remediation: 'r', recheckInstructions: 'c' },
    }
    const spec = store.createReplaySpec(
      run,
      author,
      findingId,
      {
        ...finding,
        ...{ kind: 'http_chain', spaCatchallControl: false },
        steps: [
          { id: 'c1', role: 'control', description: 'C', request },
          { id: 'p1', role: 'probe', description: 'P', request },
        ],
        assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
      } as unknown as Parameters<Store['createReplaySpec']>[3],
      [origin],
    )
    store.upsertChainFinding(
      run,
      asset.id,
      { ...finding, status: 'pending' } as unknown as Parameters<Store['upsertChainFinding']>[2],
      spec.id,
      [origin],
    )
    // How it was confirmed is not under test.
    store.client.prepare("UPDATE findings SET status = 'confirmed' WHERE run_id = ?").run(runId)
    const retest = () =>
      store.command({ requestId: randomUUID(), runId, action: 'retest_finding', findingId })
    const queued = () => store.workerList(runId).filter(w => w.phase === 'retest').length
    if (origin === LAB) {
      retest()
      assert.equal(queued(), 1)
    } else {
      assert.throws(retest, REFUSED)
      assert.equal(queued(), 0, origin)
    }
  }
})

test('a queued retest outside the labs fails unsent and leaves its finished run as it was; a lab one starts', async t => {
  for (const origin of [LAB, ...OUTSIDE]) {
    const { store, runId, asset } = oldRun(t, origin)
    placeRun(store, runId, { status: 'complete', phase: 'complete' })
    const { id } = store.makeWorker(store.run(runId), 'retest', asset, 'Retest', 'Retest', {
      subject: { kind: 'finding', findingId: 'f-1' },
      sourceOrigins: [origin],
    })
    const { execution, started } = counted(t, store)
    execution.wake()
    for (let turn = 0; execution.active.has(id); turn++) {
      assert.ok(turn < 400, 'the retest never ended')
      await new Promise(resolve => setTimeout(resolve, 5))
    }
    assert.equal(store.run(runId).status, 'complete')
    if (origin === LAB) {
      assert.deepEqual(started, ['retest'])
      continue
    }
    assert.deepEqual(started, [], origin)
    assert.equal(store.worker(id).status, 'failed')
    assert.match(store.worker(id).outcome ?? '', REFUSED)
    assert.deepEqual(store.runsWithPendingRetests(), [], 'no later wake tries it again')
    const failed = store.eventsAfter(runId, 0).find(e => e.kind === 'retest.failed')
    assert.deepEqual(failed?.detail, { assignmentId: id, code: 'target_not_local_lab' })
  }
})

test('the verification phase goes on only in a lab; its checks ask for source themselves', t => {
  for (const origin of [LAB, ...OUTSIDE]) {
    const { store, runId } = oldRun(t, origin)
    placeRun(store, runId, { status: 'running', phase: 'verification' })
    const { execution, started } = counted(t, store)
    execution.wake()
    const isLab = origin === LAB
    assert.deepEqual(started, isLab ? ['verification'] : [], origin)
    assert.equal(store.run(runId).status, isLab ? 'running' : 'failed')
  }
})

test('a stored run of a retired mode sends nothing: its checks do not go on and its queued retest fails', async t => {
  const columns = [
    ['capability_tier', 0, 'offline'],
    ['approval_policy', 'strict', 'strict'],
  ] as const
  for (const [column, value, mode] of columns)
    for (const phase of ['verification', 'retest'] as const) {
      const { store, runId, asset } = oldRun(t, LAB)
      const isRetest = phase === 'retest'
      placeRun(store, runId, {
        ...(isRetest
          ? { status: 'complete', phase: 'complete' }
          : { status: 'running', phase: 'verification' }),
      })
      if (isRetest)
        store.makeWorker(store.run(runId), 'retest', asset, 'Retest', 'Retest', {
          subject: { kind: 'finding', findingId: 'f-1' },
          sourceOrigins: [LAB],
        })
      // As an older Kovo stored it: today's commands accept neither value.
      store.client.prepare(`UPDATE runs SET ${column} = ? WHERE id = ?`).run(value, runId)
      const { execution, started } = counted(t, store)
      execution.wake()
      assert.deepEqual(started, [], `${mode} ${phase}`)
      assert.equal(store.run(runId).status, isRetest ? 'complete' : 'failed')
      const events = store.eventsAfter(runId, 0)
      assert.ok(events.some(e => e.message.includes(`created in the ${mode} mode`)))
      if (!isRetest) continue
      assert.equal(events.find(e => e.kind === 'retest.failed')?.detail?.code, 'mode_retired')
      assert.deepEqual(store.runsWithPendingRetests(), [], 'no later wake tries it again')
    }
})

test('a stored tier 0 run is shown as a retired mode, never as a tier that is left', () => {
  assert.equal(tierMetaOf(0).name, 'Retired mode')
  assert.equal(capabilityTierLabel(0), 'Retired mode')
  assert.equal(tierMetaOf(1).name, 'Read-Only Scan')
})

test('the scope of a project outside the labs holds no target', t => {
  for (const origin of [LAB, 'https://app-a.example']) {
    const { store } = openStore(t)
    const projectId = projectOn(store, origin)
    const { id } = store.createRun(newRun.parse({ requestId: randomUUID(), projectId, goal: 'g' }))
    const asset = { id: randomUUID(), origin, source: 'Project seed', thirdParty: false }
    store.updateRun(id, { candidates: [asset], approved: [asset.id] })
    const { allowed, code } = evaluateScopeRequest(store.scopePolicy(id), {
      ...{ origin, method: 'GET', pathAndQuery: '/' },
    })
    assert.deepEqual(
      [allowed, code === 'out_of_scope'],
      origin === LAB ? [true, false] : [false, true],
    )
  }
})

// --- The sign-in check of a test account ---

test('a test account outside the labs is refused before a sign-in or a request; a lab one is checked', async t => {
  for (const origin of [LAB, 'https://app-a.example']) {
    for (const authKind of ['bearer', 'login'] as const) {
      const { store } = openStore(t)
      const projectId = projectOn(store, origin)
      const { id: personaId } = createProjectPersona(store, {
        ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member', authKind },
        ...{ secret: 'token-ada-11111111', originAllowlist: [origin], canaryMarkers: [] },
        ...(authKind === 'login'
          ? { loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' } }
          : {}),
      })
      let sent = 0
      const broker = new RequestBroker({
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
        transport: async () => {
          sent += 1
          return { status: 401, headers: {}, body: '' }
        },
      })
      t.after(() => broker.closeTransport())
      const manager = new PersonaAuthManager({
        launchBrowser: async () => {
          sent += 1
          throw new Error('no browser here')
        },
        resolveHost: async () => ['127.0.0.1'],
      })
      const check = () => testPersonaAuth(store, broker, { projectId, personaId }, manager)
      const resolved = resolveRunPersonas(store, projectId, [personaId])
      const scope = {
        ...{ project: store.project(projectId), resolved, persona: resolved.get('ada')! },
        origin: requireCanonicalOrigin(origin),
      } as unknown as CheckScope
      if (origin === LAB) {
        assert.equal(checkGrant(scope).allowLocalLab, true)
        await check().catch(() => undefined) // this app accepts nobody; only that it was asked counts
        assert.ok(sent > 0, authKind)
        continue
      }
      assert.throws(() => checkGrant(scope), REFUSED)
      const { outcome, authHint } = await check()
      assert.equal(outcome, 'refused')
      assert.match(authHint, REFUSED)
      assert.equal(sent, 0, authKind)
    }
  }
})

const PRIVATE = ['http://10.0.0.5:8080', 'http://192.168.1.10:3000']

/** A lab project's persona; `origins` is what an older Kovo stored for it, which today's form refuses. */
function storedPersona(store: Store, authKind: 'bearer' | 'login', origins: string[]) {
  const projectId = projectOn(store, LAB)
  const { id: personaId } = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member', authKind },
    ...{ secret: 'token-ada-11111111', originAllowlist: [LAB], canaryMarkers: [] },
    ...(authKind === 'login'
      ? { loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' } }
      : {}),
  })
  store.boundaryRows.updateProjectPersona(projectId, personaId, { originAllowlist: origins })
  return { projectId, personaId }
}

/** The account check over an app that accepts nobody and the given browser; `sent` lists what went out. */
function accountCheck(t: TestContext, store: Store, launch: () => Promise<AuthBrowserDriver>) {
  const sent: string[] = []
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transport: async url => {
      sent.push(url.origin)
      return { status: 401, headers: {}, body: '' }
    },
  })
  t.after(() => broker.closeTransport())
  const manager = new PersonaAuthManager({
    launchBrowser: async () => {
      sent.push('browser')
      return await launch()
    },
    // A public name that led to this computer would be refused for that alone.
    resolveHost: async host => [host === new URL(LAB).hostname ? '127.0.0.1' : '93.184.216.34'],
  })
  const check = (ids: { projectId: string; personaId: string }, origin?: string) =>
    testPersonaAuth(store, broker, { ...ids, ...(origin ? { origin } : {}) }, manager)
  return { sent, check }
}
const noBrowser = async () => {
  throw new Error('no browser here')
}

test('an account that signs in at a private address is refused, also when a lab address is checked', async t => {
  const { store } = openStore(t)
  const { sent, check } = accountCheck(t, store, noBrowser)
  for (const outside of PRIVATE) {
    const ids = storedPersona(store, 'login', [outside, LAB])
    for (const asked of [undefined, outside, LAB]) {
      const { outcome, authHint } = await check(ids, asked)
      assert.equal(outcome, 'refused', `${outside} asked at ${asked}`)
      assert.match(authHint, REFUSED)
      assert.ok(authHint.includes(outside), authHint)
    }
    assert.deepEqual(sent, [])
  }
  // A stored token signs in nowhere: only the address it is checked at counts.
  await check(storedPersona(store, 'bearer', [PRIVATE[0]!, LAB]), LAB)
  assert.ok(sent.length > 0 && sent.every(to => to === LAB), sent.join())
})

test('a lab account may still be sent to the sign-in provider its lab registered, and to no other', async t => {
  const { store } = openStore(t)
  const ids = storedPersona(store, 'login', [LAB])
  const provider = 'happy-lab-12.clerk.accounts.dev'
  registerLabSignInProvider(
    store,
    registerLabSignInProviderSchema.parse({
      ...{ requestId: randomUUID(), projectId: ids.projectId, vendor: 'clerk', devApp: 'kovo' },
      publishableKey: `pk_test_${Buffer.from(`${provider}$`).toString('base64')}`,
      assetHosts: [],
    }),
  )
  const loginConfig = {
    ...{ adapter: 'browser_session' as const, email: 'ada@app-a.test' },
    idpOrigins: [`https://${provider}`],
  }
  store.boundaryRows.updateProjectPersona(ids.projectId, ids.personaId, { loginConfig })
  // The app's sign-in page redirects at once: what the sign-in's real gate tells the browser to do with each redirect.
  const redirects: Record<string, string> = {}
  const { check } = accountCheck(t, store, async () => {
    const { on, tell } = standInEvents()
    const answers = new Map<string, (method: string) => void>()
    const send = (method: string, params: unknown) =>
      answers.get((params as { requestId?: string } | undefined)?.requestId ?? '')?.(method)
    const session = cdpSessionStandIn({ on, send, detach: async () => {} })
    const redirectTo = async (url: string) => {
      const answer = Promise.withResolvers<string>()
      answers.set(url, answer.resolve)
      tell('Fetch.requestPaused', {
        ...{ requestId: url, redirectedRequestId: LAB, frameId: 'main', resourceType: 'Document' },
        request: { url, method: 'GET', headers: {} },
      })
      redirects[url] = await answer.promise
    }
    const context = contextStandIn({
      ...{ route: async () => {}, addInitScript: async () => {}, routeWebSocket: async () => {} },
      ...{ on: () => {}, cookies: async () => [], close: async () => {} },
      browser: () => ({ newBrowserCDPSession: async () => session }),
      newCDPSession: async () => session,
      newPage: async () => {
        await redirectTo(`https://${provider}/sign-in`)
        await redirectTo('https://idp-b.example/sign-in')
        throw new Error('no page here')
      },
    })
    return { newContext: async () => context, close: async () => {} }
  })
  await check(ids).catch(() => undefined) // no page opens; only where it may be sent counts
  assert.deepEqual(redirects, {
    [`https://${provider}/sign-in`]: 'Fetch.continueRequest',
    'https://idp-b.example/sign-in': 'Fetch.failRequest',
  })
})

test('a checkout signs in only to an app in a lab', async t => {
  const { store } = openStore(t)
  for (const origin of [LAB, ...PRIVATE, 'https://app-a.example']) {
    const ids = storedPersona(store, 'login', [origin])
    const routes = {
      ...{
        kind: 'gate',
        proxy: { host: '127.0.0.1', port: 3128 },
        caPem: labCa.createLabCa('app-a', Date.now()).cert,
      },
      hosts: [{ host: 'checkout.stripe.com', vendor: 'stripe', label: 'Stripe' }],
    }
    registerLabVendorRoutes(
      store,
      registerLabVendorRoutesSchema.parse({
        ...{ requestId: randomUUID(), projectId: ids.projectId, routes },
      }),
    )
    let signIns = 0
    const authenticatePersona = async () => {
      signIns += 1
      const message = 'this app accepts nobody'
      return err({ kind: 'credentials_refused' as const, message, observation: null })
    }
    const paid = await payPersonaCheckout(store, { authenticatePersona }, { ...ids, path: '/buy' })
    const isLab = origin === LAB
    assert.equal(paid.kind, isLab ? 'sign_in_failed' : 'refused', origin)
    assert.equal(signIns, isLab ? 1 : 0, origin)
    if (paid.kind === 'refused') assert.match(paid.reason, REFUSED)
  }
})
