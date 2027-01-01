/**
 * Every sign-in that Kovo sends has a mark on the ordered list of each scan it may disturb, from its first possible write to
 * its last: by a request of its own (JSON login, token refresh), by a browser, by an operator's step on the signed-in page,
 * and in a copy of the lab. What a proof makes of the mark: `tests/cut-page-write-proof-window.test.ts`.
 *
 * Defensive QA verification only: loopback app, real sign-ins, the ordered list of a scan. No model, no outside service.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { rmSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { after, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { AfterSignIn } from '../src/server/boundary/auth/persona-auth-types.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { listSignIns } from '../src/server/verify/scan-sign-in-marks.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { succeeded } from './helpers/sign-in-result.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const NO_BROWSER = await chromiumGap()

const dataDir = storeScratchDir('kovo-sign-in-marks-')
const storage = openPrimedStore(dataDir)
after(() => {
  storage.close()
  rmSync(dataDir, { recursive: true, force: true })
})

const ACCOUNT = { email: 'olga@lab.test', password: 'loopback-pass-1' }
const FORM = `<!doctype html><title>Sign in</title><form method="post" action="/login">
<input name="email" type="email" autocomplete="username"><input name="password" type="password">
<button type="submit">Sign in</button></form>`

/** A sign-in page that tells the app of each visit, before anybody typed. */
const COUNTS_VISITS = `${FORM}<script>fetch('/api/visit', { method: 'POST' }).catch(() => {})</script>`

/**
 * An app that answers a write only when told to: the writes it has read, and how many there were. `visits`: its sign-in page
 * reports a visit, which the app answers at once, or reads and never answers.
 */
async function patientApp(t: TestContext, visits: 'answered' | 'lost' | null = null) {
  const waiting: (() => void)[] = []
  const writes: string[] = []
  const sessions = new Set<string>()
  const issue = (prefix: string): string => {
    const secret = `${prefix}-${randomUUID()}`
    sessions.add(secret)
    return secret
  }
  const json = (res: ServerResponse, value: unknown): void =>
    void res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(value))
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      if (req.url === '/api/visit')
        return void (visits === 'lost' ? req.socket.destroy() : res.writeHead(204).end())
      if (req.method === 'POST') {
        writes.push(req.url ?? '')
        waiting.push(() => {
          if (req.url !== '/login')
            return json(res, { access_token: issue('token'), refresh_token: issue('refresh') })
          const cookie = `sid=${issue('session')}; Path=/`
          res.writeHead(303, { location: '/desk', 'set-cookie': cookie }).end()
        })
        return
      }
      const html = (page: string): void =>
        void res.writeHead(200, { 'content-type': 'text/html' }).end(page)
      if (req.url === '/login') return html(visits === null ? FORM : COUNTS_VISITS)
      const sid = /sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
      const token = /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1]
      if (sessions.has(sid ?? token ?? '')) return html('<h1>Desk</h1>')
      res.writeHead(303, { location: '/login' }).end()
    })
  })
  /** The next write has reached the app; the returned call answers it. */
  const nextWrite = async (): Promise<() => void> => {
    while (waiting.length === 0) await delay(5, undefined, { signal: t.signal })
    return waiting.shift() ?? assert.fail('no write')
  }
  return { origin, writes, nextWrite }
}

function accountAt(origin: string, adapter: 'json' | 'browser_session') {
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Sign-in marks', seeds: [origin] },
    environment: 'local-lab',
  })
  const urls =
    adapter === 'json'
      ? {
          ...{ loginUrl: `${origin}/api/login`, tokenJsonPath: 'access_token' },
          refreshUrl: `${origin}/api/refresh`,
        }
      : { loginUrl: `${origin}/login` }
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'olga', roleLabel: 'Owner' },
    ...{ originAllowlist: [origin], authKind: 'login', canaryMarkers: [] },
    ...{ loginConfig: { adapter, email: ACCOUNT.email, ...urls }, secret: ACCOUNT.password },
  })
  const manager = new PersonaAuthManager()
  const signIn = (runId?: string, afterSignIn?: AfterSignIn) =>
    manager
      .authenticatePersona(storage, projectId, personaId, undefined, runId, {
        ...(afterSignIn ? { afterSignIn } : {}),
      })
      .then(succeeded)
  return { projectId, personaId, manager, signIn }
}

/** A scan that may read `origin`: its ordered list, from now until the end of the test. */
function scanOf(t: TestContext, origin: string, runId: string = randomUUID()) {
  const factLog = new HostFactLog()
  t.after(listSignIns(runId, { canRead: url => new URL(url).origin === origin }, factLog))
  const marks = () => originDispatchLedgerOf(factLog).unrecorded()
  const open = () => marks().filter(mark => mark.settledAfterSeq === null)
  return { runId, marks, open }
}

test('a JSON login and the refresh of its token have a mark while the app has their request', async t => {
  const app = await patientApp(t)
  const { signIn } = accountAt(app.origin, 'json')
  const scan = scanOf(t, app.origin)
  const signedIn = signIn()
  const answerLogin = await app.nextWrite()
  assert.deepEqual(
    scan.open().map(({ origin, method, universe }) => ({ origin, method, universe })),
    [{ origin: app.origin, method: 'POST', universe: CANONICAL_UNIVERSE }],
  )
  answerLogin()
  const { refresh } = await signedIn
  assert.deepEqual(scan.open(), [])

  assert.ok(refresh, 'the token can be refreshed')
  const refreshed = refresh().then(succeeded)
  const answerRefresh = await app.nextWrite()
  assert.equal(scan.open().length, 1)
  answerRefresh()
  await refreshed
  assert.deepEqual(scan.open(), [])
  assert.deepEqual(app.writes, ['/api/login', '/api/refresh'])
  assert.equal(scan.marks().length, 2, 'one for each request that may write, none for a read')
})

test('a JSON login that ends without an answer has a mark whose end nobody knows', async t => {
  const { origin } = await listenDisposable(t, (req, res) => {
    if (req.method === 'POST') return void req.resume().on('end', () => req.socket.destroy())
    res.writeHead(200).end()
  })
  const { signIn } = accountAt(origin, 'json')
  const scan = scanOf(t, origin)
  await assert.rejects(signIn())
  const [mark, ...others] = scan.marks()
  assert.ok(mark !== undefined && others.length === 0 && mark.settledAfterSeq !== null)
  assert.equal(mark.endedAtStep, null)
})

for (const visits of ['answered', 'lost'] as const)
  test(`a sign-in in a browser whose page had another write ${visits}`, async t => {
    if (NO_BROWSER !== null) return t.skip(NO_BROWSER)
    const app = await patientApp(t, visits)
    const { signIn } = accountAt(app.origin, 'browser_session')
    const scan = scanOf(t, app.origin)
    const signedIn = signIn()
    const answer = await app.nextWrite()
    answer()
    await signedIn
    const [mark, ...others] = scan.marks()
    assert.ok(mark !== undefined && others.length === 0 && mark.settledAfterSeq !== null)
    // The app may still apply a write that it never answered.
    assert.equal(mark.endedAtStep === null, visits === 'lost')
  })

test('a scan that starts while a sign-in is under way has its mark; one that ended has none', async t => {
  const app = await patientApp(t)
  const { signIn } = accountAt(app.origin, 'json')
  const signedIn = signIn()
  const answer = await app.nextWrite()
  const scan = scanOf(t, app.origin)
  assert.equal(scan.open().length, 1)
  answer()
  await signedIn
  assert.deepEqual(scan.open(), [])
  assert.deepEqual(scanOf(t, app.origin).marks(), [])
})

test('a sign-in in a copy of the lab marks that copy only', async t => {
  const copy = await patientApp(t)
  const canonicalOrigin = 'http://127.0.0.1:41931'
  const { projectId, personaId, manager } = accountAt(canonicalOrigin, 'json')
  const scan = scanOf(t, canonicalOrigin)
  const forkId = 'kovo-pgfork-00000000000000a1'
  const dial = {
    ...{ forkId, loopbackOrigin: copy.origin, canonicalOrigin },
    ...{ s0Epoch: null, templateId: null },
  }
  const minted = manager.mintIsolatedPersonaSession('olga', scan.runId, {
    ...{ storage, projectId, personaId, universe: { kind: 'fork', dial } },
    waiting: new AbortController().signal,
  })
  const answer = await copy.nextWrite()
  assert.deepEqual(
    scan.open().map(({ origin, universe }) => ({ origin, universe })),
    [{ origin: canonicalOrigin, universe: forkId }],
  )
  answer()
  assert.equal((await minted).kind, 'minted')
  assert.deepEqual(scan.open(), [])
})

test('a sign-in for a run without a list says so in the events of the run', async t => {
  const app = await patientApp(t)
  const { projectId, personaId, signIn } = accountAt(app.origin, 'json')
  const { id: runId } = storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Sign-in marks', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [personaId], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const unlisted = () => {
    storage.flushNow()
    return storage.eventsAfter(runId, 0, 1_000).filter(e => e.kind === 'persona.sign_in_unlisted')
  }
  const signInOnce = async (): Promise<void> => {
    const signedIn = signIn(runId)
    const answer = await app.nextWrite()
    answer()
    await signedIn
  }
  await signInOnce()
  assert.equal(unlisted().length, 1)
  scanOf(t, app.origin, runId)
  await signInOnce()
  assert.equal(unlisted().length, 1, 'with a list there is nothing to say')
})

test('a page kept open after the sign-in has no mark: it writes nothing any more', async t => {
  if (NO_BROWSER !== null) return t.skip(NO_BROWSER)
  const app = await patientApp(t)
  const { signIn } = accountAt(app.origin, 'browser_session')
  const scan = scanOf(t, app.origin)
  const stop = new AbortController()
  t.after(() => stop.abort())
  const signedIn = signIn(undefined, {
    ...{ kind: 'keep_open', until: stop.signal, changedByRun: () => false },
  })
  const answer = await app.nextWrite()
  assert.equal(scan.open().length, 1)
  answer()
  await signedIn
  assert.deepEqual(scan.open(), [])
  assert.equal(scan.marks().length, 1)
  assert.notEqual(scan.marks()[0]?.endedAtStep, null, 'the app has answered')
})

test('the operator step on a signed-in page has a mark until the page closes', async t => {
  if (NO_BROWSER !== null) return t.skip(NO_BROWSER)
  const app = await patientApp(t)
  const { signIn } = accountAt(app.origin, 'browser_session')
  const scan = scanOf(t, app.origin)
  let openInStep = -1
  const signedIn = signIn(undefined, {
    kind: 'use_page',
    // The mark of the sign-in ends in a later turn; the one of the step stays.
    run: async page => {
      await page.waitForTimeout(50)
      openInStep = scan.open().length
    },
  })
  const answer = await app.nextWrite()
  answer()
  await signedIn
  assert.equal(openInStep, 1)
  assert.deepEqual(scan.open(), [])
})
