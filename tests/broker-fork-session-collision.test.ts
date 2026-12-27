/**
 * Rung-1 (<5s, $0): two clones of one VM template draw equal session ids, on the real broker, store and fork dial over
 * one 127.0.0.1 server per universe (the VM boundary is the one scripted edge). A `jvm-pg` app seeds its session id
 * generator before the snapshot, so the first login on each sibling clone is handed the SAME `JSESSIONID`, whoever signs
 * in. That is exempt from the "one credential, two personas" rejection, and nothing else is: a credential one fork hands
 * to both personas, or two independent boots (or two templates) hand to them, is still a static token.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { RuntimeForkDial } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { STORE_SCRATCH_ROOT } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'

type Persona = 'alice' | 'bob'
type Universe = Pick<RuntimeForkDial, 'forkId' | 'templateId'>

const EXEMPTED = 'broker.fork_sessions.same_template_collision_exempted'
const CLONE_1: Universe = { forkId: 'fork-1', templateId: 'template-a' }
const CLONE_2: Universe = { forkId: 'fork-2', templateId: 'template-a' }
const OTHER_TEMPLATE: Universe = { forkId: 'fork-3', templateId: 'template-b' }
const BOOT_1: Universe = { forkId: 'fork-4', templateId: null }
const BOOT_2: Universe = { forkId: 'fork-5', templateId: null }

/** How the app names a session: the next draw of a generator the snapshot froze, or one constant for every login. */
type SessionIds = 'seeded' | 'static_token'

const jsessionid = (seed: string, n: number): string =>
  createHash('sha256').update(`${seed}:${n}`).digest('hex').slice(0, 32).toUpperCase()

const scratch = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-fork-collision-'))
let env: Disposable
before(() => {
  env = holdEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
})
after(() => {
  env[Symbol.dispose]()
  rmSync(scratch, { recursive: true, force: true })
})

/** One copy of the app: a login makes its persona the owner of the session id it was handed. */
async function startCopy(t: TestContext, ids: SessionIds, seed: string) {
  const sessions = new Map<string, string>()
  let draws = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    const url = new URL(req.url ?? '/', 'http://app-a')
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    req.resume()
    if (url.pathname === '/ping') return json(200, { ok: true })
    if (url.pathname === '/login') {
      const id = ids === 'static_token' ? jsessionid('static', 0) : jsessionid(seed, ++draws)
      sessions.set(id, url.searchParams.get('as') ?? '')
      return json(200, { id })
    }
    const sid = /(?:^|; )JSESSIONID=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
    const me = sessions.get(sid)
    return me === undefined ? json(401, { error: 'unauthorized' }) : json(200, { me, sid })
  })
  return origin
}

async function runOver(
  t: TestContext,
  ids: SessionIds,
  liveSession = (handle: Persona): string => jsessionid(`live-${handle}`, 1),
) {
  const live = await startCopy(t, ids, 'live')
  const copies = new Map<string, string>()
  const store = openPrimedStore(mkdtempSync(join(scratch, 'store-')))
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [live], environment: 'local-lab' },
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'sibling clones', sourceMode: 'public' },
    ...{ capabilityTier: 3, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 1_000, workerConcurrency: 1, workerMaxTurns: 1 },
  })
  const personaOf = (handle: Persona): [string, ResolvedPersona] => [
    handle,
    {
      ...{ id: `persona-${handle}`, handle, roleLabel: 'member', originAllowlist: [live] },
      ...{ authKind: 'cookie', headerName: null, secret: `JSESSIONID=${liveSession(handle)}` },
      canaryMarkers: [],
    },
  ]
  const grant: Grant = {
    ...{ origin: live, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
    personas: new Map([personaOf('alice'), personaOf('bob')]),
    canRead: origin => origin === live,
    audit: () => undefined,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
  }
  const broker = new SealedRunBroker({
    storage: store,
    mintIsolatedSession: async ({ personaHandle, universe }) => {
      const origin = universe.kind === 'fork' ? universe.dial.loopbackOrigin : live
      const { id } = await (await fetch(`${origin}/login?as=${personaHandle}`)).json()
      return mintedLogin({ headers: { Cookie: `JSESSIONID=${id}` } })
    },
  })
  t.after(async () => {
    broker.disposeRun(runId)
    await broker.closeTransport()
  })
  /** `persona` signs in on `universe` and asks it who it is. */
  const whoami = async (persona: Persona, { forkId, templateId }: Universe) => {
    return ask(persona, { forkId, templateId }, { pathAndQuery: '/me', session: 'own-login' })
  }
  const ask = async (
    persona: Persona,
    { forkId, templateId }: Universe,
    hop: { readonly pathAndQuery: string; readonly session?: string },
  ) => {
    const seed = templateId ?? forkId
    const loopbackOrigin = copies.get(forkId) ?? (await startCopy(t, ids, seed))
    copies.set(forkId, loopbackOrigin)
    const dial = { forkId, templateId, loopbackOrigin, canonicalOrigin: live, s0Epoch: null }
    const res = await broker.executeHttp(
      {
        ...{ origin: live, persona, runId, assignmentId: 'a1', method: 'GET', ...hop },
        ...{ hopCustody: 'host_choreography', forkDial: dial },
        egress: { plane: 'script_http', roundId: null },
      },
      grant,
      AbortSignal.timeout(4_000),
    )
    return { status: res.status, body: res.body }
  }
  const exempted = () => store.eventsAfter(runId, 0, 1_000).filter(e => e.kind === EXEMPTED).length
  return { whoami, ask, exempted }
}

const REUSED = /reuses the credential of alice/

describe('equal session ids across lab forks', () => {
  it('two sibling clones of one template each keep their own login', async t => {
    const { whoami, exempted } = await runOver(t, 'seeded')
    const alice = await whoami('alice', CLONE_1)
    const bob = await whoami('bob', CLONE_2)
    assert.deepEqual([alice.status, bob.status], [200, 200], bob.body)
    assert.match(alice.body, /"me":"alice"/)
    assert.match(bob.body, /"me":"bob"/)
    assert.equal(exempted(), 1)
    // Both logins stay: a later hop of either persona still rides its own.
    assert.match((await whoami('alice', CLONE_1)).body, /"me":"alice"/)
    assert.equal(exempted(), 1, 'a cached login collides with nothing anew')
  })

  it('distinct ids on one clone need no exemption', async t => {
    const { whoami, exempted } = await runOver(t, 'seeded')
    assert.match((await whoami('alice', CLONE_1)).body, /"me":"alice"/)
    assert.match((await whoami('bob', CLONE_1)).body, /"me":"bob"/)
    assert.equal(exempted(), 0)
  })

  for (const [name, first, second] of [
    ['one clone hands both personas', CLONE_1, CLONE_1],
    ['two independent boots hand both personas', BOOT_1, BOOT_2],
    ['one independent boot hands both personas', BOOT_1, BOOT_1],
    ['clones of two templates hand both personas', CLONE_1, OTHER_TEMPLATE],
    ['a clone and an independent boot hand both personas', CLONE_1, BOOT_1],
  ] as const)
    it(`still rejects a credential ${name}`, async t => {
      const { whoami, exempted } = await runOver(t, 'static_token')
      assert.equal((await whoami('alice', first)).status, 200)
      await assert.rejects(whoami('bob', second), REUSED)
      assert.equal(exempted(), 0)
    })

  it('still rejects one imported session both personas bring to sibling clones', async t => {
    const { ask, exempted } = await runOver(t, 'seeded', () => jsessionid('imported', 1))
    // Neither clone drew it: the run held it before any clone was resumed.
    const ping = { pathAndQuery: '/ping' }
    assert.equal((await ask('alice', CLONE_1, ping)).status, 200)
    await assert.rejects(ask('bob', CLONE_2, ping), /session of another persona/)
    assert.equal(exempted(), 0)
  })

  it('a sibling clone excuses no reuse on the login’s own clone', async t => {
    const { whoami, exempted } = await runOver(t, 'static_token')
    assert.equal((await whoami('alice', CLONE_1)).status, 200)
    assert.equal((await whoami('alice', CLONE_2)).status, 200)
    await assert.rejects(whoami('bob', CLONE_2), REUSED)
    assert.equal(exempted(), 0)
  })
})
