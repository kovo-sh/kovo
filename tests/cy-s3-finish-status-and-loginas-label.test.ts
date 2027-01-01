/**
 * Two claims the host no longer takes from a model at face value (real orchestrator, board and run plane on disk; real
 * prove host and handshake over a 127.0.0.1 app; only the outer edges are fakes):
 *   - `finish_scan({ disposition: 'verified' })` with an open lead and no host confirmation ends the scan at once and
 *     reports `inconclusive`; with one confirmation it reports `verified`;
 *   - a `user.loginAs` label names a sign-in for the reader only: reusing it, in one round or beside another, opens a
 *     session with its own persona id, broker jar and secrets, and never touches the live one.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { FINISH_FACTS_FILE } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { armQuietWindowAtRoundOpen } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'

const NOW = 1_000_000

/** The Root with runway left, one open lead on its board and its run plane bound to a directory on disk. */
function rootWithOpenLead(t: TestContext, confirmed: number) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cy-s3-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no spawn expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: confirmed, nonAuthz: 0 }),
    confirmed: () => ({ authz: confirmed, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    spendUsd: () => 0.25,
    mainPartMoney: () => moneyLeft(2, 0.25),
    elapsedSec: () => 30,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 2,
      deadlineMs: NOW + 600_000,
      concurrencyTopology: { explicitOverride: 2 },
    },
    board,
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => NOW,
  })
  root.bindSharedPlane({ hostDir: dir, mountedAt: '/kovo-shared' })
  board.postLead('w1', 'src/orders', 'owner check missing', { kind: 'model_authored' })
  const finish = () =>
    root.dispatch({
      id: 'f',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'verified', summary: 'done' }),
      },
    })
  const facts = () => JSON.parse(readFileSync(join(dir, FINISH_FACTS_FILE), 'utf8'))
  return { root, counters, finish, facts }
}

describe('the finish status is the host’s, never the model’s claim', () => {
  for (const [confirmed, status] of [
    [0, 'inconclusive'],
    [1, 'verified'],
  ] as const)
    it(`a verified claim with ${confirmed} host confirmation(s) finishes at once as ${status}`, async t => {
      const { root, counters, finish, facts } = rootWithOpenLead(t, confirmed)
      assert.deepEqual(await finish(), { kind: 'finished', disposition: status, summary: 'done' })
      assert.equal(root.disposition, status)
      assert.deepEqual(
        counters.filter(c => c.startsWith('root.finish.')),
        ['root.finish.facts_spilled', `root.finish.${status}`],
        'neither held nor refused',
      )
      const spilled = facts()
      assert.equal(spilled.disposition, status)
      assert.equal(spilled.status, 'accepted')
      assert.equal(spilled.hostVerified, confirmed > 0)
      assert.equal(spilled.boardLeads.length, 1, 'the open lead is on record')
    })
})

/** An app whose `POST /login?as=<user>` opens a session: a cookie, or with `&token=1` a token in the body. */
async function startApp(t: TestContext) {
  const sessions = new Map<string, string>()
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://app-a.test')
    const json = (status: number, body: unknown, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(body))
    }
    if (url.pathname === '/login') {
      const sid = randomBytes(16).toString('hex')
      sessions.set(sid, url.searchParams.get('as') ?? '')
      if (url.searchParams.has('token')) return json(200, { token: sid })
      return json(200, {}, { 'set-cookie': `sid=${sid}; Path=/` })
    }
    const cookie = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
    const bearer = req.headers.authorization?.replace(/^Bearer /, '')
    const user = sessions.get(cookie ?? bearer ?? '')
    return user === undefined ? json(401, {}) : json(200, { user })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => {
    srv.closeAllConnections()
    srv.close()
  })
  const at = srv.address()
  assert.ok(at !== null && typeof at !== 'string')
  return `http://127.0.0.1:${at.port}`
}

/** One run-scoped prove host over `app`, its broker holding one cookie jar per session key. */
function proveRun(app: string) {
  const jars = new Map<string, string>()
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: `cy-s3-${randomUUID()}`,
    targetOrigin: app,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
      const key = req.session ?? 'run'
      const cookie = jars.get(key)
      const res = await fetch(req.url, {
        method: req.method,
        headers: { ...req.headers, ...(cookie === undefined ? {} : { cookie }) },
        signal,
      })
      const set = res.headers.get('set-cookie')
      if (set !== null) jars.set(key, set.split(';')[0]!)
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
    endSession: key => void jars.delete(key),
  })
  let seq = 0
  const openRound = () => {
    const { state } = openRoundSandbox(
      core,
      ++seq,
      1,
      { args: {} },
      new Set(),
      new Map(),
      [],
      PROOF_ROUND_IO,
      null,
    )
    // Armed as a live proof round is: its sign-ins take no exclusive origin hold, so two rounds overlap.
    armQuietWindowAtRoundOpen(core, state, 'auth_state_machine')
    const first = state.deferred.length
    const api = openRoundAuthHandshake(core, state, {})
    const teardown = () => {
      for (const fn of state.deferred.slice(first)) fn()
    }
    return { state, api, teardown }
  }
  const session = (id: string) => {
    const slot = core.hostPersonaSessions.get(id)
    assert.ok(slot?.kind === 'registered', `${id}: ${slot?.kind}`)
    return slot
  }
  const whoAmI = async (id: string, signal: AbortSignal) => {
    const round = { kind: 'no_round', reason: 'test' } as const
    const req = { method: 'GET', url: `${app}/me`, hopCustody: 'isolated_prove', round } as const
    return (await core.sendFn(id, req, signal)).body
  }
  return { core, openRound, session, whoAmI }
}

const COOKIE = { kind: 'set_cookie' }
const BEARER = { kind: 'json_leaf', path: ['token'], carrier: { kind: 'bearer' } }
const signIn = (as: string, capture: typeof COOKIE | typeof BEARER) => {
  const url = `/login?as=${as}${capture === BEARER ? '&token=1' : ''}`
  const steps = [{ request: { method: 'POST', url }, capture }]
  return { kind: 'external_flow', flow: { label: 'shopper', steps } } as const
}
const ID = 'auth-handshake:shopper'

describe('a reused user.loginAs label opens a session of its own', () => {
  for (const [carrier, capture] of [
    ['cookie', COOKIE],
    ['bearer token', BEARER],
  ] as const)
    for (const where of ['one after the other in one round', 'at once in two rounds'] as const)
      it(`${carrier}, ${where}`, async t => {
        const run = proveRun(await startApp(t))
        const r1 = run.openRound()
        const r2 = where === 'at once in two rounds' ? run.openRound() : r1
        const first = r1.api.loginAs(signIn('ann', capture), r1.state.signal)
        if (r1 === r2) await first
        const second = r2.api.loginAs(signIn('ben', capture), r2.state.signal)
        const [ann, ben] = await Promise.all([first, second])
        assert.deepEqual([ann.id, ben.id], [ID, `${ID}#2`])

        const [a, b] = [run.session(ann.id), run.session(ben.id)]
        assert.equal(a.owner, r1.state)
        assert.equal(b.owner, r2.state)
        assert.notEqual(a.jarKey, b.jarKey)
        assert.notEqual(ann.credentialFingerprint, ben.credentialFingerprint)
        assert.ok(![...a.secrets].some(s => b.secrets.has(s)), 'no shared secret')
        assert.equal(await run.whoAmI(ann.id, r1.state.signal), '{"user":"ann"}')
        assert.equal(await run.whoAmI(ben.id, r2.state.signal), '{"user":"ben"}')

        if (r1 !== r2) {
          r1.teardown()
          assert.equal(run.core.hostPersonaSessions.get(ann.id)?.kind, 'tombstone')
          assert.equal(run.session(ben.id), b, 'the other round keeps its session')
          assert.equal(await run.whoAmI(ben.id, r2.state.signal), '{"user":"ben"}')
        }
        r2.teardown()
        for (const id of [ann.id, ben.id]) {
          assert.equal(run.core.hostPersonaSessions.get(id)?.kind, 'tombstone')
          assert.ok(!run.core.personaMap.has(id))
        }
      })
})
