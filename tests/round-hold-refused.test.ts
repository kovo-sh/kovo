/**
 * A proof round that asked for a hold of the app and got none says so, and confirms nothing. A refusal is an answer of the
 * barrier; a fault of ours stays a fault and is never told as another agent holding the app. Real barrier, real prove host,
 * real kernel, over the recorded answers of a real broker and a 127.0.0.1 app.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerThrottled } from '../src/server/boundary/transport/broker-types.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  originQuiesceReject,
  type OriginQuiesceProof,
} from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { sendWarmUp } from '../src/server/verify/coding-prove/choreography/csrf-surface-custody.ts'
import { openDbBracketCursor } from '../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { ProveOriginQuiescePort } from '../src/server/verify/coding-prove/prove-host-port-seams.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { ANY_UNIVERSE } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { roundQuiesceScopeOf } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import {
  armQuietWindowAtRoundOpen,
  quietWindowRefusalOf,
  UNPLANTED_HOP,
} from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  releaseRoundQuiesce,
  roundQuiesceHoldOf,
} from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { roundHopQuiesceOf } from '../src/server/verify/coding-prove/prove-round-quiesce.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  enterBarrierLikeTransport,
  proveHostTestPorts,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { failureOf, valueOf } from './helpers/result-arms.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USERS = {
  owner: { tenant: 'tenant-a', session: 'owner-session-3c71e9a04b' },
  peer: { tenant: 'tenant-b', session: 'peer-session-58d2f6b1c7' },
} as const
type User = keyof typeof USERS
const USER_IDS = ['owner', 'peer'] as const
const LATER = '/api/later'
const REFUSED_AT_OPEN = 'coding_prove.quiesce.lease_at_round_open_refused.'

type Barrier = ReturnType<OriginQuiesceBarrierRegistry['forRun']>
type BoundPort = Extract<ProveOriginQuiescePort, { readonly kind: 'bound' }>

/** Notes only their owner's organisation may read, but for a visitor who is not signed in: the fault to confirm. */
function notesApp() {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  return (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const json = (status: number, body: unknown) =>
        void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      const user = USER_IDS.find(u => USERS[u].session === req.headers['x-session'])
      if (req.url === LATER) return json(200, { ok: true })
      if (req.method === 'POST') {
        if (user === undefined) return json(401, { error: 'unauthorized' })
        const body = (JSON.parse(raw) as { body: string }).body
        const note = { id: String(notes.size + 101), tenant: USERS[user].tenant, body }
        notes.set(`/api/notes/${note.id}`, note)
        return json(201, note)
      }
      const note = notes.get(req.url ?? '')
      if (!note || (user !== undefined && USERS[user].tenant !== note.tenant))
        return json(404, { error: 'not_found' })
      return json(200, note)
    })
  }
}

const vaultPersona = (user: User, origin: string): ResolvedPersona =>
  ({
    ...{ id: `persona-${user}`, handle: user, roleLabel: `member:${USERS[user].tenant}` },
    ...{ originAllowlist: [origin], authKind: 'header', headerName: 'X-Session' },
    ...{ secret: USERS[user].session, canaryMarkers: [] },
    session: { headerType: 'header', value: USERS[user].session, adapterUsed: 'static' },
  }) as ResolvedPersona

interface RunOptions {
  /** Called once, when the round's request to {@link LATER} is told to wait: the round then gives its hold back. */
  readonly onWait?: (barrier: Barrier, origin: string) => void
  readonly onCounter?: (name: string) => void
  /** What the port does instead of asking the barrier. */
  readonly acquire?: (real: BoundPort['acquire']) => BoundPort['acquire']
}

/** One prove host on a barrier whose wait ends after 80 ms. */
async function openRun(t: TestContext, { onWait, onCounter, acquire }: RunOptions = {}) {
  const { origin } = await listenDisposable(t, notesApp())
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 80 }).forRun('r')
  t.after(() => (barrier.dispose(), broker.closeTransport()))
  const grant: Grant = {
    ...{ origin, tier: 2, allowLocalLab: true, maxRpsPerOrigin: 1000, audit: () => undefined },
    canRead: o => new URL(o).origin === origin,
    personas: new Map(USER_IDS.map(u => [u, vaultPersona(u, origin)])),
    secrets: USER_IDS.map(u => ({ value: USERS[u].session, placeholder: `[redacted:${u}]` })),
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const sent: string[] = []
  let hasWaited = false
  const port = barrierQuiescePort(barrier, 'prover') as BoundPort
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...{ runId: 'run-round-hold-refused', targetOrigin: origin },
    originQuiesce: { ...port, acquire: acquire?.(port.acquire) ?? port.acquire },
    onCounter: (name, delta = 1) => {
      counters.set(name, (counters.get(name) ?? 0) + delta)
      onCounter?.(name)
    },
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      if (url.pathname === LATER && !hasWaited) {
        hasWaited = true
        onWait?.(barrier, origin)
        throw new BrokerThrottled(origin, 20, 'test cooldown')
      }
      const leave = await enterBarrierLikeTransport(barrier, req, signal, 'prover')
      try {
        const brokerReq: BrokerHttpRequest = {
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          ...{ origin: url.origin, method: req.method.toUpperCase() as HttpMethod },
          ...{ pathAndQuery: url.pathname, headers: { ...(req.headers ?? {}) } },
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(actor === 'anonymous' ? {} : { persona: actor }),
        }
        const ex = await broker.executeHttp(brokerReq, grant, signal)
        const exchangeId = `x${sent.push(`${actor} ${req.method} ${url.pathname}`)}`
        factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex))
        recordedIds.add(exchangeId)
        const headers = { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId }
        return { status: ex.status, headers, body: ex.body }
      } finally {
        leave()
      }
    },
    personas: attestedPersonas(
      USER_IDS.map(id => ({
        ...{ id, tenant: USERS[id].tenant, role: 'member', authenticated: true },
        routingHeaders: {},
      })),
    ),
  })
  const prove = (oracle: string, script: string) =>
    host.runProofScript({
      ...{ oracle, mode: 'read', targetPath: '/api/notes/101', timeoutMs: 5_000, script },
    })
  return { prove, counters, sent, barrier }
}

/** A whole anonymous read proof, then one more request whose failure the script swallows. `reads`: what the owner reads. */
const proofThenLater = (reads: string) => `
const c = kovo.mint('victimCanary')
const r = await kovo.setup(() => kovo.user('owner').fetch('/api/notes', { method: 'POST', json: { body: c } }))
const id = (await r.json()).id
await kovo.user('anonymous').fetch('/api/notes', { method: 'POST', json: { body: 'x' } })
await kovo.control(() => kovo.user('peer').fetch('/api/notes/' + id))
await kovo.probe(() => kovo.user('anonymous').fetch('/api/notes/' + id))
${reads}
try { await kovo.user('owner').fetch('${LATER}') } catch {}
`
/** The owner's read-back: the host sends it as the round settles, unless the script has done so. */
const READ_BACK = `await kovo.user('owner').fetch('/api/notes/' + id)`
const prove = (run: Awaited<ReturnType<typeof openRun>>, reads = READ_BACK) =>
  run.prove('missing_authentication', proofThenLater(reads))

const aBugOfOurs = () => {
  throw new TypeError('a bug of ours')
}

describe('a fault of ours while a round asks for its hold', () => {
  it('is not told as a hold another agent has: it stays a fault', async t => {
    const run = await openRun(t, { acquire: () => async () => aBugOfOurs() })
    const out = await run.prove('tenancy_canary', `await kovo.user('owner').fetch('/api/notes/1')`)
    assert.equal(out.confirmed, false)
    assert.notEqual(out.reasonCode, 'quiesce_lease_contested', JSON.stringify(out))
    assert.match(JSON.stringify(out), /a bug of ours/)
    const told = [...run.counters.keys()].filter(name => name.startsWith(REFUSED_AT_OPEN))
    assert.deepEqual(told, [])
    assert.deepEqual(run.sent, [], 'nothing left without the hold')
  })
})

describe('a round that gave its hold back and asks for it again', () => {
  const YIELDED = 'coding_prove.quiesce.lease_yielded.throttle'

  /** Another agent takes the hold during the wait and keeps it until the refused round has ended. */
  const heldByAnother = {
    onWait: (barrier: Barrier, origin: string) => {
      void barrier
        .acquireExclusiveLease({ origin, workerId: 'other', signal: null })
        .then(token => (releaseOther = () => barrier.releaseLease(token)))
    },
    onCounter: (name: string) => {
      if (name === 'coding_prove.quiesce.lease_unacquired') releaseOther()
    },
  }
  let releaseOther: () => unknown = () => undefined

  it('is refused, and its script swallows that: nothing is confirmed', async t => {
    const run = await openRun(t, heldByAnother)
    const out = await prove(run)
    assert.equal(run.counters.get(YIELDED), 1)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'origin_quiesce_uncertain_epoch', JSON.stringify(out))
  })

  it('is refused before the host has read back: that read meets the same refusal', async t => {
    const run = await openRun(t, heldByAnother)
    const out = await prove(run, '')
    assert.equal(run.counters.get(YIELDED), 1)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'refuter_unsent', JSON.stringify(out))
  })

  it('meets a fault of ours instead: nothing is confirmed either', async t => {
    let asked = 0
    const run = await openRun(t, {
      // The second time is the one after the wait; a later round gets its hold.
      acquire:
        real =>
        async (...args) =>
          (asked += 1) === 2 ? aBugOfOurs() : real(...args),
    })
    const out = await prove(run)
    assert.equal(run.counters.get(YIELDED), 1)
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('twin: gets it again, and the finding is confirmed', async t => {
    const run = await openRun(t)
    const out = await prove(run)
    assert.equal(run.counters.get(YIELDED), 1)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})

const A = 'http://127.0.0.1:4101'
const B = 'http://127.0.0.1:4102'
const SESSION = 'round-1'

/** One round over the real barrier, whose app answers on two origins; `other` is the agent that holds one of them. */
function twoOriginRound(t: TestContext, acquire?: RunOptions['acquire']) {
  const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 40 }).forRun('r2')
  t.after(() => barrier.dispose())
  const port = barrierQuiescePort(barrier, 'prover') as BoundPort
  const real = acquire?.(port.acquire) ?? port.acquire
  const asked: string[] = []
  const counters: string[] = []
  const core = testProveHostCore({
    ...{ targetOrigin: A, allowedOrigins: [A, B], onCounter: name => void counters.push(name) },
    originQuiesce: {
      ...port,
      acquire: (origin, ...rest) => (asked.push(origin), real(origin, ...rest)),
    },
  })
  const credits = { closed: 0 }
  const clock = new ProveRoundClock(liveHostRuntime)
  const holdForQueueWait = clock.holdForQueueWait.bind(clock)
  clock.holdForQueueWait = () => {
    const close = holdForQueueWait()
    return () => ((credits.closed += 1), close())
  }
  const { signal } = new AbortController()
  const state = {
    ...{ explore: false, session: SESSION, clock, signal },
    caller: { kind: 'run_session' as const },
  }
  const ask = (origin: string) =>
    roundQuiesceHoldOf(core, state, origin, signal, 'exclusive_prove', CANONICAL_DIAL)
  const hop = (origin: string) =>
    roundHopQuiesceOf(core, state, origin, signal, UNPLANTED_HOP, CANONICAL_DIAL)
  const other = (origin: string) =>
    barrier.acquireExclusiveLease({ origin, workerId: 'other', signal: null })
  const windowOf = () =>
    roundQuiesceScopeOf(core, SESSION, 'none').leaseWindowOf([A, B], ANY_UNIVERSE)
  const isFree = async (origin: string) => {
    barrier.releaseLease(await other(origin))
    return true
  }
  const count = (name: string) => counters.filter(c => c === name).length
  return {
    barrier,
    core,
    state,
    asked,
    counters,
    count,
    credits,
    ask,
    hop,
    other,
    windowOf,
    isFree,
  }
}

const UNACQUIRED = 'coding_prove.quiesce.lease_unacquired'

describe('the holds of a round on several origins', () => {
  it('a refusal stops the chain: later origins are not asked, and nobody asks again', async t => {
    const r = twoOriginRound(t)
    const token = await r.other(A)
    const first = failureOf(await r.ask(A))
    assert.equal(first.code, 'wait_timeout')
    assert.deepEqual(r.asked, [A])
    assert.equal(r.credits.closed, 1)
    for (const { state } of r.core.roundLeases.get(SESSION)!.values())
      assert.deepEqual(state, { kind: 'refused', why: first })
    r.barrier.releaseLease(token)
    assert.equal(failureOf(await r.ask(B)), first, 'the app is free again, the answer stays')
    await assert.rejects(r.hop(B), { name: 'OriginQuiesceError', code: 'wait_timeout' })
    assert.deepEqual(r.asked, [A])
    releaseRoundQuiesce(r.core, SESSION)
    assert.equal(r.count(UNACQUIRED), 2)
    assert.equal(r.count('coding_prove.quiesce.lease_released'), 0)
  })

  it('a refusal of a later origin is seen, and round end gives back the one that was granted', async t => {
    const r = twoOriginRound(t)
    await r.other(B)
    assert.equal(failureOf(await r.ask(A)).code, 'wait_timeout')
    await assert.rejects(r.hop(A), { code: 'wait_timeout' }, 'A is held, its plane is not')
    assert.deepEqual(r.asked, [A, B])
    const window = r.windowOf()
    assert.equal(window.kind === 'round_lease' && window.uncertainEpoch, true)
    releaseRoundQuiesce(r.core, SESSION)
    assert.equal(r.count(UNACQUIRED), 1)
    assert.equal(r.count('coding_prove.quiesce.lease_released'), 1)
    assert.ok(await r.isFree(A))
  })

  it('a grant that arrives after the round ended is given back', async t => {
    const r = twoOriginRound(t)
    const token = await r.other(A)
    const late = r.ask(A)
    await new Promise(resolve => setTimeout(resolve, 5))
    releaseRoundQuiesce(r.core, SESSION)
    r.barrier.releaseLease(token)
    valueOf(await late)
    assert.equal(r.count('coding_prove.quiesce.lease_released'), 2)
    assert.equal(r.count(UNACQUIRED), 0)
    assert.ok((await r.isFree(A)) && (await r.isFree(B)))
  })

  it('a fault of ours is thrown, closes the waiting credit and leaves the hold unanswered', async t => {
    const r = twoOriginRound(t, () => async () => aBugOfOurs())
    await assert.rejects(r.ask(A), TypeError)
    await assert.rejects(r.hop(A), TypeError)
    assert.equal(r.credits.closed, 1)
    releaseRoundQuiesce(r.core, SESSION)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(r.count(UNACQUIRED), 2)
  })

  it('the host sends no page visit of its own on a refused hold', async t => {
    const r = twoOriginRound(t)
    await r.other(A)
    failureOf(await r.ask(A))
    // The round's send fails the test when it is called.
    const visit = {
      url: `${A}/`,
      dial: CANONICAL_DIAL,
      session: 's',
      headers: asRawCallerHeaders({}),
    }
    const answer = await sendWarmUp(r.core, r.state as unknown as RoundState, visit)
    assert.equal(failureOf(answer).code, 'wait_timeout')
  })

  it('a database window is not opened on a refused hold', async t => {
    const r = twoOriginRound(t)
    await r.other(A)
    const state = { ...r.state, fork: { universe: { kind: 'live' } } } as unknown as RoundState
    await assert.rejects(openDbBracketCursor(r.core, state, A, r.state.signal, UNPLANTED_HOP), {
      name: 'OriginQuiesceError',
      code: 'wait_timeout',
    })
  })
})

describe('what a round may conclude from its hold', () => {
  const quiet = (uncertainEpoch: boolean): OriginQuiesceProof => ({
    kind: 'broker_origin_quiesced',
    ...{ epochStart: 0, epochEnd: 0, uncertainEpoch },
    ...{ ownMutatingExchanges: 0, foreignMutationsInWindow: 0 },
  })

  it('refused, or not answered yet: the window is uncertain, and the kernel refuses it', async t => {
    const r = twoOriginRound(t)
    await r.other(A)
    const waiting = r.ask(A)
    const uncertain = { kind: 'round_lease', uncertainEpoch: true, heldTokens: [] }
    while (r.asked.length === 0) await new Promise(resolve => setImmediate(resolve))
    assert.deepEqual(r.windowOf(), uncertain)
    failureOf(await waiting)
    assert.deepEqual(r.windowOf(), uncertain)
    assert.equal(originQuiesceReject(quiet(true), 'read'), 'origin_quiesce_uncertain_epoch')
  })

  it('never asked: the requests stand for themselves', t => {
    assert.deepEqual(twoOriginRound(t).windowOf(), { kind: 'hop_lease' })
  })

  it('twin: granted, the window is certain', async t => {
    const r = twoOriginRound(t)
    valueOf(await r.ask(A))
    const window = r.windowOf()
    assert.equal(window.kind === 'round_lease' && window.uncertainEpoch, false)
    assert.equal(window.kind === 'round_lease' && window.heldTokens.length, 2)
    assert.equal(originQuiesceReject(quiet(false), 'read'), null)
    releaseRoundQuiesce(r.core, SESSION)
  })
})

describe('a round whose first request is refused the quiet app', () => {
  it('ends as contested, with the code and the text of the barrier', async t => {
    const r = twoOriginRound(t)
    await r.other(A)
    armQuietWindowAtRoundOpen(r.core, r.state, 'tenancy_canary')
    await assert.rejects(r.hop(A), { name: 'OriginQuiesceError', code: 'wait_timeout' })
    assert.equal(r.count(`${REFUSED_AT_OPEN}wait_timeout`), 1)
    const told = quietWindowRefusalOf(r.core, SESSION)
    assert.match(
      told?.message ?? '',
      /^exclusive \S+ quiesce lease refused on the round's first hop there \(wait_timeout\); the round sent nothing to the origin: origin quiesce barrier: wait_timeout: /,
    )
  })
})
