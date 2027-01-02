/**
 * C47-MWPI W1-S1 (Rung-1, < 5s): the request broker's origin quiesce barrier + auth custody v2 wiring.
 *
 * - Exclusive-vs-shared gating: a foreign mutation waits out an `EXCLUSIVE_PROVE` hold (a foreign read does not), the
 *   holder's own `leaseToken` hops re-enter it, a waiting hop honors its abort signal, and every exchange is stamped
 *   with its `originQuiesce` attribution (lease mode, mutation epoch, barrier wait).
 * - SE-09: a 401 sent before a sibling worker's heal retries once on the healed generation (no second re-login,
 *   `stale_gen_retried`); an opted-out stale 401 is returned `evidenceInvalid: 'stale_generation'`; an auth-mutated hop
 *   never re-auths (its rejection is the probe's evidence).
 * - SE-10 against the ex24 single-session loopback app: the first isolated-session login evicts the shared cookie
 *   session; ONE liveness GET classifies `single_session` and the shared persona adopts the sibling's minted cookie
 *   (escrow) instead of re-logging in.
 */
import assert from 'node:assert/strict'
import { setImmediate as tick } from 'node:timers/promises'
import test from 'node:test'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { OriginQuiesceError } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  ex24CookieRotationSingleSessionTwin,
  signIn,
} from './fixtures/micro-exercises/ex24-cookie-rotation-single-session-twin.ts'
import { launchExercise } from './fixtures/micro-exercises/types.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'https://app.quiesce-custody.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'run-w1s1'
const OK = { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
const UNAUTHORIZED = { status: 401, headers: { 'content-type': 'application/json' }, body: '{}' }

function grantFor(origin: string, personas: readonly ResolvedPersona[] = []): Grant {
  return {
    origin,
    tier: 3,
    maxRpsPerOrigin: 50,
    allowLocalLab: origin.startsWith('http://127.0.0.1'),
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(personas.map(p => [p.handle, p])),
  }
}

const patch = (worker: string, extra: Partial<BrokerHttpRequest> = {}): BrokerHttpRequest => ({
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null } as const,
  origin: ORIGIN,
  method: 'PATCH',
  pathAndQuery: '/api/items/1',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ note: worker }),
  runId: RUN,
  assignmentId: worker,
  ...extra,
})

test('exclusive hold gates foreign mutations, lets reads and leaseToken re-entry through, honors abort', async t => {
  const wire: string[] = []
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: async (url, _address, _signal, options) => {
      wire.push(`${options?.method} ${url.pathname} ${options?.body ?? ''}`.trim())
      return OK
    },
  })
  t.after(() => (broker.disposeRun(RUN), broker.closeTransport()))
  const grant = grantFor(ORIGIN)
  const leaseToken = await broker.acquireQuiesceLease(
    { runId: RUN, assignmentId: 'w-prove', origin: ORIGIN },
    null,
  )

  const foreignWrite = broker.executeHttp(patch('w-b'), grant, AbortSignal.timeout(4_000))
  const aborter = new AbortController()
  const abortedWrite = broker.executeHttp(patch('w-c'), grant, aborter.signal)
  const read = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/items/1',
      runId: RUN,
      assignmentId: 'w-b',
    },
    grant,
    AbortSignal.timeout(4_000),
  )
  assert.equal(read.status, 200, 'a foreign read is never gated by the exclusive hold')
  assert.equal(read.originQuiesce?.leaseMode, 'shared')
  assert.equal(read.originQuiesce?.originMutationEpoch, 0)

  const own = await broker.executeHttp(
    patch('w-prove', { leaseToken }),
    grant,
    AbortSignal.timeout(4_000),
  )
  assert.equal(own.status, 200, 'the holder re-enters its exclusive hold by explicit leaseToken')
  assert.deepEqual(own.originQuiesce && { ...own.originQuiesce, lockWaitMs: 0 }, {
    leaseMode: 'exclusive',
    originMutationEpoch: 1,
    lockWaitMs: 0,
  })

  aborter.abort()
  await assert.rejects(
    abortedWrite,
    (err: unknown) => err instanceof OriginQuiesceError && err.code === 'aborted',
  )
  await tick()
  assert.deepEqual(
    wire,
    ['GET /api/items/1', 'PATCH /api/items/1 {"note":"w-prove"}'],
    'no foreign mutation reached the wire inside the exclusive window',
  )
  const window = valueOf(broker.snapshotQuiesceLease(RUN, leaseToken))
  assert.equal(window.holdsExclusive, true)
  assert.equal(window.ownMutatingExchanges, 1)
  assert.equal(window.foreignMutationsInWindow, 0)
  assert.equal(window.uncertainEpoch, false)

  const released = valueOf(broker.releaseQuiesceLease(RUN, leaseToken))
  assert.equal(released.state, 'released')
  const foreign = await foreignWrite
  assert.equal(foreign.status, 200, 'the queued foreign mutation drains after release')
  assert.equal(foreign.originQuiesce?.leaseMode, 'shared')
  assert.equal(foreign.originQuiesce?.originMutationEpoch, 2)
  assert.ok((foreign.originQuiesce?.lockWaitMs ?? -1) >= 0)
  assert.equal(wire.at(-1), 'PATCH /api/items/1 {"note":"w-b"}')
})

test('stale-generation 401: retried once on the healed generation; an opted-out stale hop is evidenceInvalid', async t => {
  const persona: ResolvedPersona = {
    id: 'persona-member',
    handle: 'member',
    roleLabel: 'member:tenant-a',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret: 'Bearer tok_old_7f3a9c2e1b4d',
    canaryMarkers: [],
  }
  let reauths = 0
  let departed = 0
  let releaseStale!: () => void
  const staleHeld = new Promise<void>(resolve => (releaseStale = resolve))
  let releaseFirst!: () => void
  const othersDeparted = new Promise<void>(resolve => (releaseFirst = resolve))
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    // A sibling worker's heal: the shared persona credential rotates while B and C are in flight.
    reauth: async () => {
      reauths += 1
      await new Promise(resolve => setTimeout(resolve, 5))
      persona.secret = 'Bearer tok_new_51d8e0a6c2f7'
      return { kind: 'refreshed' } as const
    },
    transport: async (_url, _address, _signal, options) => {
      const auth = options?.headers?.Authorization ?? options?.headers?.authorization ?? ''
      if (auth.includes('tok_new')) {
        releaseStale()
        return OK
      }
      departed += 1
      if (departed === 1) {
        await othersDeparted
        return UNAUTHORIZED
      }
      if (departed === 3) releaseFirst()
      await staleHeld
      return UNAUTHORIZED
    },
  })
  t.after(() => broker.closeTransport())
  const grant = grantFor(ORIGIN, [persona])
  const me = (extra: Partial<BrokerHttpRequest> = {}): BrokerHttpRequest => ({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null } as const,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/me',
    persona: 'member',
    ...extra,
  })
  const signal = AbortSignal.timeout(4_000)
  const first = broker.executeHttp(me(), grant, signal)
  await tick()
  const [a, b, c] = await Promise.all([
    first,
    broker.executeHttp(me(), grant, signal),
    broker.executeHttp(me({ disableAutoReauth: true }), grant, signal),
  ])
  assert.equal(a.status, 200, 'the first expiry re-authenticates and retries')
  assert.equal(b.status, 200, 'the stale sibling retries on the healed generation')
  assert.equal(b.evidenceInvalid, undefined, 'the retried exchange is valid evidence')
  assert.equal(reauths, 1, 'a stale-generation 401 never re-logs in again (no ping-pong)')
  assert.equal(c.status, 401)
  assert.equal(c.evidenceInvalid, 'stale_generation', 'an un-retried stale hop is never evidence')
  assert.equal(broker.personaAuthCounters('default').stale_gen_retried, 1)

  const current = await broker.executeHttp(me({ disableAutoReauth: true }), grant, signal)
  assert.equal(current.status, 200)
  assert.equal(current.evidenceInvalid, undefined)
})

test('an auth-mutated persona hop routes through custody but never re-auths or retries', async t => {
  const jwt =
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZW1iZXIiLCJleHAiOjk5OTk5OTk5OTl9.c2lnbmF0dXJlLXZhbHVl'
  const persona: ResolvedPersona = {
    id: 'persona-member',
    handle: 'member',
    roleLabel: 'member:tenant-a',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret: jwt,
    canaryMarkers: [],
  }
  let reauths = 0
  let wire = 0
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    reauth: async () => ((reauths += 1), { kind: 'refreshed' } as const),
    transport: async () => ((wire += 1), UNAUTHORIZED),
  })
  t.after(() => broker.closeTransport())
  const res = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/me',
      persona: 'member',
      authMutation: { kind: 'alg_none' },
    },
    grantFor(ORIGIN, [persona]),
    AbortSignal.timeout(4_000),
  )
  assert.equal(res.status, 401, 'the forged credential rejection is returned as-is')
  assert.equal(reauths, 0, 'a mutated-credential 401 never re-authenticates')
  assert.equal(wire, 1, 'never retried with the genuine credential (no false acceptance)')
})

test('ex24 single-session: first isolated mint detects eviction and adopts the cookie escrow', async t => {
  const previous = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const app = await launchExercise(ex24CookieRotationSingleSessionTwin, 'clean')
  t.after(async () => {
    if (previous === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = previous
    await app.close()
  })
  const base = await signIn(app, 'org_a_member')
  const persona: ResolvedPersona = {
    id: 'persona-org-a-member',
    handle: 'member',
    roleLabel: 'member:org_a',
    originAllowlist: [app.origin],
    authKind: 'cookie',
    headerName: null,
    secret: base.cookie,
    canaryMarkers: [],
  }
  const minted: string[] = []
  const { store, events } = realRunStore(fn => t.after(fn))
  const broker = new SealedRunBroker({
    rejectUnauthorized: false,
    storage: store,
    // Every isolated login of the same user revokes the shared session (strict single-session app).
    mintIsolatedSession: async () => {
      const session = await signIn(app, 'org_a_member')
      minted.push(session.cookie)
      return mintedLogin({ headers: { Cookie: session.cookie } })
    },
  })
  t.after(() => broker.closeTransport())
  const grant = grantFor(app.origin, [persona])
  const me = (extra: Partial<BrokerHttpRequest> = {}): BrokerHttpRequest => ({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null } as const,
    origin: app.origin,
    method: 'GET',
    pathAndQuery: '/api/me',
    persona: 'member',
    ...extra,
  })
  const signal = AbortSignal.timeout(4_000)

  assert.equal((await broker.executeHttp(me(), grant, signal)).status, 200, 'shared session live')
  const isolated = await broker.executeHttp(me({ session: 'control-a' }), grant, signal)
  assert.equal(isolated.status, 200, 'the isolated session rides its own fresh login')
  assert.equal(minted.length, 1)
  const counters = broker.personaAuthCounters('default')
  assert.equal(counters.single_session_detected, 1, 'the sibling login evicted the shared session')
  assert.equal(counters.cookie_escrow_adopted, 1)
  assert.equal(persona.secret, minted[0], 'the shared persona adopted the minted cookie session')
  assert.ok(events('broker.persona_auth.cookie_escrow_adopted').length > 0)

  const shared = await broker.executeHttp(me(), grant, signal)
  assert.equal(shared.status, 200, 'the shared persona is live again without another login')
  assert.equal(minted.length, 1, 'no ping-pong re-login')
})
