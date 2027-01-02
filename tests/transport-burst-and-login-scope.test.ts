/**
 * Canary-10 v18 transport isolation:
 * (a) an `exclusive_burst` hold drains foreign in-flight `PASSIVE_READ` hops before it is granted (a read still on the
 *     wire landed inside the burst window -> `foreign_exchange_in_burst_window`), and new foreign reads queue FIFO
 *     behind the waiting burst; standard `exclusive_prove` holds and hold-free lanes keep reads concurrent.
 * (b) a `temporal_revocation` round mints an isolated upstream login only for a subject whose own login the
 *     revocation ends; a revoker-issued kind (`account_disable`) keeps every persona, the admin revoker included, on
 *     the round jar over its existing session (zero logins against a rate-limited login endpoint).
 *
 * Real barrier + real `RequestBroker` over an in-process transport (< 5s, no network).
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  OriginQuiesceBarrierRegistry,
  type OriginQuiesceBarrier,
} from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  RequestBroker,
  type Grant,
  type PublicAddress,
} from '../src/server/boundary/transport/broker.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import {
  provePersonasOfGrant,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'http://127.0.0.1:4318'
const tick = () => new Promise<void>(resolve => setImmediate(resolve))

let runSeq = 0
const newBarrier = (): OriginQuiesceBarrier =>
  new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 2_000, holdMaxMs: 2_000 }).forRun(
    `burst-${(runSeq += 1)}`,
  )

function track<T>(promise: Promise<T>) {
  const state: { settled: boolean; value?: T; error?: unknown } = { settled: false }
  promise.then(
    value => Object.assign(state, { settled: true, value }),
    (error: unknown) => Object.assign(state, { settled: true, error }),
  )
  return state
}

const read = (barrier: OriginQuiesceBarrier, workerId: string) => {
  const leaseToken = barrier.openLease({ origin: ORIGIN, workerId })
  const hop = barrier
    .enterHop({
      origin: ORIGIN,
      leaseToken,
      workerId,
      signal: null,
      mode: 'PASSIVE_READ',
    })
    .then(valueOf)
  return { leaseToken, hop }
}

const hold = (barrier: OriginQuiesceBarrier, kind: 'exclusive_burst' | 'exclusive_prove') =>
  barrier.acquireHoldLease({ origin: ORIGIN, workerId: 'prover', signal: null, hold: kind })

describe('exclusive_burst drains in-flight passive reads', () => {
  it('a foreign in-flight GET delays the burst grant until it completes; later reads queue behind it', async () => {
    const barrier = newBarrier()
    const inFlight = await read(barrier, 'explorer').hop
    const burst = track(hold(barrier, 'exclusive_burst'))
    await tick()
    assert.equal(burst.settled, false, 'the burst waits for the foreign read on the wire')
    const late = read(barrier, 'explorer-2')
    const lateHop = track(late.hop)
    await tick()
    assert.equal(lateHop.settled, false, 'a new foreign read queues behind the waiting burst')
    inFlight.release()
    inFlight.release() // idempotent: a double release never under-counts the lane
    await tick()
    assert.equal(burst.settled, true, 'granted once the read drained')
    const token = valueOf(burst.value!)
    assert.equal(valueOf(barrier.snapshotLease(token)).holdsExclusive, true)
    assert.ok(valueOf(barrier.snapshotLease(token)).lockWaitMs > 0, 'lock wait is measured')
    assert.equal(lateHop.settled, false, 'the queued read stays parked through the burst window')
    barrier.releaseLease(token)
    await tick()
    assert.equal(lateHop.settled, true, 'the parked read is granted after the burst ends')
    ;(lateHop.value as { release(): void }).release()
    const next = track(hold(barrier, 'exclusive_burst'))
    await tick()
    assert.equal(next.settled, true, 'no read counter leaked: the next burst is granted at once')
    barrier.dispose()
  })

  it('reads stay concurrent without a burst, and an exclusive_prove hold ignores in-flight reads', async () => {
    const barrier = newBarrier()
    const a = track(read(barrier, 'explorer-a').hop)
    const b = track(read(barrier, 'explorer-b').hop)
    await tick()
    assert.equal(a.settled && b.settled, true, 'two foreign reads are admitted concurrently')
    const prove = track(hold(barrier, 'exclusive_prove'))
    await tick()
    assert.equal(prove.settled, true, 'a standard hold drains mutations only, never reads')
    const c = track(read(barrier, 'explorer-c').hop)
    await tick()
    assert.equal(c.settled, true, 'a foreign read passes the exclusive_prove window')
    barrier.dispose()
  })
})

const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const SHARED: Readonly<Record<string, string>> = {
  alice: `sess_tok_alice_${'a'.repeat(16)}`,
  admin: `sess_tok_admin_${'c'.repeat(16)}`,
}
const RETEST_ORIGIN = 'https://app.login-scope.example'

/** Bearer target: shared tokens are live; every minted token is a fresh login; `POST /logout` ends the caller's. */
function loginScopeHarness(t: TestContext) {
  const stored = realRunStore(close => t.after(close))
  mountSourceRepo(stored.store.directory, stored.projectId)
  let minted = 0
  const live = new Set(Object.values(SHARED))
  const mints: string[] = []
  const wire: Array<{ path: string; token: string }> = []
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async input => {
      mints.push(input.personaHandle)
      const token = `sess_tok_minted_${++minted}_${'b'.repeat(16)}`
      live.add(token)
      return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
    },
    transport: (async (
      url: URL,
      _address: unknown,
      _signal: unknown,
      options?: { method?: string; headers?: Record<string, string> },
    ) => {
      const header = Object.entries(options?.headers ?? {}).find(
        ([k]) => k.toLowerCase() === 'authorization',
      )
      const token = (header?.[1] ?? '').replace(/^Bearer\s+/i, '')
      wire.push({ path: url.pathname, token })
      if ((options?.method ?? 'GET').toUpperCase() === 'POST' && url.pathname === '/logout') {
        live.delete(token)
        return { status: 204, headers: {}, body: '' }
      }
      const ok = live.has(token)
      return {
        status: ok ? 200 : 401,
        headers: { 'content-type': 'application/json' },
        body: ok ? '{"ok":true}' : '{"error":"unauthorized"}',
      }
    }) as never,
  })
  const personaOf = (handle: string, roleLabel: string): ResolvedPersona => ({
    id: `persona-${handle}`,
    handle,
    roleLabel,
    tenantRef: 'tenant-a',
    originAllowlist: [RETEST_ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret: SHARED[handle]!,
    canaryMarkers: [],
  })
  const grant: Grant = {
    origin: RETEST_ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 100,
    canRead: o => o === RETEST_ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([
      ['alice', personaOf('alice', 'member')],
      ['admin', personaOf('admin', 'owner')],
    ]),
  }
  const retest = async (revocationKind: string, script: string) => {
    const artifact = buildPersistedProveArtifact({
      proof: {
        oracle: 'temporal_revocation',
        mode: 'same_surface_reuse',
        script,
        args: { revocationKind },
        hypothesis: 'login scope',
      },
      targetOrigin: RETEST_ORIGIN,
      personas: provePersonasOfGrant(grant),
      createdAt: Date.now(),
    } as Parameters<typeof buildPersistedProveArtifact>[0])
    const [runId, findingId] = [`login-scope-${(runSeq += 1)}`, 'finding-login-scope']
    stored.addRun(runId)
    const { store: storage } = stored
    storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
    return retestPersistedProveArtifact({
      spec: { kind: 'http_chain', origin: RETEST_ORIGIN, steps: [] },
      broker,
      grant,
      signal: AbortSignal.timeout(4_000),
      storage,
      runId,
      assignmentId: 'a1',
      findingId,
      reposDir: projectReposDir(storage.directory, stored.projectId),
    })
  }
  return { retest, mints, wire, live, close: () => broker.closeTransport() }
}

const roundScript = (revoker: string, eventPath: string) => `
await kovo.control('baselineAuthRead', () => kovo.user('alice').fetch('/api/me'))
await kovo.control('effectBefore', () => kovo.user('alice').fetch('/api/settings'))
await kovo.control('revocationEvent', () => kovo.user('${revoker}').fetch('${eventPath}', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => kovo.user('alice').fetch('/api/settings'))
await kovo.control('anonControl', () => kovo.user('anonymous').fetch('/api/me'))
await kovo.control('postRevokeReplay', () => kovo.user('alice').fetch('/api/me'))
`

describe('temporal_revocation scopes isolated logins to the revoked subject', () => {
  it('self logout: only the subject mints an isolated login and the shared session survives', async t => {
    const h = loginScopeHarness(t)
    t.after(h.close)
    assert.ok(await h.retest('logout', roundScript('alice', '/logout')), 'artifact loaded')
    assert.ok(h.mints.length >= 1, 'the logged-out subject minted its own login')
    assert.deepEqual([...new Set(h.mints)], ['alice'], 'only the subject mints')
    for (const hop of h.wire.filter(w => w.path === '/logout'))
      assert.notEqual(hop.token, SHARED['alice'], 'logout never ends the shared session')
    assert.ok(h.live.has(SHARED['alice']!), 'the shared subject session survives the round')
  })

  it('account_disable of a shared subject: own subject login, revocation refused pre-wire', async t => {
    const h = loginScopeHarness(t)
    t.after(h.close)
    assert.ok(await h.retest('account_disable', roundScript('admin', '/admin/disable')))
    // DJ-SSM S3: the subject (first authenticated reader) always rides its own isolated login; the revoker never logs in.
    assert.deepEqual([...new Set(h.mints)], ['alice'], 'only the subject mints its own login')
    const event = h.wire.filter(w => w.path === '/admin/disable')
    assert.deepEqual(event, [], 'disabling a shared persona account is refused before the wire')
    assert.ok(h.live.has(SHARED['alice']!), 'the shared subject session survives the round')
  })
})
