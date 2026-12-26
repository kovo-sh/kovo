/**
 * Rung-1 hermetic guard: the broker's 401 re-auth single-flight is keyed per persona SESSION, not per persona.
 * A shared-session re-auth and a control-isolated re-mint of the SAME persona that overlap in time must run as two
 * distinct flights; coalescing them hands one arm's refreshed credential to the other (control/probe isolation bleed)
 * and registers the shared credential under the isolated principal.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  disposePrincipalCustodyStore,
  getOrCreatePrincipalCustodyStore,
} from '../src/server/boundary/custody/principal.ts'
import {
  personaSessionKeeperKey,
  resolveIsolatedSessionKey,
} from '../src/server/broker-session-isolation.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const APP_ORIGIN = 'https://app.reauth-isolated-flight.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const HANDLE = 'member_a'
const SHARED_GEN1 = 'shared_tok_gen1_aaaaaaaa'
const SHARED_GEN2 = 'shared_tok_gen2_bbbbbbbb'
const ISO_MINT1 = 'iso_tok_mint1_cccccccc'
const ISO_MINT2 = 'iso_tok_mint2_dddddddd'
/** Upper bound on how long a deferred handler waits for its sibling flight (the pre-fix code fails instead of hanging). */
const SIBLING_WAIT_MS = 300

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void
  const promise = new Promise<void>(r => (resolve = r))
  return { promise, resolve }
}

const waitOrTimeout = (p: Promise<void>): Promise<void> =>
  Promise.race([p, new Promise<void>(r => setTimeout(r, SIBLING_WAIT_MS).unref())])

test('keeper keys separate shared and each isolated session but keep the run prefix for disposeRun', () => {
  const shared = personaSessionKeeperKey('run-1', HANDLE, null)
  const ctrlA = personaSessionKeeperKey('run-1', HANDLE, 'control:a1:x')
  const ctrlB = personaSessionKeeperKey('run-1', HANDLE, 'control:a1:y')
  assert.equal(new Set([shared, ctrlA, ctrlB]).size, 3)
  for (const key of [shared, ctrlA, ctrlB]) assert.ok(key.startsWith('run-1\0'))
  assert.notEqual(shared, personaSessionKeeperKey('run-2', HANDLE, null))
})

test(
  'concurrent shared 401 re-auth and control-isolated 401 re-mint never coalesce or bleed credentials',
  { timeout: 4_000 },
  async t => {
    const runId = `run-${randomUUID()}`
    const custody = getOrCreatePrincipalCustodyStore(runId)
    t.after(() => disposePrincipalCustodyStore(runId))

    let sharedToken = SHARED_GEN1
    const persona: ResolvedPersona = {
      id: `persona-${HANDLE}`,
      handle: HANDLE,
      roleLabel: 'member:tenant-a',
      originAllowlist: [APP_ORIGIN],
      authKind: 'bearer',
      headerName: null,
      get secret() {
        return sharedToken
      },
      canaryMarkers: [],
    }
    const grant: Grant = {
      origin: APP_ORIGIN,
      tier: 3,
      allowLocalLab: false,
      maxRpsPerOrigin: 50,
      canRead: o => o === APP_ORIGIN,
      audit: () => {},
      personas: new Map([[HANDLE, persona]]),
    }

    const reauthStarted = deferred()
    const remintStarted = deferred()
    let reauthCalls = 0
    let mintCalls = 0
    const wire: Array<{ arm: string; auth: string }> = []

    const broker = new SealedRunBroker({
      resolve: async () => [PUBLIC_ADDR],
      reauth: async () => {
        reauthCalls += 1
        reauthStarted.resolve()
        await waitOrTimeout(remintStarted.promise) // deferred: still in flight when the control 401 lands
        sharedToken = SHARED_GEN2
        return { kind: 'refreshed' } as const
      },
      mintIsolatedSession: async () => {
        mintCalls += 1
        if (mintCalls === 1)
          return mintedLogin({ headers: { Authorization: `Bearer ${ISO_MINT1}` } })
        remintStarted.resolve()
        await waitOrTimeout(reauthStarted.promise)
        return mintedLogin({ headers: { Authorization: `Bearer ${ISO_MINT2}` } })
      },
      transport: async (url, _address, _signal, options) => {
        const auth = options?.headers?.Authorization ?? ''
        const arm = url.pathname.split('/').at(-1) ?? ''
        wire.push({ arm, auth })
        if (auth.includes(SHARED_GEN1)) return { status: 401, headers: {}, body: '{}' }
        if (auth.includes(ISO_MINT1)) {
          await reauthStarted.promise // the control arm's 401 lands while the shared re-auth is in flight
          return { status: 401, headers: {}, body: '{}' }
        }
        return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
      },
    })
    t.after(() => broker.disposeRun(runId))

    const base = {
      origin: APP_ORIGIN,
      method: 'GET',
      persona: HANDLE,
      runId,
      assignmentId: 'a1',
    } as const
    const sharedReq: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      ...base,
      pathAndQuery: '/api/arm/shared',
    }
    const controlReq: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      ...base,
      pathAndQuery: '/api/arm/control',
      sessionGroupRole: 'control',
      session: 'ctrl-arm',
    }
    const [shared, control] = await Promise.all([
      broker.executeHttp(sharedReq, grant, AbortSignal.timeout(2_000)),
      broker.executeHttp(controlReq, grant, AbortSignal.timeout(2_000)),
    ])

    assert.equal(shared.status, 200, 'shared arm retries on its own re-authed credential')
    assert.equal(control.status, 200, 'control arm retries on its own re-minted credential')
    assert.equal(reauthCalls, 1, 'exactly one shared re-auth')
    assert.equal(
      mintCalls,
      2,
      'control arm ran its OWN re-mint flight instead of joining the shared re-auth',
    )

    const authsFor = (arm: string) => wire.filter(w => w.arm === arm).map(w => w.auth)
    assert.deepEqual(authsFor('shared'), [`Bearer ${SHARED_GEN1}`, `Bearer ${SHARED_GEN2}`])
    assert.deepEqual(authsFor('control'), [`Bearer ${ISO_MINT1}`, `Bearer ${ISO_MINT2}`])
    for (const auth of authsFor('shared'))
      assert.ok(!auth.includes('iso_tok_'), 'no isolated credential on the shared arm')
    for (const auth of authsFor('control'))
      assert.ok(!auth.includes('shared_tok_'), 'no shared credential on the control arm')

    // Isolated registration custody: the control principal is registered and its re-minted credential is exact-scrubbed.
    const isolatedKey = resolveIsolatedSessionKey(controlReq, { personaHandle: HANDLE })
    assert.equal(custody.getPrincipal(`iso:${isolatedKey}:${HANDLE}`)?.kind, 'isolated_clone')
    const scrubbed = new Set(custody.scrubDescriptors().map(d => d.value))
    assert.ok(
      scrubbed.has(ISO_MINT2) && scrubbed.has(`Bearer ${ISO_MINT2}`),
      'isolated re-mint is exact-scrubbed',
    )
  },
)
