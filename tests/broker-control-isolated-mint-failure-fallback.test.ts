/**
 * Rung-1 hermetic guard: a `sessionGroupRole: 'control'` exchange whose isolated login THROWS (provider 5xx,
 * login-form drift) must not silently ride the shared run-wide persona session. The control arm exists to be
 * independent of the shared session that the probe arms rotate and log out, so a failed isolated mint has to either
 * refuse the exchange or carry an isolation-fallback flag with the error class. It must not put the shared
 * credential on the wire as if it were a clean control.
 *
 * Clean twins: a control arm whose isolated mint succeeds goes out on its own credential, and a plain shared arm
 * (no isolation requested) keeps the shared credential.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test, { describe, type TestContext } from 'node:test'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  BROKER_REAUTH_DEADLINE_MS,
  CANONICAL_LOGIN,
  IsolatedSessionCache,
  type MintIsolatedSessionHandler,
} from '../src/server/broker-session-isolation.ts'
import { refreshBrokerPersonaHeadersForRetry } from '../src/server/boundary/transport/broker-reauth-recovery.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNATTRIBUTED_GENERATION } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { Store } from '../src/server/store.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { mintedLogin, STATIC_CREDENTIAL } from './helpers/isolated-mint.ts'

const APP_ORIGIN = 'https://app.control-mint-failure.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const HANDLE = 'member_a'
const SHARED_TOKEN = 'shared_tok_rotated_by_probe_arms_aaaa'
const ISO_TOKEN = 'iso_tok_control_minted_bbbbbbbb'
const RENEWED_TOKEN = 'iso_tok_control_renewed_cccccccc'
const MINT_ERROR = 'login 502'
const BLAME = new Set(['broker.persona_auth.degraded', 'broker.isolated_relogin_mint_failed'])

interface AuditRecord {
  readonly outcome: string
  readonly status: number | undefined
  readonly meta: unknown
}

interface HarnessOptions {
  readonly runId?: string
  readonly storage?: Store
  readonly statusOf?: (auth: string) => number
}

function harness(
  mint: MintIsolatedSessionHandler,
  { runId = `run-${randomUUID()}`, storage, statusOf = () => 200 }: HarnessOptions = {},
) {
  const persona: ResolvedPersona = {
    id: `persona-${HANDLE}`,
    handle: HANDLE,
    roleLabel: 'member:tenant-a',
    originAllowlist: [APP_ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret: SHARED_TOKEN,
    canaryMarkers: [],
  }
  const audits: AuditRecord[] = []
  const grant: Grant = {
    origin: APP_ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === APP_ORIGIN,
    audit: (outcome, _origin, status, meta) => audits.push({ outcome, status, meta }),
    personas: new Map([[HANDLE, persona]]),
  }
  const wire: Array<{ path: string; auth: string }> = []
  let mintCalls = 0
  const broker = new SealedRunBroker({
    ...(storage ? { storage } : {}),
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async input => {
      mintCalls += 1
      return mint(input)
    },
    transport: async (url, _address, _signal, options) => {
      const auth = options?.headers?.Authorization ?? ''
      wire.push({ path: url.pathname, auth })
      return {
        status: statusOf(auth),
        headers: { 'content-type': 'application/json' },
        body: '{"ok":true}',
      }
    },
  })
  const base = {
    origin: APP_ORIGIN,
    method: 'GET',
    persona: HANDLE,
    runId,
    assignmentId: 'a1',
  } as const
  const controlReq: BrokerHttpRequest = {
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    ...base,
    pathAndQuery: '/api/items/control',
    sessionGroupRole: 'control',
    session: 'ctrl-arm',
  }
  const sharedReq: BrokerHttpRequest = {
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    ...base,
    pathAndQuery: '/api/items/shared',
  }
  return { runId, grant, broker, audits, wire, controlReq, sharedReq, mints: () => mintCalls }
}

/** Settle one exchange as either a refusal (thrown) or a result, without letting a throw fail the test. */
async function settle(
  p: Promise<unknown>,
): Promise<{ refused: boolean; result: unknown; error: unknown }> {
  try {
    return { refused: false, result: await p, error: undefined }
  } catch (error) {
    return { refused: true, result: undefined, error }
  }
}

test(
  'control arm whose isolated login throws is refused or flagged, never silently sent on the shared session',
  { timeout: 4_000 },
  async t => {
    const h = harness(async () => {
      throw new Error(MINT_ERROR)
    })
    t.after(() => h.broker.disposeRun(h.runId))

    const outcome = await settle(
      h.broker.executeHttp(h.controlReq, h.grant, AbortSignal.timeout(2_000)),
    )
    assert.equal(h.mints(), 1, 'the control arm attempted its isolated login')

    const controlWire = h.wire.filter(w => w.path === '/api/items/control')
    const sentOnShared = controlWire.some(w => w.auth.includes(SHARED_TOKEN))
    // An acceptable fallback must be observable: the error class surfaces on the result or in the audit trail.
    const surfaced = JSON.stringify({ result: outcome.result, audits: h.audits })
    const flagged =
      surfaced.includes(MINT_ERROR) || /isolat\w*[_-]?(?:mint[_-]?)?fallback/i.test(surfaced)

    assert.ok(
      outcome.refused || !sentOnShared || flagged,
      `control arm went out on the shared credential with no isolation-fallback flag ` +
        `(refused=${outcome.refused}, wire=${JSON.stringify(controlWire)}, audits=${JSON.stringify(h.audits)})`,
    )
  },
)

test(
  'clean twin: control arm whose isolated login succeeds goes out on its own credential',
  { timeout: 4_000 },
  async t => {
    const h = harness(async () =>
      mintedLogin({ headers: { Authorization: `Bearer ${ISO_TOKEN}` } }),
    )
    t.after(() => h.broker.disposeRun(h.runId))

    const res = await h.broker.executeHttp(h.controlReq, h.grant, AbortSignal.timeout(2_000))
    assert.equal(res.status, 200)
    assert.equal(h.mints(), 1)
    const controlWire = h.wire.filter(w => w.path === '/api/items/control')
    assert.equal(controlWire.length, 1)
    assert.ok(
      controlWire[0]!.auth.includes(ISO_TOKEN),
      'control arm carries its isolated credential',
    )
    assert.ok(
      !controlWire[0]!.auth.includes(SHARED_TOKEN),
      'control arm never carries the shared credential',
    )
  },
)

test(
  'clean twin: a shared arm (no isolation requested) keeps the shared credential and never mints',
  { timeout: 4_000 },
  async t => {
    const h = harness(async () => {
      throw new Error(MINT_ERROR)
    })
    t.after(() => h.broker.disposeRun(h.runId))

    const res = await h.broker.executeHttp(h.sharedReq, h.grant, AbortSignal.timeout(2_000))
    assert.equal(res.status, 200)
    assert.equal(h.mints(), 0, 'no isolated login for a shared arm')
    const sharedWire = h.wire.filter(w => w.path === '/api/items/shared')
    assert.equal(sharedWire.length, 1)
    assert.ok(sharedWire[0]!.auth.includes(SHARED_TOKEN))
  },
)

test(
  'control arm whose isolated login faults is refused; only a static credential rides the shared session',
  { timeout: 4_000 },
  async t => {
    const faulted = harness(async () => ({
      ...{ kind: 'fault', why: 'store_error' },
      detail: 'Error: database is locked',
    }))
    const fixed = harness(async () => STATIC_CREDENTIAL)
    t.after(() => {
      for (const h of [faulted, fixed]) h.broker.disposeRun(h.runId)
    })
    const send = (h: typeof faulted) =>
      settle(h.broker.executeHttp(h.controlReq, h.grant, AbortSignal.timeout(2_000)))

    const refused = await send(faulted)
    assert.ok(refused.refused, JSON.stringify(faulted.wire))
    assert.deepEqual(faulted.wire, [], 'a fault never sends the shared credential')
    assert.match(String(refused.error), /store_error: Error: database is locked/)

    // Clean twin: there is no login to replay, so the shared session stays authoritative.
    assert.equal((await send(fixed)).refused, false)
    assert.deepEqual(
      fixed.wire.map(w => w.auth),
      [`Bearer ${SHARED_TOKEN}`],
    )
  },
)

test(
  '401-retry isolated re-mint that throws keeps its error class through recovery into the audited event',
  { timeout: 4_000 },
  async () => {
    const retry = (mint: MintIsolatedSessionHandler) =>
      refreshBrokerPersonaHeadersForRetry({
        ...{ runId: 'run-retry', initialOrigin: APP_ORIGIN, urlOrigin: APP_ORIGIN },
        ...{ personaHandle: HANDLE, isolatedKey: 'session:a1:ctrl-arm' },
        isolatedSessions: new IsolatedSessionCache(),
        servedIsolated: { mintedAt: 1, deadSince: null },
        servedGeneration: UNATTRIBUTED_GENERATION,
        mintIsolatedSession: mint,
        universe: CANONICAL_LOGIN,
        surface: { store: undefined, runKey: 'run-retry' },
        rebuildSharedHeaders: () => ({ Authorization: `Bearer ${SHARED_TOKEN}` }),
        clearJarCookies: () => {},
      })
    const failed = await retry(async () => {
      throw new Error(MINT_ERROR)
    })
    // The shared session is never substituted: `failed` carries no rebuilt headers.
    assert.equal(failed.kind, 'failed')
    assert.ok(
      failed.kind === 'failed' && failed.errorClass?.includes(MINT_ERROR),
      JSON.stringify(failed),
    )
    // Clean twin: an unisolatable persona (a static credential) is no thrown login, and its outcome names why.
    assert.deepEqual(await retry(async () => STATIC_CREDENTIAL), {
      kind: 'unisolatable',
      why: 'static_credential',
    })

    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const host: CustodyHost = {
      probe: async () => 'inconclusive',
      probeAnonymous: async () => null,
      registerSecret: () => {},
      event: (kind, _message, detail) => void events.push({ kind, detail }),
      reauthSignal: () => new AbortController().signal,
      callerAborted: () => false,
      now: () => 1_000,
    }
    const exchange: CustodyExchange = {
      ...{ runKey: 'run-retry', personaKey: `run-retry\0${HANDLE}\0iso`, handle: HANDLE },
      ...{ persona: undefined, origin: APP_ORIGIN, pathAndQuery: '/api/items/control' },
      ...{ template: '/api/items/control', method: 'GET', mutating: false, status: 401 },
      ...{ startedAt: 900, wireCookies: { sent: new Map(), jarAdopts: false } },
      callerAuthHeaders: [],
      withheldAuthHeaders: [],
      declared: false,
      servedGeneration: UNATTRIBUTED_GENERATION,
    }
    new PersonaAuthCustody().isolatedRelogin(exchange, failed, host)
    const audited = events.find(e => e.kind === 'broker.isolated_relogin_mint_failed')
    assert.ok(audited, JSON.stringify(events))
    assert.ok(String(audited.detail.error).includes(MINT_ERROR))
  },
)

describe('a 401-retry isolated re-login that hangs', () => {
  /** A control arm whose first login expires at once, and whose second one answers when `release` is called. */
  function hungRelogin(t: TestContext) {
    const second = Promise.withResolvers<void>()
    const asked = Promise.withResolvers<void>()
    const runId = `run-${randomUUID()}`
    const { store, events } = realRunStore(t.after.bind(t), { runs: [runId] })
    let logins = 0
    const h = harness(
      async () => {
        logins += 1
        if (logins === 1) return mintedLogin({ headers: { Authorization: `Bearer ${ISO_TOKEN}` } })
        asked.resolve()
        await second.promise
        return mintedLogin({ headers: { Authorization: `Bearer ${RENEWED_TOKEN}` } })
      },
      { runId, storage: store, statusOf: auth => (auth.includes(ISO_TOKEN) ? 401 : 200) },
    )
    t.after(() => {
      second.resolve()
      h.broker.disposeRun(h.runId)
    })
    const auths = () => h.wire.filter(w => w.path === h.controlReq.pathAndQuery).map(w => w.auth)
    const blamed = () => events().filter(({ kind }) => BLAME.has(kind))
    return { h, asked: asked.promise, release: second.resolve, auths, blamed }
  }

  test(
    'the re-auth deadline ends only the wait: nobody is blamed, and the next exchange rides the late login',
    { timeout: 4_000 },
    async t => {
      const { h, asked, release, auths, blamed } = hungRelogin(t)
      const deadline = new AbortController()
      const timeout = AbortSignal.timeout.bind(AbortSignal)
      const { signal } = new AbortController()
      // The shared session of the account has served before, so a failed re-login would degrade it.
      assert.equal((await h.broker.executeHttp(h.sharedReq, h.grant, signal)).status, 200)
      t.mock.method(AbortSignal, 'timeout', (ms: number) =>
        ms === BROKER_REAUTH_DEADLINE_MS ? deadline.signal : timeout(ms),
      )
      const pending = h.broker.executeHttp(h.controlReq, h.grant, signal)
      await asked
      deadline.abort()
      assert.equal((await pending).status, 401, 'this exchange gave up waiting')
      t.mock.restoreAll()
      assert.deepEqual(blamed(), [], 'a login still running is no failed one')

      release()
      assert.equal((await h.broker.executeHttp(h.controlReq, h.grant, signal)).status, 200)
      assert.equal(h.mints(), 2, 'the late login was kept, not run again')
      assert.deepEqual(auths(), [`Bearer ${ISO_TOKEN}`, `Bearer ${RENEWED_TOKEN}`])
    },
  )

  test(
    'a caller that aborts is let go while the login still hangs',
    { timeout: 4_000 },
    async t => {
      const { h, asked, auths, blamed } = hungRelogin(t)
      const caller = new AbortController()
      const pending = settle(h.broker.executeHttp(h.controlReq, h.grant, caller.signal))
      await asked
      caller.abort()
      await pending
      assert.deepEqual(auths(), [`Bearer ${ISO_TOKEN}`], 'nothing was sent after the abort')
      assert.deepEqual(blamed(), [])
    },
  )
})
