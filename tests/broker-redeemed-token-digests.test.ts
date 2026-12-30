/**
 * `(run, round, fork, origin)` redeemed-token allowlist: a captured non-vault artifact digest registered for one round and
 * origin admits an anonymous `Authorization: Bearer` redemption on exactly that scope; every other token, round,
 * origin, run, persona arm or vault credential stays `forbidden_header` (loopback transport, no real network).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { REDEEMED_TOKEN_ADMITTED_EVENT } from '../src/server/boundary/transport/broker-redeemed-tokens.ts'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker.ts'
import {
  disposePrincipalCustodyStore,
  getOrCreatePrincipalCustodyStore,
} from '../src/server/boundary/custody/principal.ts'
import {
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import type {
  BrokerHttpRequest,
  Grant,
  PublicAddress,
} from '../src/server/boundary/transport/broker.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

const ORIGIN = 'https://app-a.redeem.example'
const OTHER_ORIGIN = 'https://app-b.redeem.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const CAPTURED = 'captured-artifact-token-0123456789abcdef'
const VAULT_TOKEN = 'vault-persona-token-fedcba9876543210'
const RUN = 'run-redeem'
const ROUND = 'round-a'
const CANONICAL = { kind: 'canonical' } as const
const inRound = (roundId: string | null) => ({
  egress: { plane: 'script_http', roundId } as const,
})

type Ev = { kind: string }

function harness() {
  const events: Ev[] = []
  const seen: Array<Record<string, string>> = []
  let extra: Record<string, string> = {}
  const respond = (headers: Record<string, string>): void => void (extra = headers)
  const storage: NonNullable<Grant['storage']> = {
    insertSecondOrderCanary: () => {
      throw new Error('unused')
    },
    event: (_r: string | null, kind: string) => void events.push({ kind }),
  }
  const broker = new SealedRunBroker({
    storage,
    resolve: async () => [PUBLIC_ADDR],
    transport: async (_url, _addr, _signal, req) => {
      seen.push({ ...(req?.headers ?? {}) })
      const headers = { 'content-type': 'application/json', ...extra }
      extra = {}
      return { status: 200, headers, body: '{"ok":true}' }
    },
  })
  const persona = {
    id: 'persona-member',
    handle: 'member',
    roleLabel: 'member',
    originAllowlist: [ORIGIN, OTHER_ORIGIN],
    authKind: 'header',
    headerName: 'Authorization',
    secret: `Bearer ${VAULT_TOKEN}`,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  const grant: Grant = {
    origin: ORIGIN,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 100,
    canRead: o => o === ORIGIN || o === OTHER_ORIGIN,
    audit: () => {},
    personas: new Map([[persona.handle, persona]]),
    storage,
  }
  const send = (token: string, over: Partial<BrokerHttpRequest> = {}, g: Grant = grant) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: ROUND } as const,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/me',
        runId: RUN,
        session: ROUND,
        headers: { Authorization: `Bearer ${token}` },
        ...over,
      },
      g,
      AbortSignal.timeout(5_000),
    )
  return { broker, grant, persona, events, seen, send, respond }
}

const forbidden = (err: unknown): boolean =>
  err instanceof BrokerDenied && err.reasonCode === 'forbidden_header'

describe('redeemed-token digests: (run, round, fork, origin) allowlist on the anonymous caller plane', () => {
  test('a registered captured digest is redeemed on its exact run, round and origin', async t => {
    const { broker, events, seen, send } = harness()
    t.after(() => broker.closeTransport())
    const reg = broker.registerRedeemedTokenDigests(
      { runId: RUN, round: ROUND, forkScope: CANONICAL, origin: ORIGIN },
      [sha256(CAPTURED)],
    )
    assert.deepEqual(reg, { kind: 'registered', registered: 1, refused: 0, clipped: 0 })
    const res = await send(CAPTURED)
    assert.equal(res.status, 200)
    const wire = seen.at(-1) ?? {}
    assert.equal(wire.authorization ?? wire.Authorization, `Bearer ${CAPTURED}`)
    assert.equal(events.filter(e => e.kind === REDEEMED_TOKEN_ADMITTED_EVENT).length, 1)
    // An in-run captured value, never a caller self-minted forgery.
    assert.equal(res.wireCredentialProvenance?.source, 'ephemeral_observed')
  })

  test('unregistered token, other round, other origin, other run and persona arm fail closed', async t => {
    const { broker, send } = harness()
    t.after(() => broker.closeTransport())
    broker.registerRedeemedTokenDigests(
      { runId: RUN, round: ROUND, forkScope: CANONICAL, origin: ORIGIN },
      [sha256(CAPTURED)],
    )
    await assert.rejects(send('unregistered-artifact-token-00000000'), forbidden)
    await assert.rejects(send(CAPTURED, inRound('round-b')), forbidden)
    await assert.rejects(send(CAPTURED, inRound(null)), forbidden)
    await assert.rejects(send(CAPTURED, { origin: OTHER_ORIGIN }), forbidden)
    await assert.rejects(send(CAPTURED, { runId: 'run-other' }), forbidden)
    await assert.rejects(send(CAPTURED, { persona: 'member' }), err => err instanceof BrokerDenied)
  })

  test('a grant-only vault credential registers but is re-checked and refused at every admission', async t => {
    const { broker, grant, send } = harness()
    t.after(() => broker.closeTransport())
    // The persona lives only in this grant (no run custody holds it): registration cannot see it, admission does.
    const reg = broker.registerRedeemedTokenDigests(
      { runId: RUN, round: ROUND, forkScope: CANONICAL, origin: ORIGIN },
      [sha256(VAULT_TOKEN), 'not-a-digest'],
    )
    assert.deepEqual(reg, { kind: 'registered', registered: 1, refused: 1, clipped: 0 })
    await assert.rejects(send(VAULT_TOKEN), forbidden)
    // Same registration, admitted only while no vault custodies the token.
    const noVault: Grant = { ...grant, personas: new Map() }
    assert.equal((await send(VAULT_TOKEN, {}, noVault)).status, 200)
  })

  test('principal custody history, isolated login generations and retired / live jar cookies are refused', async t => {
    const { broker, persona, send, respond } = harness()
    t.after(() => broker.closeTransport())
    const HISTORY = 'persona-rotated-history-token-11111111'
    const GEN = 'isolated-generation-token-22222222'
    const [RETIRED, LIVE] = ['jar-cookie-retired-33333333', 'jar-cookie-live-44444444']
    const values = [HISTORY, GEN, RETIRED, LIVE]
    const scope = { runId: RUN, round: ROUND, forkScope: CANONICAL, origin: ORIGIN }
    // Registered while no run custody held them yet.
    assert.deepEqual(broker.registerRedeemedTokenDigests(scope, values.map(sha256)), {
      kind: 'registered',
      registered: 4,
      refused: 0,
      clipped: 0,
    })
    const custody = getOrCreatePrincipalCustodyStore(RUN)
    t.after(() => disposePrincipalCustodyStore(RUN))
    custody.registerPersona({ ...persona, secretHistory: [`Bearer ${HISTORY}`] } as ResolvedPersona)
    // A login generation of the persona minted for a round's upstream login.
    broker.setMintIsolatedSession(async () =>
      mintedLogin({ headers: { Authorization: `Bearer ${GEN}` } }),
    )
    const minted = await broker.mintRoundPersonaLogin({
      runId: RUN,
      personaHandle: persona.handle,
      session: roundSessionBrokerHandle(upstreamLoginSessionKey('r1:1')),
      assignmentId: 'a1',
      origin: ORIGIN,
      forkDial: null,
    })
    assert.equal(minted.kind, 'minted')
    // A persona jar cookie rotation: the first value leaves the redaction table (retired), the second stays live.
    for (const value of [RETIRED, LIVE]) {
      respond({ 'set-cookie': `sid=${value}; Path=/` })
      await send(VAULT_TOKEN, { persona: persona.handle, headers: {} })
    }
    // Every admission re-checks the run custody they joined; a new registration refuses them outright.
    for (const value of values) await assert.rejects(send(value), forbidden, value)
    assert.deepEqual(broker.registerRedeemedTokenDigests(scope, values.map(sha256)), {
      kind: 'registered',
      registered: 0,
      refused: 4,
      clipped: 0,
    })
  })

  test('round release and run disposal drop the allowlist', async t => {
    const { broker, send } = harness()
    t.after(() => broker.closeTransport())
    const register = () =>
      broker.registerRedeemedTokenDigests(
        { runId: RUN, round: ROUND, forkScope: CANONICAL, origin: ORIGIN },
        [sha256(CAPTURED)],
      )
    register()
    assert.equal((await send(CAPTURED)).status, 200)
    broker.releaseRoundSessionJar(RUN, ROUND)
    await assert.rejects(send(CAPTURED), forbidden)
    register()
    broker.disposeRun(RUN)
    await assert.rejects(send(CAPTURED), forbidden)
  })

  test('digests past the registered per-run ceiling are refused and reported, never admitted', () => {
    const { broker, events } = harness()
    const max = EPHEMERAL_TOKEN_SCAN_BUDGETS.maxTokensPerRun
    const digests = Array.from({ length: max + 1 }, (_, i) => sha256(`artifact-${i}`))
    const reg = broker.registerRedeemedTokenDigests(
      { runId: RUN, round: ROUND, forkScope: CANONICAL, origin: ORIGIN },
      digests,
    )
    assert.deepEqual(reg, { kind: 'registered', registered: max, refused: 1, clipped: 1 })
    assert.equal(events.filter(e => e.kind === 'broker.redeemed_tokens.truncated').length, 1)
  })

  test('a malformed scope registers nothing', () => {
    const { broker } = harness()
    for (const scope of [
      { runId: RUN, round: ROUND, forkScope: CANONICAL, origin: 'not a url' },
      { runId: RUN, round: ROUND, forkScope: CANONICAL, origin: 'ftp://app-a.redeem.example' },
      { runId: RUN, round: ' ', forkScope: CANONICAL, origin: ORIGIN },
    ])
      assert.equal(
        broker.registerRedeemedTokenDigests(scope, [sha256(CAPTURED)]).kind,
        'invalid_scope',
      )
  })
})
