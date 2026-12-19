/**
 * `(run, round, origin)` redeemed-token allowlist: a captured non-vault artifact digest registered for one round and
 * origin admits an anonymous `Authorization: Bearer` redemption on exactly that scope; every other token, round,
 * origin, run, persona arm or vault credential stays `forbidden_header` (loopback transport, no real network).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { REDEEMED_TOKEN_ADMITTED_EVENT } from '../src/server/boundary/transport/broker-redeemed-tokens.ts'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerHttpRequest,
  Grant,
  PublicAddress,
} from '../src/server/boundary/transport/broker.ts'

const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

const ORIGIN = 'https://app-a.redeem.example'
const OTHER_ORIGIN = 'https://app-b.redeem.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const CAPTURED = 'captured-artifact-token-0123456789abcdef'
const VAULT_TOKEN = 'vault-persona-token-fedcba9876543210'
const RUN = 'run-redeem'
const ROUND = 'round-a'

type Ev = { kind: string }

function harness() {
  const events: Ev[] = []
  const seen: Array<Record<string, string>> = []
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: async (_url, _addr, _signal, req) => {
      seen.push({ ...(req?.headers ?? {}) })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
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
    storage: {
      insertSecondOrderCanary: () => {
        throw new Error('unused')
      },
      event: (_r: string | null, kind: string) => void events.push({ kind }),
    },
  }
  const send = (token: string, over: Partial<BrokerHttpRequest> = {}, g: Grant = grant) =>
    broker.executeHttp(
      {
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
  return { broker, grant, persona, events, seen, send }
}

const forbidden = (err: unknown): boolean =>
  err instanceof BrokerDenied && err.reasonCode === 'forbidden_header'

describe('redeemed-token digests: (run, round, origin) allowlist on the anonymous caller plane', () => {
  test('a registered captured digest is redeemed on its exact run, round and origin', async t => {
    const { broker, grant, events, seen, send } = harness()
    t.after(() => broker.closeTransport())
    const reg = broker.registerRedeemedTokenDigests(
      { runId: RUN, round: ROUND, origin: ORIGIN },
      [sha256(CAPTURED)],
      grant,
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
    const { broker, grant, send } = harness()
    t.after(() => broker.closeTransport())
    broker.registerRedeemedTokenDigests(
      { runId: RUN, round: ROUND, origin: ORIGIN },
      [sha256(CAPTURED)],
      grant,
    )
    await assert.rejects(send('unregistered-artifact-token-00000000'), forbidden)
    await assert.rejects(send(CAPTURED, { session: 'round-b' }), forbidden)
    await assert.rejects(send(CAPTURED, { session: undefined }), forbidden)
    await assert.rejects(send(CAPTURED, { origin: OTHER_ORIGIN }), forbidden)
    await assert.rejects(send(CAPTURED, { runId: 'run-other' }), forbidden)
    await assert.rejects(send(CAPTURED, { persona: 'member' }), err => err instanceof BrokerDenied)
  })

  test('a vault credential is refused at registration and re-checked at admission', async t => {
    const { broker, grant, send } = harness()
    t.after(() => broker.closeTransport())
    const reg = broker.registerRedeemedTokenDigests(
      { runId: RUN, round: ROUND, origin: ORIGIN },
      [sha256(VAULT_TOKEN), 'not-a-digest'],
      grant,
    )
    assert.deepEqual(reg, { kind: 'registered', registered: 0, refused: 2, clipped: 0 })
    await assert.rejects(send(VAULT_TOKEN), forbidden)

    // Registered while no persona custodied it; the persona's vault later holds the same token: denied.
    const noVault: Grant = { ...grant, personas: new Map() }
    assert.deepEqual(
      broker.registerRedeemedTokenDigests(
        { runId: RUN, round: ROUND, origin: ORIGIN },
        [sha256(VAULT_TOKEN)],
        noVault,
      ),
      { kind: 'registered', registered: 1, refused: 0, clipped: 0 },
    )
    await assert.rejects(send(VAULT_TOKEN), forbidden)
    // Same registration, admitted only while no vault custodies the token.
    assert.equal((await send(VAULT_TOKEN, {}, noVault)).status, 200)
  })

  test('round release and run disposal drop the allowlist', async t => {
    const { broker, grant, send } = harness()
    t.after(() => broker.closeTransport())
    const register = () =>
      broker.registerRedeemedTokenDigests(
        { runId: RUN, round: ROUND, origin: ORIGIN },
        [sha256(CAPTURED)],
        grant,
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
    const { broker, grant, events } = harness()
    const max = EPHEMERAL_TOKEN_SCAN_BUDGETS.maxTokensPerRun
    const digests = Array.from({ length: max + 1 }, (_, i) => sha256(`artifact-${i}`))
    const reg = broker.registerRedeemedTokenDigests(
      { runId: RUN, round: ROUND, origin: ORIGIN },
      digests,
      grant,
    )
    assert.deepEqual(reg, { kind: 'registered', registered: max, refused: 1, clipped: 1 })
    assert.equal(events.filter(e => e.kind === 'broker.redeemed_tokens.truncated').length, 1)
  })

  test('a malformed scope registers nothing', () => {
    const { broker, grant } = harness()
    for (const scope of [
      { runId: RUN, round: ROUND, origin: 'not a url' },
      { runId: RUN, round: ROUND, origin: 'ftp://app-a.redeem.example' },
      { runId: RUN, round: ' ', origin: ORIGIN },
    ])
      assert.equal(
        broker.registerRedeemedTokenDigests(scope, [sha256(CAPTURED)], grant).kind,
        'invalid_scope',
      )
  })
})
