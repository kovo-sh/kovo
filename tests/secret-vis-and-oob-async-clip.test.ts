/**
 * Rung-1 (< 5s) guards for two host-custody fixes, with zero kernel files changed:
 *
 * 1. Cross-persona secret visibility. The heuristic key/value redaction erased a foreign persona's vault marker under
 *    a credential-named JSON key. Now the redacted body keeps `[persona:<owner>:secret]` only for another persona's
 *    vault needle. The viewer's own echoed credential and any non-vault secret stay `[redacted]`, and raw secret
 *    bytes never leave the broker. The wiring is exercised over a real 127.0.0.1 server.
 * 2. Async OOB control window. In the Tier-B-only case, the inert control's watch was clipped to the pre-probe gap,
 *    which rejected a probe whose asynchronous callback arrived after that gap. The watch now extends to the probe's
 *    earliest HTTP(S) callback latency, but never past the control's real custody watch. Pre-probe and in-watch
 *    sentinel receipts, inert-control callbacks and callbacks past the grace window are still rejected.
 *    P2-2B-5: the causal microkernel settles every round on the listener watch the producer closes on the probe
 *    token's broker custody; a run-shared IMDS receipt inside that watch never confirms (`oob_imds_control_overlap`).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { redactWithCrossPersonaWitness } from '../src/server/boundary/transport/broker-cross-persona-witness.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { redact } from '../src/server/redact.ts'
import { assembleOobCustodyFromTrace } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import {
  type HostOobCarrierCustody,
  type HostOobCollectorCustody,
} from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { causalOobVerdict } from './helpers/oob-boundary-causal-replay.ts'
import { withEnv } from './helpers/with-env.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { valueOf } from './helpers/result-arms.ts'

const ALICE_KEY = 'alice-vault-api-key-3f9a7c21e8b4'
const BOB_KEY = 'bob-vault-api-key-5d2e8f61a0c7'
const SECRETS = [
  { value: ALICE_KEY, placeholder: '[persona:alice:secret]' },
  { value: BOB_KEY, placeholder: '[persona:bob:secret]' },
]
const HANDLES = ['alice', 'bob']

const assertNoRaw = (text: string): void => {
  for (const raw of [ALICE_KEY, BOB_KEY]) {
    assert.ok(!text.includes(raw), 'raw vault secret leaked')
    assert.ok(!text.includes(raw.slice(0, 16)), 'raw vault secret prefix leaked')
  }
}

describe('cross-persona secret witness on the redacted response body', () => {
  it('marks a foreign persona vault credential under a credential key, keeps the viewer echo opaque', () => {
    const raw = JSON.stringify({ apiKey: BOB_KEY, mine: { token: ALICE_KEY }, n: 1, ok: true })
    // Before the fix, the heuristic pass erases both owners to a bare `[redacted]`.
    assert.ok(!redact(raw, SECRETS).includes('[persona:bob:secret]'))
    const out = redactWithCrossPersonaWitness(
      raw,
      SECRETS,
      {
        handles: HANDLES,
        ownHandle: 'alice',
      },
      false,
    )
    assertNoRaw(out)
    assert.deepEqual(JSON.parse(out), {
      apiKey: '[persona:bob:secret]',
      mine: { token: '[redacted]' },
      n: 1,
      ok: true,
    })
  })

  it('an anonymous exchange marks every persona, keeping array/object paths and number formatting', () => {
    const raw = `{ "clients": [ {"secret": "${ALICE_KEY}", "id": 1.50}, {"secret": "${BOB_KEY}"} ] }`
    const out = redactWithCrossPersonaWitness(
      raw,
      SECRETS,
      { handles: HANDLES, ownHandle: null },
      false,
    )
    assertNoRaw(out)
    assert.equal(
      out,
      '{ "clients": [ {"secret": "[persona:alice:secret]", "id": 1.50}, {"secret": "[persona:bob:secret]"} ] }',
    )
  })

  it('fails closed: partial leaves, non-vault secrets, unknown handles and non-JSON bodies stay redacted', () => {
    const own = { handles: HANDLES, ownHandle: 'alice' }
    const cases = [
      JSON.stringify({ apiKey: `Bearer ${BOB_KEY}` }),
      `apiKey=${BOB_KEY}&x=1`,
      `{"apiKey":"${BOB_KEY}"`,
    ]
    for (const raw of cases) {
      const out = redactWithCrossPersonaWitness(raw, SECRETS, own, false)
      assert.equal(out, redact(raw, SECRETS))
      assertNoRaw(out)
    }
    const nonVault = [{ value: BOB_KEY, placeholder: '[redacted:persona:bob:adopted]' }]
    const raw = JSON.stringify({ apiKey: BOB_KEY })
    assert.equal(redactWithCrossPersonaWitness(raw, nonVault, own, false), redact(raw, nonVault))
    const unknown = { handles: ['alice'], ownHandle: 'alice' }
    assert.equal(redactWithCrossPersonaWitness(raw, SECRETS, unknown, false), redact(raw, SECRETS))
  })
})

describe('broker projection carries the cross-persona witness (real 127.0.0.1 server)', () => {
  let origin = ''
  const server = createServer((_req: IncomingMessage, res: ServerResponse) => {
    res
      .writeHead(200, { 'content-type': 'application/json' })
      .end(JSON.stringify({ items: [{ name: 'shared-client', clientSecret: BOB_KEY }] }))
  })
  before(async () => {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const persona = (handle: string, secret: string): ResolvedPersona => ({
    id: `persona-${handle}`,
    handle,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret,
    canaryMarkers: [],
  })

  it('alice reading bob vault key gets `[persona:bob:secret]`, never raw bytes', async () => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const broker = new RequestBroker({
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
        transportConfig: { http2: false },
      })
      const grant: Grant = {
        origin,
        tier: 3,
        allowLocalLab: true,
        maxRpsPerOrigin: 100,
        personas: new Map([
          ['alice', persona('alice', ALICE_KEY)],
          ['bob', persona('bob', BOB_KEY)],
        ]),
        isStateChangeApproved: () => ({ kind: 'approved' as const }),
        canRead: o => o === origin,
        audit: () => {},
      }
      try {
        const res = await broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin,
            method: 'GET',
            pathAndQuery: '/clients',
            persona: 'alice',
          },
          grant,
          AbortSignal.timeout(4_000),
        )
        assert.equal(res.status, 200)
        assert.equal(res.personaHandle, 'alice')
        assertNoRaw(`${res.body}\n${res.bodyPreview}\n${JSON.stringify(res.respHeaders)}`)
        assert.deepEqual(JSON.parse(res.body), {
          items: [{ name: 'shared-client', clientSecret: '[persona:bob:secret]' }],
        })
        assert.ok(res.secretMatches?.some(m => m.kind === 'named_secret'))
      } finally {
        await broker.closeTransport()
      }
    })
  })
})

const TARGET = 'http://127.0.0.1:4999'
const RUN = 'oob-async-clip'
const CONTROL = 'kovo-canary-aaaaaaaaaaaaaaaaaaaaaaaa'
const LIVE = 'kovo-canary-bbbbbbbbbbbbbbbbbbbbbbbb'
const SENTINEL = 'kovo-canary-cccccccccccccccccccccccc'
const TOKENS = [CONTROL, LIVE, SENTINEL]

interface OobScenario {
  /** Offsets from the probe send (ms). */
  readonly probeHits: readonly { readonly protocol: string; readonly atMs: number }[]
  readonly sentinelReceiptAtMs: number
  readonly controlHitAtMs?: number
  readonly graceMs?: number
}

/**
 * The round settled on the causal microkernel. As in the host producer, the listener watch closes on the probe token's
 * broker custody, never on the inert control's host-clipped Tier-B watch.
 */
function causalRound(input: OobCustodyInput) {
  const ctrl = input.inertControl
  return causalOobVerdict({
    ...input,
    inertControl: ctrl ? { ...ctrl, observedUntilMs: input.probe.observedUntilMs } : ctrl,
  })
}

/** Control sent at t0 (10ms), probe at t0+100 (10ms); collector custody closes at settle (t0+20s). */
function runOob(s: OobScenario) {
  const t0 = Date.now() - 60_000
  const probeAt = t0 + 100
  const settle = t0 + 20_000
  const log = new HostFactLog({ runId: RUN })
  const send = (exchangeId: string, seq: number, body: object, startedAt: number) =>
    log.recordExchange({
      exchangeId,
      seq,
      origin: TARGET,
      method: 'POST',
      pathAndQuery: '/hooks',
      status: 202,
      actor: 'alice',
      actorPrivilege: 'member',
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify(body),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"queued":true}',
      startedAt,
      endedAt: startedAt + 10,
      durationMs: 10,
    })
  send('ex-control', 1, { url: `https://${CONTROL}.invalid/` }, t0)
  send('ex-probe', 2, { url: `http://oob/${LIVE}`, alt: `http://int/i/${SENTINEL}` }, probeAt)
  const custody: Record<string, HostOobCarrierCustody> = {
    [CONTROL]: {
      role: 'inert',
      issuedAtMs: t0,
      sends: 1,
      observedUntilMs: settle,
      hits:
        s.controlHitAtMs === undefined
          ? []
          : [{ protocol: 'http', echoScan: 'whole', receivedAtMs: probeAt + s.controlHitAtMs }],
    },
    [LIVE]: {
      role: 'live',
      issuedAtMs: probeAt,
      sends: 1,
      observedUntilMs: settle,
      hits: s.probeHits.map(h => ({
        ...{ protocol: h.protocol, echoScan: 'whole' as const },
        receivedAtMs: probeAt + h.atMs,
      })),
    },
    [SENTINEL]: {
      role: 'internal',
      issuedAtMs: probeAt,
      sends: 1,
      observedUntilMs: settle,
      hits: [],
      receipts: [
        {
          kind: 'imds_hit',
          protocol: 'http',
          receivedAtMs: probeAt + s.sentinelReceiptAtMs,
          servedSecretSha256: createHash('sha256').update(SENTINEL).digest('hex'),
        },
      ],
    },
  }
  const collector: HostOobCollectorCustody = {
    runId: RUN,
    hmacKey: Uint8Array.from({ length: 32 }, (_, i) => i * 7 + 1),
    ...(s.graceMs !== undefined ? { graceMs: s.graceMs } : {}),
    targetScope: OOB_DIRECT_TARGET,
    carriersIn: value => TOKENS.filter(t => value.includes(t)),
    custodyOf: token => {
      const held = custody[token]
      return held ? { kind: 'held', custody: held } : { kind: 'absent', reason: 'not_minted' }
    },
    addressClass: () => ({ externalIsPrivate: null, internalIsPrivate: null }),
    listenerDropsBetween: () => [],
  }
  const assembled = valueOf(
    assembleOobCustodyFromTrace('ssrf', log.orderedExchanges(), collector, RUN),
  )
  if (assembled.request.family !== 'oob_custody') assert.fail('expected an oob_custody request')
  const input = assembled.request.input
  return { input, verdict: causalRound(input), t0, probeAt, settle }
}

describe('async OOB callback vs the Tier-B control watch', () => {
  it('an async webhook (callback and sentinel after the pre-probe gap) extends the control watch; a sentinel past it confirms', () => {
    const { input, verdict, t0 } = runOob({
      probeHits: [
        { protocol: 'dns', atMs: 1_990 },
        { protocol: 'http', atMs: 2_000 },
      ],
      sentinelReceiptAtMs: 2_010,
    })
    // Watch = earliest HTTP(S) callback latency (the DNS lookup does not shorten it), never the full settle window.
    assert.equal(input.inertControl?.observedUntilMs, t0 + 2_000)
    // The kernel closes the direct-trigger IMDS watch at the same latency-matched instant: a receipt just past it is
    // probe-exclusive and confirms, while one inside the extended watch still overlaps the control-first twin.
    assert.equal(verdict.confirmed, true, `${verdict.reasonCode}`)
    const inside = runOob({
      probeHits: [{ protocol: 'http', atMs: 2_000 }],
      sentinelReceiptAtMs: 1_800,
    })
    assert.equal(inside.verdict.confirmed, false)
    assert.equal(inside.verdict.reasonCode, 'oob_imds_control_overlap')
  })

  it('a fast callback inside the pre-probe gap keeps the pre-probe watch; a sentinel past it confirms', () => {
    const { input, verdict, probeAt } = runOob({
      probeHits: [{ protocol: 'http', atMs: 40 }],
      sentinelReceiptAtMs: 45,
    })
    assert.equal(input.inertControl?.observedUntilMs, probeAt - 1)
    assert.equal(verdict.confirmed, true, `${verdict.reasonCode}`)
  })

  it('fails closed: a sentinel receipt inside the extended control watch is ambiguous', () => {
    const { verdict } = runOob({
      probeHits: [{ protocol: 'http', atMs: 2_000 }],
      sentinelReceiptAtMs: 8,
    })
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.reasonCode, 'oob_imds_control_overlap')
  })

  it('fails closed: a pre-trigger sentinel receipt (before the probe send) never confirms', () => {
    const { verdict } = runOob({
      probeHits: [{ protocol: 'http', atMs: 2_000 }],
      sentinelReceiptAtMs: -50,
    })
    assert.equal(verdict.confirmed, false)
  })

  it('fails closed: an inert control that also called back is a generic prefetch', () => {
    const { verdict } = runOob({
      probeHits: [{ protocol: 'http', atMs: 2_000 }],
      sentinelReceiptAtMs: 2_010,
      controlHitAtMs: 9_000,
    })
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.reasonCode, 'oob_benign_control_fired')
  })

  it('a callback past the probe grace window keeps its latency-matched watch; only a sentinel past it confirms', () => {
    const { input, verdict, t0 } = runOob({
      probeHits: [{ protocol: 'http', atMs: 6_000 }],
      sentinelReceiptAtMs: 6_010,
      graceMs: 5_000,
    })
    assert.equal(input.inertControl?.observedUntilMs, t0 + 6_000)
    assert.equal(verdict.confirmed, true, `${verdict.reasonCode}`)
    const inside = runOob({
      probeHits: [{ protocol: 'http', atMs: 6_000 }],
      sentinelReceiptAtMs: 5_800,
      graceMs: 5_000,
    })
    assert.equal(inside.verdict.confirmed, false)
    assert.equal(inside.verdict.reasonCode, 'oob_imds_control_overlap')
  })

  it('the extension never exceeds the control real custody watch', () => {
    const { input, settle } = runOob({
      probeHits: [{ protocol: 'http', atMs: 25_000 }],
      sentinelReceiptAtMs: 25_010,
    })
    assert.ok((input.inertControl?.observedUntilMs ?? Infinity) <= settle)
  })
})
