/**
 * Type-safety Wave A4 (rung 1, < 5s, loopback only, no mocked Kovo seam): the OOB, anti-abuse, prior-run and signed-URL
 * producers name each custody failure on its own arm, so a failed send, an unrecorded plane or an unread response level
 * never reads as "nothing there", and every prior-run entry states its host order and wire-auth custody.
 */
import assert from 'node:assert/strict'
import { err, ok } from '../src/server/core/fx/result.ts'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import { freezeObservedAuthCustodyFacts } from '../src/server/core/http/auth-custody-facts.ts'
import { type HostExchangeFact, HostFactLog } from '../src/server/host-fact-log.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import '../src/server/storage/oob-relay.ts'
import {
  bindBrokerOobCustody,
  mintRoundOobCanary,
} from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { oobRoundDrainReject } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  egressArmToken,
  OOB_DIRECT_TARGET,
} from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  readbackArmIds,
  type ReadbackReplay,
  sendReadbackBracket,
} from '../src/server/verify/coding-prove/prove-anti-abuse-readback-control.ts'
import { toTenancyExchange } from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  matchedFact,
  proveOriginQuiesceWindow,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { noAnswer } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  createSignedUrlHandlerRepo,
  SIGNED_URL_HANDLER_REF,
} from './helpers/signed-url-handler-repo.ts'
import { failureOf, valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const RUN = 'tsaf-wa4'
const broker = new CanaryBroker()
const disposers: (() => unknown)[] = []
before(async () => {
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})
after(async () => {
  for (const dispose of disposers.reverse()) await dispose()
  await broker.stopListener()
  broker.closeOob()
})

function hop(exchangeId: string, over: Partial<RecordedProveExchange> = {}): RecordedProveExchange {
  return {
    exchangeId,
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/me',
    pathAndQuery: '/api/me',
    query: {},
    rawRequestUrl: `${ORIGIN}/api/me`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'member',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: null,
    usedHandles: [],
    ...over,
  }
}

describe('OOB carrier custody', () => {
  const port = bindBrokerOobCustody(broker, RUN, ORIGIN, OOB_DIRECT_TARGET)
  assert.ok(port.kind === 'bound')
  const factOf = (id: string, url: string): Readonly<HostExchangeFact> =>
    new HostFactLog({ runId: RUN }).recordExchange({
      exchangeId: id,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/preview',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url }),
      startedAt: Date.now(),
      durationMs: 1,
    })

  it('a held carrier, an unsent mint, a foreign token and an unrecorded plane are four different reads', () => {
    const live = valueOf(port.mintOobCallback('live', SECRET_READBACK_REPLY))
    const unsent = valueOf(port.mintOobCallback('live', SECRET_READBACK_REPLY))
    const fact = factOf('ex-live', live.value)
    const tokens = [live.token, unsent.token]
    const snapshot = port.snapshot(tokens, [fact])
    const held = snapshot.custodyOf(live.token)
    assert.ok(held.kind === 'held')
    assert.equal(held.custody.sends, 1)
    assert.deepEqual(snapshot.custodyOf(unsent.token), { kind: 'absent', reason: 'never_sent' })
    assert.deepEqual(snapshot.custodyOf('foreign'), { kind: 'absent', reason: 'not_minted' })
    const blind = { ...fact, requestHeaders: null }
    assert.deepEqual(port.snapshot(tokens, [blind]).custodyOf(live.token), {
      kind: 'absent',
      reason: 'request_plane_unrecorded',
    })
    const [code, hint] = oobRoundDrainReject({
      kind: 'custody_missing',
      reason: 'request_plane_unrecorded',
    })
    assert.equal(code, 'oob_probe_custody_missing')
    assert.match(hint, /request_plane_unrecorded/)
  })

  it('an egress arm token read never folds an unrecorded plane into "no token"', () => {
    const [a, b] = ['tok-a', 'tok-b']
    const fact = factOf('ex-arm', `http://sink.test/${a}/${b}`)
    assert.deepEqual(egressArmToken(fact, [a]), { kind: 'token', token: a })
    assert.deepEqual(egressArmToken(fact, [a, b]), { kind: 'several_tokens', count: 2 })
    assert.deepEqual(egressArmToken(fact, ['tok-c']), { kind: 'no_token' })
    assert.deepEqual(egressArmToken(undefined, [a]), { kind: 'exchange_unrecorded' })
    assert.deepEqual(egressArmToken({ ...fact, requestHeaders: null }, [a]), {
      kind: 'request_plane_unrecorded',
    })
  })

  it('a host with no broker says why its mint is unbacked', () => {
    assert.equal(valueOf(mintRoundOobCanary(port, 'live', SECRET_READBACK_REPLY)).carrier, 'live')
    assert.deepEqual(
      failureOf(
        mintRoundOobCanary(
          { kind: 'unavailable', reason: 'no broker' },
          'live',
          SECRET_READBACK_REPLY,
        ),
      ),
      { kind: 'unbacked', reason: 'no broker' },
    )
  })
})

describe('anti-abuse readback bracket', () => {
  const custody = freezeObservedAuthCustodyFacts({
    verifiedLoginTargets: [],
    attestedPrincipalValues: [],
    authLifecycleNamespaces: ['header:authorization'],
    idpOrigins: [],
    publicRoutes: [],
  })
  const headers = { authorization: 'Bearer abc123def456' }
  const readback = hop('rb', { requestHeaders: headers, rawRequestHeaders: headers })

  it('sends the control, then the liveness replay, and names both exchanges', async () => {
    const swaps: number[] = []
    const out = await sendReadbackBracket(
      readback,
      custody,
      async (_src, s) => ok(hop(`arm-${swaps.push(s.length)}`)),
      undefined,
    )
    assert.deepEqual(swaps, [1, 0])
    assert.deepEqual(out, {
      negativeControl: { kind: 'sent', exchangeId: 'arm-1' },
      livenessReplay: { kind: 'sent', exchangeId: 'arm-2' },
    })
  })

  it('a failed send, a host error and an unswappable readback stay apart, and none yields an exchange id', async () => {
    const failing = (replay: ReadbackReplay) =>
      sendReadbackBracket(readback, custody, replay, undefined)
    const transport = await failing(async () => err(noAnswer('reset', 'ECONNRESET')))
    assert.deepEqual(transport, {
      negativeControl: { kind: 'send_failed', cause: 'transport' },
      livenessReplay: { kind: 'unsent', reason: 'negative_control_failed' },
    })
    const host = await failing(() => Promise.reject(new Error('swap refused')))
    assert.deepEqual(host.negativeControl, { kind: 'send_failed', cause: 'error' })
    const bare = await sendReadbackBracket(
      hop('rb-bare'),
      custody,
      () => assert.fail('nothing to send'),
      undefined,
    )
    assert.deepEqual(bare.negativeControl, { kind: 'unsent', reason: 'no_credential_token' })
    for (const arm of [transport.negativeControl, transport.livenessReplay, bare.negativeControl])
      assert.deepEqual(readbackArmIds(arm), [])
  })
})

describe('prior-run and exchange views', () => {
  const log = new HostFactLog({ runId: RUN })
  const land = (exchangeId: string) => {
    const d = originDispatchLedgerOf(log).dispatch(ORIGIN, 'GET', { kind: 'canonical' })
    d.admitted()
    d.recorded(
      log.recordExchange({
        exchangeId,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/me',
        status: 200,
        actor: 'member',
      }),
    )
    d.settle()
  }
  land('prior')
  land('round')
  const evidence = { kind: 'recorded', factLog: log, recordedIds: new Set<string>() } as const

  it('a prior-run grant seals as stamped and names why its wire-auth custody is unprojected', () => {
    const { priorRunGrants } = provePriorRunGrantsWithCustody(evidence, [{ exchangeId: 'round' }], {
      personaInfoOf: () => ({ tenant: 't1', role: 'member' }),
      credentialFingerprintOf: p => `fp-${p}`,
    })
    const [grant, ...others] = priorRunGrants
    assert.ok(grant && others.length === 0)
    assert.equal(grant.exchangeId, 'prior')
    assert.deepEqual(grant.wireAuthCustody, { kind: 'unprojected', reason: 'broker_unprojected' })
    const { exchangeId, method, sentOrder, doneOrder, wireAuthCustody } = grant
    const stampOf = (order: { sentOrder: number | null; doneOrder: number | null }) =>
      buildEvidenceFactGraph({
        exchanges: [{ exchangeId, seq: 1, method, wireAuthCustody, ...order }],
      }).exchanges[0]?.hostOrderStamp
    assert.equal(stampOf({ sentOrder, doneOrder }), 'stamped')
    assert.equal(stampOf({ sentOrder: null, doneOrder: null }), 'unstamped')
    assert.equal(stampOf({ sentOrder, doneOrder: null }), 'malformed')
  })

  it('a forged round id is a named mismatch, not an unrecorded one, and bounds no quiesce window', () => {
    assert.equal(matchedFact(log, hop('round')).kind, 'matched')
    assert.deepEqual(matchedFact(log, hop('nowhere')), { kind: 'unrecorded' })
    const forged = hop('round', { path: '/api/other' })
    assert.deepEqual(matchedFact(log, forged), { kind: 'mismatched', field: 'path' })
    const window = proveOriginQuiesceWindow(
      evidence,
      [forged],
      { judged: [forged], verdictControls: [] },
      {
        inScopeOrigins: new Set([ORIGIN]),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: () => ({ kind: 'hop_lease' }),
      },
    )
    assert.ok(window.kind === 'run_window')
    assert.equal(window.proof.kind, 'unquiesced')
  })

  it('the tenancy view keeps the broker binary custody, cut flag included', () => {
    const binaryCustody = { bodyBase64: 'UEsDBA==', truncated: true }
    const view = toTenancyExchange(hop('zip', { binaryCustody }), { kind: 'unattested' })
    assert.deepEqual(view.responseBinary, binaryCustody)
    assert.equal('responseBinary' in toTenancyExchange(hop('text'), { kind: 'unattested' }), false)
  })
})

describe('signed-URL mint', () => {
  it('a response with no URL and one with a deeply nested non-storage URL reject with different reasons', async () => {
    const deep = { a: { b: { c: { d: { e: { f: { g: 'https://bucket.test/k' } } } } } } }
    const server = createServer((req, res) => {
      req.resume()
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(req.url === '/deep' ? deep : { ok: true }))
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const repo = createSignedUrlHandlerRepo('uploads-bucket')
    const rt = await createSeamScanRuntime({
      target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
      repoDir: repo.repoDir,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer m-5550001' } },
      },
    })
    disposers.push(
      repo.dispose,
      () => {
        server.closeAllConnections()
        server.close()
      },
      () => rt.dispose(),
    )
    for (const [path, reason] of [
      ['/deep', /minted_url_absent: none of the response's 1 https URLs is a cloud-storage URL/],
      ['/none', /minted_url_absent\)/],
    ] as const) {
      const out = await rt.kernel.runProofScript({
        oracle: 'signed_url_upload_policy',
        script: `await kovo.probe(() => kovo.user('member').fetch('${path}', { method: 'POST', json: {} }))`,
        args: { handler: SIGNED_URL_HANDLER_REF, mintedMethod: 'PUT' },
      })
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'signed_url_policy_malformed_input')
      assert.match(out.hint ?? '', reason)
    }
  })
})
