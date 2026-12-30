/**
 * W2-05: an armed-nonce call the host could not attest is its own fact (`armedNonceRefused`), never a foreign nonce, and
 * `settle` says whether every call was judged. The Mode-2 message delivery reads both: a twin on which the armed nonce
 * ran unattested, or whose calls were never judged, is no clean twin. The real attestor runs here over the canonical CDP
 * port fake; only the cross-site page sessions and their message logs are scripted.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { crossSiteHostNow } from '../src/server/boundary/browser/browser-witness-wire-ledger.ts'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-origin-server.ts'
import { createHostExecutionAttestor } from '../src/server/boundary/browser/scoped-browser-attestor.ts'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { NO_PRIOR_NONCES } from '../src/server/boundary/browser/scoped-browser-nonce-ledger.ts'
import type { AttestedCalls } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { buildCrossSiteMessageDelivery } from '../src/server/verify/coding-prove/prove-browser-exec-message-delivery.ts'
import { inertMintOf } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import type { BrowserExecCausalPort } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import {
  recordCrossSitePage,
  type CrossSitePageRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { attestorHelper, leasePage } from './helpers/live-witness-round.ts'
import { FakeCdpBrowserPage } from './helpers/scoped-browser-port-fake.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'

const NONCE = 'kovo-nonce-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const INERT = inertMintOf(NONCE)
const ORIGIN = 'http://kovo-xs-0a1b2c3d.invalid'
const TWIN_ORIGIN = 'http://kovo-xs-9f8e7d6c.invalid'
const TARGET = 'https://app.example.test'
const EMBED = `${TARGET}/embed`
const FRAME = 'F-1'
const NEVER = new AbortController().signal

const callOf = (nonce: string) => `__kovoAttestExecution(${JSON.stringify(nonce)})`

/** The real attestor on an embedder page framing the target; `page.execute(nonce)` is the frame calling the binding. */
async function armedPage(origin: string) {
  const fake = new FakeCdpBrowserPage({ url: `${origin}/`, securityOrigin: origin })
  fake.addFrame({ id: FRAME, parentId: 'main', url: EMBED, securityOrigin: TARGET })
  const attestor = createHostExecutionAttestor({
    nonce: NONCE,
    expectedOrigin: TARGET,
    priorNonces: NO_PRIOR_NONCES,
    now: crossSiteHostNow,
  })
  assert.deepEqual(await attestor.attachToPage(fake.page()), { kind: 'attached' })
  return { fake, attestor, execute: (nonce: string) => void fake.run(FRAME, callOf(nonce)) }
}
type ArmedPage = Awaited<ReturnType<typeof armedPage>>

/** Each way the exact armed nonce executes without attesting. */
const REFUSALS: Readonly<Record<string, (p: ArmedPage) => void>> = {
  context_unbound: ({ fake }) => {
    const late = fake.run(FRAME, `() => ${callOf(NONCE)}`) as () => void
    fake.detach(FRAME)
    late()
  },
  ancestry_unreadable: ({ fake, execute }) => {
    const release = fake.holdFrameTree()
    execute(NONCE)
    fake.detach(FRAME)
    release()
  },
  origin_not_admitted: ({ fake }) => void fake.run('main', callOf(NONCE)),
}

const settledCounts = (calls: AttestedCalls) =>
  calls.kind === 'settled'
    ? { callbacks: calls.callbacks.length, refused: calls.armedNonceRefused }
    : calls.kind

describe('attestor: armed-nonce refusals and settle', () => {
  for (const [why, refuse] of Object.entries(REFUSALS)) {
    test(`${why}: the armed nonce ran unattested, and is counted as refused`, async t => {
      const warned = t.mock.method(console, 'warn', () => undefined)
      const page = await armedPage(ORIGIN)
      refuse(page)
      assert.deepEqual(settledCounts(await page.attestor.settle(NEVER)), {
        callbacks: 0,
        refused: 1,
      })
      const snap = page.attestor.snapshot()
      assert.deepEqual(
        [snap.armedNonceRefused, snap.rejectedAttempts, snap.verified],
        [1, 1, false],
      )
      const lines = warned.mock.calls.map(c => String(c.arguments[0]))
      assert.deepEqual(lines, [`C-8 armed-nonce call refused: ${why}`])
    })
  }

  test('a foreign nonce is rejected but never counted as an armed refusal', async () => {
    const page = await armedPage(ORIGIN)
    page.execute(INERT)
    assert.deepEqual(settledCounts(await page.attestor.settle(NEVER)), { callbacks: 0, refused: 0 })
    assert.equal(page.attestor.snapshot().rejectedAttempts, 1)
  })

  test('settle awaits an in-flight frame read, then lists the accepted call', async () => {
    const page = await armedPage(ORIGIN)
    const release = page.fake.holdFrameTree()
    page.execute(NONCE)
    const settling = page.attestor.settle(NEVER)
    setImmediate(release)
    assert.deepEqual(settledCounts(await settling), { callbacks: 1, refused: 0 })
  })

  test('settle aborted before the read answers is unsettled, never an empty settled list', async () => {
    const page = await armedPage(ORIGIN)
    page.fake.holdFrameTree()
    page.execute(NONCE)
    const calls = await page.attestor.settle(AbortSignal.timeout(20))
    assert.deepEqual(calls, { kind: 'unsettled', pendingReads: 1, callbacks: [] })
  })
})

const documentLoad = (url: string, frameId: string, at: number) => ({
  redirectFollowUp: false,
  exchange: {
    ...{ sealed: true, frameId, resourceType: 'document', method: 'GET', url, status: 200 },
    requestHeaders: { kind: 'lossless', lines: [] },
    requestEntity: { kind: 'lossless', mediaType: '', text: '' },
    responseHeaders: { kind: 'lossless', lines: [] },
    responseEntity: { kind: 'lossless', mediaType: 'text/html', text: '' },
    hostSpan: { sent: at, done: at },
  },
})

/** One cross-site page session over `page`'s real attestor whose target frame received `data`. */
function sessionOver(page: ArmedPage, origin: string, data: string, run: () => void) {
  const at = crossSiteHostNow()
  const message = {
    ...{ isTrusted: true, origin, frameUrl: EMBED, dataType: 'string', receivedAt: at },
    data: { kind: 'text', text: data },
    target: 'page',
    receiver: { frameId: FRAME, securityOrigin: TARGET, selfOrigin: TARGET, windowName: '' },
  }
  return {
    browserContextId: `ctx-${origin}`,
    attestation: { kind: 'armed', attestor: page.attestor },
    page: { goto: async () => run() },
    drain: async () => ({ kind: 'settled' }),
    close: async () => undefined,
    wireLog: losslessWire([documentLoad(`${origin}/`, 'F-0', at), documentLoad(EMBED, FRAME, at)]),
    witnesses: rootWitness({
      omitted: () => 0,
      messageLog: () => ({ kind: 'complete', messages: [message] }),
    }),
  } as unknown as CrossSiteOriginPageSession
}

/** The delivery of a round whose probe page ran `onProbe` and whose replay twin runs `onTwin`. */
async function deliveryOf(
  onProbe: (p: ArmedPage) => void,
  onTwin: (p: ArmedPage) => void,
  signal: AbortSignal = NEVER,
) {
  const [probe, twin] = [await armedPage(ORIGIN), await armedPage(TWIN_ORIGIN)]
  const session = sessionOver(probe, ORIGIN, NONCE, () => undefined)
  onProbe(probe)
  const replayPort = {
    origin: TWIN_ORIGIN,
    setRoutes: () => undefined,
    newPage: async () => sessionOver(twin, TWIN_ORIGIN, INERT, () => onTwin(twin)),
  }
  const state = {
    ...{ browserExecNonces: [{ nonce: NONCE }], signal, deferred: [] },
  } as unknown as RoundState
  recordCrossSitePage(state, {
    ...{ origin: ORIGIN, targetOrigin: TARGET, session },
    twinReplay: {
      routes: new Map(),
      replay: (_: AbortSignal, run: (r: typeof replayPort) => unknown) => run(replayPort),
    },
  } as unknown as CrossSitePageRecord)
  const causal = { ledgerOf: () => [] } as unknown as BrowserExecCausalPort
  return buildCrossSiteMessageDelivery(state, causal)
}

const executes = (p: ArmedPage) => p.execute(NONCE)
const inert = (p: ArmedPage) => p.execute(INERT)
/** The armed nonce runs while the host's frame read stays unanswered until `release` (or for good). */
const executesSlowly = (p: ArmedPage) => {
  const release = p.fake.holdFrameTree()
  p.execute(NONCE)
  setTimeout(release, 5)
}
const executesUnread = (p: ArmedPage) => {
  p.fake.holdFrameTree()
  p.execute(NONCE)
}
const LOSSY = { kind: 'unarmed', reason: 'browser_exec_message_ledger_lossy' }
const UNRUN = { kind: 'unarmed', reason: 'browser_exec_message_twin_unrun' }

describe('Mode-2 message delivery over settled calls', () => {
  test('a twin that only presented the inert token arms the kernel request', async () => {
    const built = await deliveryOf(executes, inert)
    assert.ok(built.kind === 'armed')
    assert.equal(built.request.sinkCustody.probe.witnesses.length, 1)
    assert.equal(built.request.sinkCustody.twin.witnesses.length, 0)
  })

  test('a probe call whose frame read is still in flight is not missed', async () => {
    assert.equal((await deliveryOf(executesSlowly, inert)).kind, 'armed')
  })

  for (const [why, refuse] of Object.entries(REFUSALS))
    test(`a twin whose armed nonce ran unattested (${why}) is no clean twin`, async t => {
      t.mock.method(console, 'warn', () => undefined)
      assert.deepEqual(await deliveryOf(executes, refuse), LOSSY)
    })

  test('a twin call still in flight reaches the kernel as a twin execution, never as silence', async () => {
    const built = await deliveryOf(executes, executesSlowly)
    assert.ok(built.kind === 'armed')
    assert.equal(built.request.sinkCustody.twin.witnesses.length, 1)
  })

  test('calls never judged fail closed on either page', async t => {
    t.mock.method(process, 'emitWarning', () => undefined)
    assert.deepEqual(await deliveryOf(executes, executesUnread, AbortSignal.timeout(100)), UNRUN)
    assert.deepEqual(await deliveryOf(executesUnread, inert, AbortSignal.timeout(20)), LOSSY)
  })

  test('a settled round nobody executed in stays with the navigation paths', async () => {
    assert.deepEqual(await deliveryOf(inert, inert), { kind: 'none' })
  })
})

describe('live lease seal over settled calls', () => {
  async function sealed(settle?: () => Promise<AttestedCalls>) {
    const { helpers, execute } = attestorHelper(1)
    const lease = new LiveExecAttestation({
      nonces: () => [NONCE],
      helpers: {
        createHostExecutionAttestor: o => {
          const attestor = helpers.createHostExecutionAttestor(o)
          return settle === undefined ? attestor : { ...attestor, settle }
        },
      },
      scrub: text => text,
      signal: NEVER,
      sealDeadlineMs: 1_000,
    })
    await lease.attach(leasePage().page)
    execute()
    const witness = lease.witness()
    assert.ok(witness.kind === 'armed')
    return witness.seal()
  }

  test('a settled lease names its execution', async () => {
    assert.equal((await sealed()).execution?.window.target, 'root')
  })

  test('an unsettled lease names no execution, though a verified callback was counted', async t => {
    t.mock.method(console, 'warn', () => undefined)
    const snap = await sealed(async () => ({ kind: 'unsettled', pendingReads: 1, callbacks: [] }))
    assert.equal(snap.attestation.callbackCount, 1)
    assert.equal(snap.execution, null)
  })
})
