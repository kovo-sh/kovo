/**
 * How the WireTap tells its site that a cross-origin page write got no answer (`WireTapDelivery`), and what the round
 * and its phase make of it. The real WireTap, broker, page pre-send point, round recorder and phase engine run; only the
 * target's wire is scripted. A write the app may have acted on, or that the host withheld for a reason of its own, fails
 * its phase; only one the app refused at its preflight, as it would in any browser, does not.
 */
import assert from 'node:assert/strict'
import { AsyncLocalStorage } from 'node:async_hooks'
import { describe, test } from 'node:test'
import { setImmediate as nextTurn } from 'node:timers/promises'
import { CredentialMarkers } from '../src/server/boundary/browser/browser-credentials-mode.ts'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { openLiveRoundHops } from '../src/server/boundary/browser/scoped-browser-live-page-hops.ts'
import { HOP_LEASE_ONLY, interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type { RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import {
  claimDiffProbeHop,
  type KovoDiffDeps,
} from '../src/server/verify/coding-prove/prove-diff.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import { runTestArms } from './helpers/diff-arms.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const APP = 'http://127.0.0.1:9'
const COLLECTOR = 'http://127.0.0.1:19'
const PERMITTED = {
  'access-control-allow-origin': APP,
  'access-control-allow-headers': 'content-type',
  'access-control-allow-credentials': 'true',
}

/** What the target's wire does with each method; a missing one must never be asked. */
type Wire = Partial<Record<'OPTIONS' | 'POST', (maxBodyBytes: number) => RawHttpResponse>>

const answer = (headers: Record<string, string>): RawHttpResponse => ({
  ...{ status: 204, headers, body: '', bodyBytes: 0 },
})
const breaks = (): never => {
  throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
}

/** The real broker, listing the method of every request a page hop hands it. */
class HandedBroker extends SealedRunBroker {
  readonly handed: string[] = []

  override executeHttp(
    ...args: Parameters<SealedRunBroker['executeHttp']>
  ): ReturnType<SealedRunBroker['executeHttp']> {
    this.handed.push(args[0].method)
    return super.executeHttp(...args)
  }
}

/**
 * One cross-origin JSON `POST` that a page opened in a `probe` phase sends, over `wire`. `endsBeforeSend`: the page ends
 * once the write passed its pre-send point.
 */
async function lostWrite(
  wire: Wire,
  cookies: 'known' | 'unknown' = 'known',
  page: 'stays' | 'endsBeforeSend' = 'stays',
) {
  const pageEnd = new AbortController()
  const asked: string[] = []
  const deliveries: string[] = []
  const broker = new HandedBroker({
    transport: async (_url, _addr, _signal, options) => {
      const method = options?.method === 'OPTIONS' ? 'OPTIONS' : 'POST'
      asked.push(method)
      const reply = wire[method]
      if (reply === undefined) throw new Error(`unexpected ${method}`)
      return reply(options?.maxBodyBytes ?? 0)
    },
  })
  const runId = 'run-wire-tap-delivery'
  const origins = [APP, COLLECTOR]
  const grant = makeLabGrant(APP, {
    tier: 3,
    canRead: o => origins.includes(o),
    scopePolicy: { mode: 'ephemeral_lab', targetOrigins: origins, runId },
    isStateChangeApproved: () => ({ kind: 'approved' }),
  })
  const core = testProveHostCore({ runId, targetOrigin: APP })
  const { state } = openRoundSandbox(
    ...([core, 7, 1, { args: {}, oracle: 'xss_stored' }, new Set<string>(), new Map()] as const),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const request = {
    url: () => `${COLLECTOR}/collect`,
    method: () => 'POST',
    headers: () => ({ origin: APP, 'content-type': 'application/json' }),
    postData: () => '{"event":"view"}',
    resourceType: () => 'fetch',
    isNavigationRequest: () => false,
    frame: () => ({ parentFrame: () => null }),
    redirectedFrom: () => null,
  }
  if (cookies === 'unknown') {
    const markers = new CredentialMarkers()
    const refusesCookies = { addCookies: async () => Promise.reject(new Error('refused')) }
    await markers.mark(refusesCookies, grant)
    markers.read(request, request.headers())
  }
  let claimedAfter: boolean | null = null
  const probe = async (): Promise<void> => {
    const hops = openLiveRoundHops({
      round: openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL),
      ...{ persona: null, inOpener: AsyncLocalStorage.snapshot(), intercepted: () => request },
    })
    await interceptBrowserRequest(
      {
        request: () => request,
        abort: async () => undefined,
        fulfill: async () => assert.fail('no write of this file is answered'),
      },
      { route: async () => undefined },
      { classify: classifyBrowserHttpRequest, resolvePersona: resolvePersonaForBrowserRequest },
      {
        ...{ broker, grant, tier: 3, allowLocalLab: true, assetScope: undefined, pageOrigin: APP },
        ...{ persona: undefined, brokerScope: { runId }, requestGuard: UNGUARDED_REQUESTS },
        quiesceOf: async origin => ({ ...(await HOP_LEASE_ONLY(origin)) }),
        beforeWireSend: async admitted => {
          await hops.beforeWireSend(admitted)
          if (page === 'endsBeforeSend') pageEnd.abort(new Error('page closed'))
        },
        ...{ secrets: [], timeoutMs: 5_000 },
        signal: AbortSignal.any([pageEnd.signal, AbortSignal.timeout(5_000)]),
        xhrBodyBudget: { chars: 0 },
        onDenied: () => undefined,
        onRecord: (_record, { url, hop, delivery }) => {
          deliveries.push(delivery.kind)
          if (delivery.kind !== 'answered') hops.noteUndelivered(url, hop, delivery)
        },
      },
    )
    claimedAfter = claimDiffProbeHop('POST')
  }
  const deps: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    bind: () => undefined,
    view: recorded => recorded.exchangeId,
    isOwnerCanary: () => false,
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => undefined,
    crossSite: { kind: 'none' },
  }
  const refusal = await runTestArms(deps, { probe }).then(
    () => 'none',
    (err: unknown) => String(err),
  )
  await nextTurn() // a hop that outlives its page has reached the broker by now
  return { asked, handed: broker.handed, deliveries, claimedAfter, refusal }
}

const LOST = /sent a POST page request that got no broker answer/
const WITHHELD = /opened a page whose request the host refused to send/

describe('a cross-origin page write without an answer', () => {
  test('refused at its preflight: never sent, claims nothing and is not held against the phase', async () => {
    const got = await lostWrite({ OPTIONS: () => answer({}) })
    assert.deepEqual(got.deliveries, ['preflight_refused'])
    assert.deepEqual(got.asked, ['OPTIONS'])
    assert.equal(got.claimedAfter, true, 'the next write is still the armed probe write')
    // The phase recorded no request at all, and is told that alone.
    assert.doesNotMatch(got.refusal, LOST)
    assert.doesNotMatch(got.refusal, WITHHELD)
  })

  test('permitted, then its connection breaks: the app may have acted on it', async () => {
    const got = await lostWrite({ OPTIONS: () => answer(PERMITTED), POST: breaks })
    assert.deepEqual(got.deliveries, ['broker_unanswered'])
    assert.deepEqual(got.asked, ['OPTIONS', 'POST'])
    assert.equal(got.claimedAfter, false, 'a permitted write is the armed one')
    assert.match(got.refusal, LOST)
  })

  test('permitted, then answered with a body too large for the page: the app acted on it', async () => {
    const got = await lostWrite({
      OPTIONS: () => answer(PERMITTED),
      POST: max => ({
        ...{ status: 200, headers: PERMITTED, body: 'x'.repeat(max) },
        ...{ bodyBytes: max + 1, bodyTruncated: true },
      }),
    })
    assert.deepEqual(got.deliveries, ['broker_unanswered'])
    assert.match(got.refusal, LOST)
  })

  test('its preflight connection breaks: withheld, never read as a refusal by the app', async () => {
    const got = await lostWrite({ OPTIONS: breaks })
    assert.deepEqual(got.deliveries, ['host_refused'])
    assert.deepEqual(got.asked, ['OPTIONS'])
    assert.match(got.refusal, WITHHELD)
  })

  test('its cookies are unknown: withheld before anything is asked', async () => {
    const got = await lostWrite({}, 'unknown')
    assert.deepEqual(got.deliveries, ['host_refused'])
    assert.deepEqual(got.asked, [])
    assert.match(got.refusal, WITHHELD)
  })

  test('permitted, but its page ended before the send: it never leaves', async () => {
    const got = await lostWrite({ OPTIONS: () => answer(PERMITTED) }, 'known', 'endsBeforeSend')
    assert.deepEqual(got.deliveries, ['host_refused'])
    // The broker would cancel it too, so the wire alone does not show that the tap withheld it.
    assert.deepEqual(got.handed, ['OPTIONS'])
    assert.deepEqual(got.asked, ['OPTIONS'])
    assert.match(got.refusal, WITHHELD)
  })
})
