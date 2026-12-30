/**
 * `kovo.users.anon.newPage()` twice in one round (a `live_submit_nav` variant + control): each root page rides its OWN
 * fork of the round jar (`livePageJarOf`), so the two leases carry distinct `jarRef`s and isolated cookie jars and the
 * kernel's arm binding (`redirect-live-nav.ts` `liveArmBindingError`) holds. Real `RequestBroker` over an in-process
 * transport and the real round tap (`openPlaywrightRoundRecorder`); no Chromium, no network, well under 5s.
 *
 *  TP:          two anon pages -> distinct `jarRef`s; a `Set-Cookie` on page 1 never reaches page 2 or the round jar;
 *               the kernel arm binding passes.
 *  Clean twin:  ONE page (one `jarRef`) as both variant and control still rejects
 *               `redirect_browser_nav_witness_not_isolated_chromium` (0 FP).
 *  Parity:      a credentialed persona's page keeps riding the round jar itself; an anon page's own jar is released on
 *               the lease's teardown, a round jar never is.
 */
import { createSubresourcePinStore } from '../src/server/boundary/browser/passive-subresource-gate.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { NO_LIVE_LEASE } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  livePageJarOf,
  liveJarScopeOf,
} from '../src/server/boundary/browser/scoped-browser-live-page-jar.ts'
import { openIsolatedLivePage } from '../src/server/boundary/browser/scoped-browser-live-page.ts'
import { openLiveEntryCustody } from '../src/server/boundary/browser/scoped-browser-live-page-entry.ts'
import type { IsolatedBrowserHost } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type {
  LiveNavCustody,
  LivePageRequest,
  LiveRoundTap,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY, type WireTapBrokerScope } from '../src/server/boundary/browser/wire-tap.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type {
  BrokerHttpRequest,
  Grant,
  PublicAddress,
} from '../src/server/boundary/transport/broker.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/index.ts'
import { liveArmBindingError } from '../src/server/kernel/support/redirect-live-nav.ts'
import type { WitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { barrierQuiescePort, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'

const ORIGIN = 'https://app.anon-jar.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'run-anon-newpage-jar'
const ASSIGNMENT = 'a1'

/** `/set/<name>/<value>` answers `Set-Cookie: <name>=<value>`; every hop records the `Cookie` it presented. */
function harness() {
  const wire: string[] = []
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { headers?: Record<string, string> },
  ) => {
    const cookie =
      Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
    wire.push(cookie)
    const [, verb, name, value] = url.pathname.split('/')
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (verb === 'set' && name && value) headers['set-cookie'] = `${name}=${value}; Path=/; Secure`
    return { status: 200, headers, body: '{"ok":true}' }
  }
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 1000,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: transport as never,
  })
  /** One anonymous hop on a page's broker scope, returning the `Cookie` header it presented. */
  const send = async (path: string, scope: WireTapBrokerScope): Promise<string> => {
    const { runId, assignmentId, session, sessionGroupRole, forkFromRound } = scope
    const req: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: path,
      ...(runId !== undefined ? { runId } : {}),
      ...(assignmentId !== undefined ? { assignmentId } : {}),
      ...(session !== undefined ? { session } : {}),
      ...(sessionGroupRole !== undefined ? { sessionGroupRole } : {}),
      ...(forkFromRound !== undefined ? { forkFromRound } : {}),
    }
    await broker.executeHttp(req, grant, AbortSignal.timeout(5_000))
    return wire.at(-1) ?? ''
  }
  return { broker, send, close: () => broker.closeTransport() }
}

/** The real round tap of a structural proof round keyed under `ASSIGNMENT`. */
function roundTap(): LiveRoundTap {
  const core = testProveHostCore({
    runId: RUN,
    targetOrigin: ORIGIN,
    originQuiesce: barrierQuiescePort(
      new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun(RUN),
      ASSIGNMENT,
    ),
  })
  const state = { session: 'r1:3', exchanges: [], seq: 0 } as unknown as RoundState
  return openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
}

/** The lease custody `openIsolatedLivePage` stamps over the page jar's session handle. */
const custodyOf = (jarRef: string): LiveNavCustody =>
  openLiveEntryCustody(
    jarRef,
    { kind: 'navigate' },
    () => undefined,
    () => [],
    () => NO_LIVE_LEASE,
    () => false,
  ).custody

/** The kernel's arm binding over two lease custodies (bound to their own sealed variant / control entries). */
function armBinding(variant: LiveNavCustody, control: LiveNavCustody) {
  const exchange = (id: string) =>
    ({ hostWitness: createHostVerifiedExchangeWitness(id) }) as unknown as WitnessedWireExchange
  const arm = (c: LiveNavCustody, ref: string) => ({
    exchangeRef: ref,
    jarRef: c.jarRef,
    actions: [],
  })
  return liveArmBindingError(
    {
      hostWitness: createHostVerifiedExchangeWitness('live-submit-nav-w1', 'proof_receipt'),
      engine: 'chromium',
      variant: arm(variant, 'x-variant'),
      control: arm(control, 'x-control'),
    },
    exchange('x-variant'),
    exchange('x-control'),
  )
}

describe('anon.newPage(): an isolated fork of the round jar per page', () => {
  test('TP: two anon pages carry distinct jarRefs and isolated jars; the kernel arm binding holds', async () => {
    const h = harness()
    try {
      const tap = roundTap()
      const round = { jar: 'round', tap } as const
      // The round's own anonymous jar carries a cookie the anon `user.fetch` hops earned before the pages opened.
      const roundScope = liveJarScopeOf(RUN, tap, tap.scopeRef, CANONICAL_LOGIN)
      await h.send('/set/seed/r0', roundScope)
      const p1 = livePageJarOf(RUN, round, null, CANONICAL_LOGIN)
      const p2 = livePageJarOf(RUN, round, null, CANONICAL_LOGIN)
      assert.notEqual(p1.session, p2.session, 'each anon page mints its own jar handle')
      assert.notEqual(p1.session, tap.scopeRef)
      assert.equal(p1.owner, 'lease')
      assert.equal(p1.scope.forkFromRound, tap.scopeRef, 'the page jar forks the round jar')
      // Page 1 (the variant) earns a session cookie; page 2 (the control) never presents it.
      assert.match(
        await h.send('/set/sid/variant1', p1.scope),
        /seed=r0/,
        'a fork starts from the round jar',
      )
      assert.match(await h.send('/echo', p1.scope), /sid=variant1/)
      const p2Cookie = await h.send('/echo', p2.scope)
      assert.match(p2Cookie, /seed=r0/)
      assert.doesNotMatch(p2Cookie, /sid=variant1/, "page 1's Set-Cookie never reaches page 2")
      assert.doesNotMatch(await h.send('/echo', roundScope), /sid=variant1/, 'nor the round jar')
      assert.equal(armBinding(custodyOf(p1.session), custodyOf(p2.session)), null)
    } finally {
      h.close()
    }
  })

  test('clean twin: one page (one jarRef) as both variant and control still rejects (0 FP)', () => {
    const page = custodyOf(
      livePageJarOf(RUN, { jar: 'round', tap: roundTap() }, null, CANONICAL_LOGIN).session,
    )
    assert.equal(armBinding(page, page), 'redirect_browser_nav_witness_not_isolated_chromium')
    // Two credentialed pages share the round jar: never reported isolated.
    const tap = roundTap()
    const o1 = livePageJarOf(RUN, { jar: 'round', tap }, 'owner', CANONICAL_LOGIN)
    const o2 = livePageJarOf(RUN, { jar: 'round', tap }, 'owner', CANONICAL_LOGIN)
    assert.equal(
      armBinding(custodyOf(o1.session), custodyOf(o2.session)),
      'redirect_browser_nav_witness_not_isolated_chromium',
    )
  })

  test("a credentialed page keeps riding the round jar itself (its logins are the round's)", () => {
    const tap = roundTap()
    const owner = livePageJarOf(RUN, { jar: 'round', tap }, 'owner', CANONICAL_LOGIN)
    assert.deepEqual(owner, {
      session: tap.scopeRef,
      scope: liveJarScopeOf(RUN, tap, tap.scopeRef, CANONICAL_LOGIN),
      owner: 'round',
    })
    assert.equal(owner.scope.forkFromRound, undefined)
  })

  test('an anon page releases its own jar on teardown; a credentialed round page never releases the round jar', async () => {
    for (const [persona, expected] of [
      [null, 1],
      ['owner', 0],
    ] as const) {
      const released: string[] = []
      const controller = new AbortController()
      const host = {
        broker: {
          getStorage: () => undefined,
          getRegisteredSecrets: () => [],
          resolveJarKey: () => ({ runId: RUN }),
          releaseRoundSessionJar: (_run: string, session: string) => void released.push(session),
        },
        options: {},
        helpers: { hasDestructiveInput: () => false },
        assetScopeFor: () => undefined,
        subresourcePins: createSubresourcePinStore(),
        createVisitLoopbackProxy: async () => {
          controller.abort(new Error('lease aborted'))
          return {
            proxyConfig: { server: 'http://127.0.0.1:9', username: 'u', password: 'p' },
            close: async () => undefined,
          }
        },
        newContext: async () => assert.fail('an aborted lease opens no context'),
      } as unknown as IsolatedBrowserHost
      const req: LivePageRequest = {
        persona,
        runId: RUN,
        universe: CANONICAL_LOGIN,
        quiesceOf: HOP_LEASE_ONLY,
        requestGuard: UNGUARDED_REQUESTS,
        dialogNonces: () => [],
        onExchange: null,
        scrub: text => text,
        entry: { kind: 'navigate' },
        jar: { jar: 'round', tap: roundTap() },
        ...PLAIN_LIVE_PAGE,
      }
      const grant = {
        canRead: (o: string) => o === ORIGIN,
        audit: () => undefined,
        scopePolicy: { mode: 'staging_isolated', targetOrigins: [ORIGIN], runId: RUN },
        secrets: [],
      } as unknown as Grant
      await assert.rejects(
        openIsolatedLivePage(host, req, grant, controller.signal),
        /lease aborted/,
      )
      assert.equal(released.length, expected, `persona ${persona}`)
      for (const s of released) assert.match(s, /^lp_[0-9a-f]{24}$/)
    }
  })
})
