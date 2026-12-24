/**
 * Live Playwright browser-execution witness (`scoped-browser-live-attest.ts` -> `prove-browser-exec-live-witness.ts`
 * -> `settleBrowserExecRoundWithRenderSweep` -> the untouched `browser_exec` kernel).
 *
 * Hermetic (<1s): a `user.newPage()` lease bound at its first `goto` supplies the round's probe when the script
 * recorded no manual `kovo.browser` probe.
 *   - genuine cross-principal stored execution (writer alice plants, viewer bob's clean page executes, host pre-write
 *     twin silent) CONFIRMS;
 *   - same-principal execution (the writer's own page) is REJECTED by the kernel's stored separation;
 *   - script-surface self-taint (`page.route`, a nonce-carrying URL fragment, a nonce typed via `dialog.accept`) is
 *     REJECTED before the kernel (`browser_exec_live_witness_self_tainted`);
 *   - a custody no lease armed reads `unarmed` (no witness, the round settles as before).
 * Real Chromium (skipped without a Playwright Chromium): the lease auto-arms the host C-8 binding with no script
 * option, a stored inline payload attests on a clean URL, a fragment-delivered DOM payload and a `page.route` lease are
 * tainted, the live surface exposes no `addInitScript`, and a lease opened before any mint stays unarmed.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
  type PlaywrightLivePage,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { BrowserExecutionAttestation } from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import {
  LiveExecAttestation,
  liveExecWitnessOf,
} from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import type { ShortAliasHostExecutionAttestor } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type { LiveNavCustody } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import { withLiveWitnessEntry } from '../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import type { RenderSweepBrowserPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'

const RUN_ID = 'run-live-witness'
const ORIGIN = 'http://127.0.0.1:9'
const FEED = `${ORIGIN}/feed`

function newState(): RoundState {
  return {
    round: 1,
    explore: false,
    oracle: new HostMintedOracle(),
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges: [],
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: new AbortController().signal,
    clock: new ProveRoundClock(liveHostRuntime),
    notes: new Map(),
    console: new ProveConsoleBuffer(t => t),
    session: 'r1:1',
    personaSessionOf: () => 'r1:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

function recorded(
  state: RoundState,
  persona: string,
  method: string,
  path: string,
  status: number,
  usedHandles: string[] = [],
  credentialFingerprint: string | null = `fp-${persona}`,
): RecordedProveExchange {
  // A write's wire body carries the host-substituted plaintext of every handle it used; its served answer is JSON.
  const write = method !== 'GET'
  const body = write
    ? JSON.stringify({ text: usedHandles.map(h => state.mints.get(h)?.plaintext ?? h).join(' ') })
    : undefined
  const ex: RecordedProveExchange = {
    exchangeId: `ex-${state.exchanges.length + 1}`,
    seq: ++state.seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: body,
    requestHeaders: write ? { 'content-type': 'application/json' } : {},
    requestBody: body,
    requestJson: undefined,
    status,
    responseHeaders: write ? { 'content-type': 'application/json' } : {},
    responseBody: write ? '{"id":1}' : '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint,
    usedHandles,
  }
  state.exchanges.push(ex)
  return ex
}

/** Host credential identity of the hermetic personas (one fingerprint per label unless a test aliases one). */
type CredentialOf = (persona: string) => string | null
const ownCredential: CredentialOf = p => `fp-${p}`

/**
 * A sweep port whose visits render the pre-write page; `twinCalls` = verified callbacks each render reports (`0` = the
 * host's silent clean twin, `> 0` = a twin the payload already fired in BEFORE the write).
 */
function silentSweep(
  credentialOf: CredentialOf = ownCredential,
  twinCalls = 0,
  personas: readonly string[] = ['alice', 'bob'],
): { sweep: BrowserExecRenderSweep; visits: string[] } {
  const visits: string[] = []
  const port: RenderSweepBrowserPort = {
    visit: async req => {
      visits.push(req.url)
      const now = Date.now()
      const fired = Array.from({ length: twinCalls }, () => ({
        frameUrl: req.url,
        runtimeOrigin: ORIGIN,
        attestedAtMs: now,
        channel: 'isolated_binding' as const,
      }))
      return {
        kind: 'loaded',
        hydration: QUIESCED_HYDRATION,
        documentLoad: { finalUrl: req.url, status: 200 },
        startedAtMs: now,
        endedAtMs: now,
        wire: [],
        finalUrl: req.url,
        attestation: {
          hydration: QUIESCED_HYDRATION,
          renderedMarkupCarriesNonce: twinCalls > 0,
          callback:
            twinCalls > 0 ? { frameOrigin: ORIGIN, attestedAtMs: now, frameUrl: req.url } : null,
          callbackCount: twinCalls,
          callbacks: fired,
          documentLoad: sealedLoad(req.url, `doc-sweep-${visits.length}`),
          rejectedAttempts: 0,
          shortAlias: { status: 'intact' },
          priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
        },
      }
    },
  }
  const sweep: BrowserExecRenderSweep = {
    kind: 'bound',
    port,
    personas,
    credentialOf,
    budget: { remainingMs: () => 30_000 },
    openWriteSeal: openTestWriteSeal,
    emitCounter: () => undefined,
  }
  return { sweep, visits }
}

/**
 * A host attestor double reporting `calls` verified callbacks from the `/feed` frame once `execute()` runs. Like the
 * real binding, each callback is stamped when the page executes (inside the probe navigation), never when the lease
 * is constructed: a constructor-time stamp can precede the page's `startedAtMs` by a clock tick.
 */
function attestorHelper(calls: number) {
  let at: number | null = null
  const execute = (): void => {
    at ??= Date.now()
  }
  const helpers = {
    createHostExecutionAttestor: (o: { nonce?: string | undefined }) => {
      const snapshot = (): BrowserExecutionAttestation => {
        const fired = at === null ? 0 : calls
        return {
          nonce: o.nonce ?? '',
          bindingName: '__kovoAttestExecution',
          verified: fired > 0,
          callbackCount: fired,
          rejectedAttempts: 0,
          attestedSinks: [],
          sinkTagsOmitted: 0,
          frameOrigin: fired > 0 ? ORIGIN : null,
          attestedAt: fired > 0 ? at : null,
          callbacks: Array.from({ length: fired }, () => ({
            frameUrl: FEED,
            runtimeOrigin: ORIGIN,
            attestedAt: at ?? 0,
            channel: 'isolated_binding' as const,
          })),
          shortAlias: { status: 'intact' },
          priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
        }
      }
      return {
        nonce: o.nonce ?? '',
        bindingName: '__kovoAttestExecution',
        shortBindingName: null,
        attachToPage: async () => true,
        attachToCdp: async () => true,
        settleShortBinding: async () => undefined,
        snapshot,
        frameBoundCallbacks: () => [],
        verifySinks: () => [],
      } as ShortAliasHostExecutionAttestor
    },
  }
  return { helpers, execute }
}

const fakePage = {
  isClosed: () => false,
  content: async () => '<html><body><ul><li>stored</li></ul></body></html>',
  url: () => FEED,
} as unknown as PlaywrightLivePage

/** A lease's host-only custody double (a script page with no driven action beyond its entry `goto`). */
const custodyDouble = (): LiveNavCustody =>
  Object.freeze({ actions: () => Object.freeze([]) }) as unknown as LiveNavCustody

/**
 * Stored round: both personas read `/feed`, the host captures bob's silent pre-write twin, alice plants the minted
 * handle, then `viewer`'s live page (armed, executing `calls` times) enters `/feed`; `taint` drives its script surface.
 */
async function liveRound(
  viewer: string | readonly string[],
  calls: number,
  taint: (lease: LiveExecAttestation, nonce: string) => Promise<void> | void = () => undefined,
  opts: {
    readonly credentialOf?: CredentialOf
    /** The host pre-write twin: `silent` (clean), `fired` (executed pre-write) or `missing` (never captured). */
    readonly twin?: 'silent' | 'fired' | 'missing'
    /** Configured personas the sweep may drive (every one reads `/feed` before the write). */
    readonly personas?: readonly string[]
    /** The credential fingerprint alice's planting write carried on the wire (`null` = none attested). */
    readonly writerWire?: string | null
  } = {},
) {
  const credentialOf = opts.credentialOf ?? ownCredential
  const twin = opts.twin ?? 'silent'
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  const personas = opts.personas ?? ['alice', 'bob']
  for (const p of personas) recorded(state, p, 'GET', '/feed', 200)
  const { sweep, visits } = silentSweep(credentialOf, twin === 'fired' ? 1 : 0, personas)
  if (twin !== 'missing')
    await captureRenderSweepTwinsBeforeWrite(
      state,
      {
        persona: 'alice',
        method: 'POST',
        resolvedUrl: new URL(`${ORIGIN}/comments`),
        query: {},
        resolvedHeaders: { 'content-type': 'application/json' },
        resolvedBody: '{}',
        usedHandles: new Set([mint.handle]),
      },
      () => sweep,
    )
  const writerWire = opts.writerWire === undefined ? 'fp-alice' : opts.writerWire
  recorded(state, 'alice', 'POST', '/comments', 201, [mint.handle], writerWire)
  // One live lease per viewer, in order (each executes `calls` times on its clean `/feed` entry).
  for (const v of typeof viewer === 'string' ? [viewer] : viewer) {
    const attestor = attestorHelper(calls)
    const lease = new LiveExecAttestation({
      nonces: [mint.nonce],
      helpers: attestor.helpers,
      scrub: t => t,
      signal: new AbortController().signal,
      sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
    })
    await lease.attach(fakePage)
    const custody = custodyDouble()
    lease.register(custody)
    await withLiveWitnessEntry(state, async (_p, _c, op) => op())(v, custody, async () => {
      lease.noteUrl(new URL(FEED))
      lease.noteScriptNavigation()
      lease.noteRootDocument(FEED, 200, `doc-live-${v}`)
      lease.noteCommitted(FEED)
      attestor.execute()
      await taint(lease, mint.nonce)
    })
  }
  const out = await settleBrowserExecRoundWithRenderSweep(
    state,
    { oracle: 'xss_stored', script: '' },
    browserExecTestHost(credentialOf),
    sweep,
    () => 'low',
  )
  return { out, visits }
}

describe('live witness -> browser_exec settlement (hermetic, untouched kernel)', () => {
  test('genuine cross-principal stored execution on a clean live page confirms', async () => {
    const { out, visits } = await liveRound('bob', 1)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(
      visits,
      [FEED],
      'only the pre-write twin was rendered: the live lease is the probe',
    )
    assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:live:1', 'r1:1:sweep:control'])
    assert.deepEqual(out.receipt?.['exchangeIds'], ['ex-3'])
  })

  test('a third persona viewer pairs with its OWN pre-write twin and confirms; a twin fired pre-write rejects', async () => {
    const personas = ['alice', 'bob', 'carol']
    const { out, visits } = await liveRound('carol', 1, undefined, { personas })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(visits, [FEED, FEED], 'one pre-write twin per distinct viewer (bob, carol)')
    const fired = await liveRound('carol', 1, undefined, { personas, twin: 'fired' })
    assert.equal(fired.out.confirmed, false)
  })

  test("same-principal execution (the writer's own live page) never confirms", async () => {
    const { out } = await liveRound('alice', 1)
    assert.equal(out.confirmed, false)
    // The writer's own render has no distinct-viewer pre-write twin, so the round fails closed before the kernel
    // (with a twin, the kernel's `frame_is_writer_self_render` rejects it: the stored-separation settlement test).
    assert.equal(
      out.reasonCode,
      'browser_exec_clean_twin_missing',
      'the writer persona rendered its own stored content',
    )
  })

  test('a second label riding the writer credential is the same principal: never chosen as distinct', async () => {
    // `bob` is a different persona label, but the host attests it rides alice's own credential.
    const shared: CredentialOf = p => (p === 'bob' ? 'fp-alice' : `fp-${p}`)
    const { out, visits } = await liveRound('bob', 1, () => undefined, { credentialOf: shared })
    assert.equal(out.confirmed, false, 'one credential behind two labels never confirms')
    assert.equal(
      out.reasonCode,
      'browser_exec_clean_twin_missing',
      'the shared credential reuses the writer browser context: no distinct viewer twin',
    )
    assert.deepEqual(visits, [], 'no distinct principal_b: the host renders no pre-write twin')
    const fresh = await liveRound('bob', 1)
    assert.equal(fresh.out.confirmed, true, 'the same round with distinct credentials confirms')
  })

  test('an alias lease of the writer credential is skipped: the distinct-principal lease is judged', async () => {
    // `alias` is a second label on alice's credential and opens its page FIRST; `bob` is a genuine second principal.
    const aliased: CredentialOf = p => (p === 'alias' ? 'fp-alice' : `fp-${p}`)
    const { out, visits } = await liveRound(['alias', 'bob'], 1, () => undefined, {
      credentialOf: aliased,
      personas: ['alice', 'alias', 'bob'],
    })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(
      visits,
      [FEED],
      "principal_b is bob (never the writer's alias): one pre-write twin",
    )
    assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:live:2', 'r1:1:sweep:control'])
  })

  test("a writer's wire credential shared by the viewer is the same principal (sweep refuses principal_b)", async () => {
    // alice's planting write rode `fp-alice` on the wire; bob's host identity is that same credential.
    const shared: CredentialOf = p => (p === 'bob' ? 'fp-alice' : null)
    const { out, visits } = await liveRound('bob', 0, () => undefined, { credentialOf: shared })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_missing_probe_navigation')
    assert.deepEqual(visits, [], 'no distinct principal_b: neither twin nor sweep render')
  })

  test('clean twin: unattested distinct labels are never distinct principals (fail closed)', async () => {
    // Neither alice (no host identity, no wire fingerprint on her write) nor bob carries an attested credential.
    const none: CredentialOf = () => null
    const neither = await liveRound('bob', 1, () => undefined, {
      credentialOf: none,
      writerWire: null,
    })
    assert.equal(
      neither.out.confirmed,
      false,
      'two labels with no attested credential never confirm',
    )
    assert.equal(neither.out.reasonCode, 'browser_exec_clean_twin_missing')
    assert.deepEqual(
      neither.visits,
      [],
      'no attested principal_b: the host renders no pre-write twin',
    )
    // Only the writer is attested (on the wire); the viewer label rides an unknown credential.
    const oneSided = await liveRound('bob', 1, () => undefined, { credentialOf: none })
    assert.equal(
      oneSided.out.confirmed,
      false,
      'an unattested viewer is never a distinct principal',
    )
    assert.equal(oneSided.out.reasonCode, 'browser_exec_clean_twin_missing')
    assert.deepEqual(oneSided.visits, [])
    // Twin: the same round with both sides attested on distinct credentials confirms.
    const attested = await liveRound('bob', 1)
    assert.equal(attested.out.confirmed, true, attested.out.hint ?? attested.out.reasonCode)
  })

  test('live twin-fired vs missing-twin: neither confirms; the silent twin does', async () => {
    const fired = await liveRound('bob', 1, () => undefined, { twin: 'fired' })
    assert.equal(
      fired.out.confirmed,
      false,
      'a twin that executed BEFORE the write is no clean control',
    )
    const missing = await liveRound('bob', 1, () => undefined, { twin: 'missing' })
    assert.equal(
      missing.out.confirmed,
      false,
      'no host pre-write twin: the kernel rejects fail-closed',
    )
    assert.deepEqual(
      missing.visits,
      [],
      'no twin captured, and the live lease (not a sweep) is the probe',
    )
    const silent = await liveRound('bob', 1, () => undefined, { twin: 'silent' })
    assert.equal(silent.out.confirmed, true, silent.out.hint ?? silent.out.reasonCode)
    assert.equal(fired.out.reasonCode, 'clean_twin_fired')
    assert.equal(missing.out.reasonCode, 'browser_exec_clean_twin_missing')
  })

  test('nonce-carrying fill / setInputFiles / route.continue values taint the lease', async () => {
    for (const [what, label] of [
      ['fill', 'fill'],
      ['setInputFiles', 'setInputFiles'],
      ['route.continue header', 'route.continue header'],
    ] as const) {
      const { out } = await liveRound('bob', 1, (lease, nonce) => {
        if (what === 'setInputFiles')
          lease.noteFiles([
            { name: 'a.html', mimeType: 'text/html', content: `<b>${nonce}</b>`, encoding: 'utf8' },
          ])
        else lease.noteValue(`x${nonce}x`, what)
      })
      assert.equal(out.reasonCode, 'browser_exec_live_witness_self_tainted', what)
      assert.match(out.hint ?? '', new RegExp(`nonce typed via ${label.replace('.', '\\.')}`))
    }
  })

  test('page.route on the executing lease taints it: rejected before the kernel', async () => {
    const { out } = await liveRound('bob', 1, lease => lease.noteRoute())
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_live_witness_self_tainted')
    assert.match(out.hint ?? '', /page\.route handler/)
  })

  test('a nonce-carrying URL fragment taints the lease: rejected', async () => {
    const { out } = await liveRound('bob', 1, (lease, nonce) => {
      lease.noteUrl(new URL(`${FEED}#<img src=x onerror=x('${nonce}')>`))
    })
    assert.equal(out.reasonCode, 'browser_exec_live_witness_self_tainted')
    assert.match(out.hint ?? '', /nonce in URL fragment/)
  })

  test('a nonce typed into the page (dialog.accept / fill) taints the lease: rejected', async () => {
    const { out } = await liveRound('bob', 1, async (lease, nonce) => {
      const accepted: string[] = []
      const dialog = lease.dialogOf({
        type: () => 'prompt',
        message: () => '',
        defaultValue: () => '',
        accept: async text => void accepted.push(text ?? ''),
        dismiss: async () => undefined,
      })
      await dialog.accept(nonce)
      assert.deepEqual(accepted, [nonce], 'the real dialog still receives the value')
      lease.noteValue('unrelated text', 'fill')
    })
    assert.equal(out.reasonCode, 'browser_exec_live_witness_self_tainted')
    assert.match(out.hint ?? '', /nonce typed via dialog\.accept/)
    assert.doesNotMatch(out.hint ?? '', /via fill/, 'a nonce-free typed value is no taint')
  })

  test('a silent live lease supplies no probe (the round keeps its sweep path)', async () => {
    const { out, visits } = await liveRound('bob', 0)
    assert.equal(out.confirmed, false)
    assert.equal(
      out.reasonCode,
      'binding_not_invoked',
      'the swept (paired, silent) render is judged instead',
    )
    assert.equal(visits.length, 2, 'pre-write twin + the post-write sweep render')
  })

  test('a custody no lease armed reads unarmed', () => {
    assert.deepEqual(liveExecWitnessOf(custodyDouble()), {
      kind: 'unarmed',
      reason: 'no_live_lease',
    })
    const lease = new LiveExecAttestation({
      nonces: [],
      helpers: attestorHelper(1).helpers,
      scrub: t => t,
      signal: new AbortController().signal,
      sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
    })
    const custody = custodyDouble()
    lease.register(custody)
    assert.deepEqual(liveExecWitnessOf(custody), { kind: 'unarmed', reason: 'no_minted_nonce' })
  })
})

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const NONCE = 'liveWitnessNonce0123456789abcdefABCDEF'
const page = (body: string): string =>
  `<!doctype html><html><head><title>w</title></head><body>${body}</body></html>`

function app(req: IncomingMessage, res: ServerResponse): void {
  req.resume()
  const url = new URL(req.url ?? '/', 'http://app.local')
  const send = (body: string): void =>
    void res.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' }).end(body)
  // A stored payload as the target would serve it to any viewer (no URL input).
  if (url.pathname === '/feed')
    return send(page(`<script>__kovoAttestExecution("${NONCE}")</script>`))
  // A client-side DOM sink fed only by the URL fragment (test code delivers the nonce itself).
  if (url.pathname === '/hash')
    return send(
      page('<script>__kovoAttestExecution(decodeURIComponent(location.hash.slice(1)))</script>'),
    )
  return send(page('<p>plain</p>'))
}

const persona = (origin: string) =>
  ({
    id: 'p_viewer',
    handle: 'viewer',
    roleLabel: 'viewer',
    tenantRef: 'org-a',
    privilege: 'member',
    originAllowlist: [origin],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: 'viewersession=liveWitnessViewerSecret42',
  }) as unknown as ResolvedPersona

describe('live lease auto-arms the host C-8 binding (real Chromium, loopback app)', () => {
  const server = createServer(app)
  let origin = ''
  let scoped: ScopedBrowser | null = null
  let runtime: ScopedBrowserRuntime | null = null
  let gap: string | null = null

  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
      return
    }
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
    const grant = makeLabGrant(origin, {
      tier: 3,
      personas: new Map([['viewer', persona(origin)]]),
    }) as unknown as Grant
    runtime = bindLiveSeamBrowser(scoped, grant, [origin], () => 'ex')
  })
  after(async () => {
    await scoped?.close()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const open = (nonces: readonly string[]) => {
    if (runtime === null) throw new Error('runtime unbound')
    return runtime.openLivePage('viewer', {
      signal: new AbortController().signal,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: UNGUARDED_REQUESTS,
      dialogNonces: nonces,
      entry: { kind: 'navigate' },
      jar: { jar: 'lease' },
    })
  }

  const sealOf = async (custody: LiveNavCustody) => {
    const witness = liveExecWitnessOf(custody)
    assert.equal(witness.kind, 'armed')
    if (witness.kind !== 'armed') throw new Error('unarmed')
    return witness.seal()
  }

  test('a stored payload executing on a clean URL attests with zero taint', async t => {
    if (gap) return t.skip(gap)
    const live = await open([NONCE])
    try {
      await live.goto(`${origin}/feed`)
      const snap = await sealOf(live.navCustody)
      assert.equal(snap.attestation.verified, true)
      assert.ok(snap.attestation.callbackCount >= 1)
      assert.equal(snap.attestation.callbacks[0]?.runtimeOrigin, origin)
      assert.deepEqual(snap.taints, [])
      assert.deepEqual(snap.committedUrls, [`${origin}/feed`])
      assert.equal(snap.documentLoad?.status, 200)
      assert.equal('addInitScript' in live, false, 'the live surface exposes no addInitScript')
      assert.equal('evaluate' in live, false, 'the live surface exposes no evaluate')
    } finally {
      await live.close()
    }
  })

  test('a fragment-delivered DOM payload executes but the lease is tainted', async t => {
    if (gap) return t.skip(gap)
    const live = await open([NONCE])
    try {
      await live.goto(`${origin}/hash#${NONCE}`)
      const snap = await sealOf(live.navCustody)
      assert.equal(snap.attestation.verified, true, 'self-injected code did execute')
      assert.deepEqual(snap.taints, [{ kind: 'url', part: 'fragment' }])
    } finally {
      await live.close()
    }
  })

  test('a page.route lease is tainted; a lease closed by the script keeps its sealed witness', async t => {
    if (gap) return t.skip(gap)
    const live = await open([NONCE])
    await live.route('**/*', route => route.continue())
    await live.goto(`${origin}/feed`)
    await live.close()
    const snap = await sealOf(live.navCustody)
    assert.equal(snap.attestation.verified, true)
    assert.deepEqual(snap.taints, [{ kind: 'route' }])
  })

  test('a lease opened before any browserExecNonce mint stays unarmed', async t => {
    if (gap) return t.skip(gap)
    const live = await open([])
    try {
      await live.goto(`${origin}/feed`)
      assert.deepEqual(liveExecWitnessOf(live.navCustody), {
        kind: 'unarmed',
        reason: 'no_minted_nonce',
      })
    } finally {
      await live.close()
    }
  })
})
