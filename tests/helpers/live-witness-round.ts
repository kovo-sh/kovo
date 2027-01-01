/**
 * One hermetic stored `browser_exec` round whose probe is a live `user.newPage()` lease: real lease attestation, live
 * witness selection, render-sweep twin capture and the untouched kernel; only the Chromium page and the attestor binding
 * are doubles (the external browser process edge).
 */
import type {
  RuntimeBrowserBindingAttachment,
  RuntimeBrowserHydration,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { PlaywrightLivePage } from '../../src/server/boundary/browser/launch.ts'
import type {
  BrowserExecutionAttestation,
  FrameBoundAttestedCallback,
} from '../../src/server/boundary/browser/scoped-browser-types.ts'
import { LiveExecAttestation } from '../../src/server/boundary/browser/scoped-browser-live-attest.ts'
import type { ShortAliasHostExecutionAttestor } from '../../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type { LiveNavCustody } from '../../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../../src/server/core/budgets/run-safety-budgets-witness.ts'
import { HostMintedOracle } from '../../src/server/proof-receipt.ts'
import { withLiveWitnessEntry } from '../../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  recordBrowserAttestation,
  type BrowserExecRenderSweep,
} from '../../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import type { RenderSweepBrowserPort } from '../../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import {
  runDiffArms,
  runDiffPhaseAlone,
  type KovoDiffDeps,
} from '../../src/server/verify/coding-prove/prove-diff.ts'
import { newRoundPhaseLedger } from '../../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../../src/server/verify/coding-prove/prove-phase-runner.ts'
import { ProveConsoleBuffer } from '../../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../../src/server/verify/coding-prove/prove-round-state.ts'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRoundWithRenderSweep,
} from './browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './browser-visit-outcome.ts'
import { openTestWriteSeal } from './prove-browser-custody.ts'

const RUN_ID = 'run-live-witness'
export const ORIGIN = 'http://127.0.0.1:9'
export const FEED = `${ORIGIN}/feed`

export function newState(): RoundState {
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

/** What the target answered one recorded hop, over the helper's defaults. */
type WireAnswer = Partial<
  Pick<RecordedProveExchange, 'responseHeaders' | 'responseBody' | 'headerCustody'>
>

/** One hop the round recorded before its planting write. */
export interface PriorHop {
  readonly persona: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly answer?: WireAnswer
}

export function recorded(
  state: RoundState,
  persona: string,
  method: string,
  path: string,
  status: number,
  usedHandles: string[] = [],
  credentialFingerprint: string | null = `fp-${persona}`,
  answer: WireAnswer = {},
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
    ...answer,
  }
  state.exchanges.push(ex)
  return ex
}

/** Host credential identity of the hermetic personas (one fingerprint per label unless a test aliases one). */
export type CredentialOf = (persona: string) => string | null
const ownCredential: CredentialOf = p => `fp-${p}`

/** Where one `/feed` render ended (absent members: `/feed`, no redirect, no client-side routing). */
export interface RenderedAt {
  /** Path of the document the server served (another path: a server redirect). */
  readonly doc?: string
  /** Path of `page.url()` after the page's own `history.replaceState` / `pushState`. */
  readonly client?: string
  /** Status the document answered (absent: `200`). */
  readonly status?: number
}

/**
 * A sweep port whose visits render the pre-write page; `twinCalls` = verified callbacks each render reports (`0` = the
 * host's silent clean twin, `> 0` = a twin the payload already fired in BEFORE the write).
 */
export function silentSweep(
  credentialOf: CredentialOf = ownCredential,
  twinCalls = 0,
  personas: readonly string[] = ['alice', 'bob'],
  at: RenderedAt = {},
  idPrefix = 'sweep',
): { sweep: BrowserExecRenderSweep; port: RenderSweepBrowserPort; visits: string[] } {
  const visits: string[] = []
  const port: RenderSweepBrowserPort = {
    visit: async req => {
      visits.push(req.url)
      const now = Date.now()
      const served = at.doc === undefined ? req.url : `${ORIGIN}${at.doc}`
      const fired = Array.from({ length: twinCalls }, () => ({
        frameUrl: served,
        runtimeOrigin: ORIGIN,
        attestedAtMs: now,
        channel: 'isolated_binding' as const,
      }))
      return {
        kind: 'loaded',
        hydration: QUIESCED_HYDRATION,
        documentLoad: { finalUrl: served, status: at.status ?? 200 },
        startedAtMs: now,
        endedAtMs: now,
        wire: [],
        finalUrl: at.client === undefined ? served : `${ORIGIN}${at.client}`,
        attestation: {
          hydration: QUIESCED_HYDRATION,
          renderedMarkupCarriesNonce: twinCalls > 0,
          renderedMarkupTruncated: false,
          callback:
            twinCalls > 0 ? { frameOrigin: ORIGIN, attestedAtMs: now, frameUrl: served } : null,
          callbackCount: twinCalls,
          callbacks: fired,
          documentLoad: sealedLoad(served, `doc-${idPrefix}-${visits.length}`, at.status),
          rejectedAttempts: 0,
          armedNonceRefused: 0,
          shortAlias: { status: 'intact' },
          binding: { kind: 'attached' },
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
    declaredPrivilegeOf: () => 'low',
    log: undefined,
    budget: { remainingMs: () => 30_000 },
    openWriteSeal: openTestWriteSeal,
    emitCounter: () => undefined,
  }
  return { sweep, port, visits }
}

/**
 * A host attestor double reporting `calls` verified callbacks from the `/feed` frame once `execute()` runs. Like the
 * real binding, each callback is stamped when the page executes (inside the probe navigation), never when the lease
 * is constructed: a constructor-time stamp can precede the page's `startedAtMs` by a clock tick. `rejected` = binding
 * calls it refused (a nonce other than the armed one).
 */
export function attestorHelper(calls: number, rejected = 0, frameUrl = FEED) {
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
          rejectedAttempts: at === null ? 0 : rejected,
          armedNonceRefused: 0,
          attestedSinks: [],
          sinkTagsOmitted: 0,
          frameOrigin: fired > 0 ? ORIGIN : null,
          attestedAt: fired > 0 ? at : null,
          callbacks: Array.from({ length: fired }, () => ({
            frameUrl,
            runtimeOrigin: ORIGIN,
            attestedAt: at ?? 0,
            channel: 'isolated_binding' as const,
          })),
          shortAlias: { status: 'intact' },
          binding: { kind: 'attached' },
          priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
        }
      }
      const frameBoundCallbacks = (): FrameBoundAttestedCallback[] =>
        (snapshot().callbacks ?? []).map(c => ({
          ...c,
          frameUrl: c.frameUrl as FrameBoundAttestedCallback['frameUrl'],
          ...{ frameId: ROOT_WINDOW, pageFrameId: ROOT_WINDOW, routeUrl: c.frameUrl },
          target: 'page',
        }))
      return {
        nonce: o.nonce ?? '',
        bindingName: '__kovoAttestExecution',
        shortBindingName: null,
        attachToPage: async () => ({ kind: 'attached' }),
        attachToCdp: async () => ({ kind: 'attached' }),
        settle: async () => ({
          kind: 'settled',
          callbacks: frameBoundCallbacks(),
          armedNonceRefused: 0,
        }),
        snapshot,
        frameBoundCallbacks,
        verifySinks: () => [],
      } as ShortAliasHostExecutionAttestor
    },
  }
  return { helpers, execute }
}

const ROOT_WINDOW = 'root'

/** A lease's root page over a scripted CDP session; `commit` is Chromium committing a document in it. */
export function leasePage(url = FEED): {
  readonly page: PlaywrightLivePage
  readonly commit: (url: string) => void
} {
  const onNavigated: ((params: unknown) => void)[] = []
  const session = {
    send: async (method: string) =>
      method === 'Target.getTargetInfo' ? { targetInfo: { targetId: ROOT_WINDOW } } : {},
    on: (event: string, listener: (params: unknown) => void) => {
      if (event === 'Page.frameNavigated') onNavigated.push(listener)
    },
  }
  const page = {
    context: () => ({ newCDPSession: async () => session }),
    isClosed: () => false,
    content: async () => '<html><body><ul><li>stored</li></ul></body></html>',
    url: () => url,
  }
  return {
    page: page as unknown as PlaywrightLivePage,
    commit: url => {
      const frame = { id: ROOT_WINDOW, loaderId: 'L1', url }
      for (const listener of onNavigated) listener({ frame })
    },
  }
}

/** A lease's host-only custody double (a script page with no driven action beyond its entry `goto`). */
export const custodyDouble = (execWitness: LiveNavCustody['execWitness']): LiveNavCustody =>
  Object.freeze({ actions: () => Object.freeze([]), execWitness }) as unknown as LiveNavCustody

/** A script-recorded armed visit of `/feed`. */
export interface ManualVisit {
  readonly persona: string
  /** Verified callbacks the render reports (absent: silent). */
  readonly calls?: number
  readonly at?: RenderedAt
  /** Install receipt of the visit's host binding (absent: attached). */
  readonly binding?: RuntimeBrowserBindingAttachment
}

/** A script-recorded clean twin: who rendered `/feed`, on which side of the planting write, and under which nonce. */
export interface ManualTwin extends ManualVisit {
  readonly when: 'before_write' | 'after_write'
  /** `foreign`: armed with a nonce other than the round's own mint. */
  readonly nonce?: 'round' | 'foreign'
}

/** Record {@link ManualVisit} as the prove host records an armed `kovo.browser.visit` of role `roleTag`. */
async function recordManualVisit(
  state: RoundState,
  roleTag: 'control' | 'probe',
  attestationNonce: string,
  { persona, calls, at, binding }: ManualVisit,
): Promise<void> {
  const priorExchangeCount = state.exchanges.length
  const { port } = silentSweep(ownCredential, calls ?? 0, undefined, at, roleTag)
  const visit = await port.visit({ url: FEED } as Parameters<RenderSweepBrowserPort['visit']>[0])
  if (visit.kind !== 'loaded') throw new Error(`manual ${roleTag} visit: ${visit.kind}`)
  recordBrowserAttestation(state, {
    ...visit.attestation,
    ...(binding === undefined ? {} : { binding }),
    committedUrls: [FEED],
    finalPageUrl: visit.finalUrl,
    entry: 'visit',
    stepsCarryNonce: false,
    persona,
    roleTag,
    attestationNonce,
    startedAtMs: visit.startedAtMs,
    endedAtMs: visit.endedAtMs,
    priorExchangeCount,
  })
}

export const recordManualTwin = (
  state: RoundState,
  nonce: string,
  twin: ManualTwin,
): Promise<void> =>
  recordManualVisit(
    state,
    'control',
    twin.nonce === 'foreign' ? 'f'.repeat(nonce.length) : nonce,
    twin,
  )

const ARM_DEPS: KovoDiffDeps = {
  gate: run => run(),
  callScript: async (fn, args) => (fn as (...a: readonly unknown[]) => unknown)(...args),
  onCounter: () => undefined,
  bind: () => undefined,
  view: () => null,
  isOwnerCanary: () => false,
  isSinkHandle: () => false,
  record: () => undefined,
  afterControl: async () => undefined,
  observesBeforeProbe: () => false,
  afterProbe: async () => undefined,
  crossSite: { kind: 'none' },
}

/** Run `fn` as the production `control` / `probe` phase does, attributed to `exchange`. */
export async function inArm(
  slot: 'control' | 'probe',
  exchange: RecordedProveExchange,
  fn: () => Promise<void>,
): Promise<void> {
  const browserReceipt = () => ({ kind: 'plant', exchange }) as const
  if (slot === 'control') await runDiffPhaseAlone(ARM_DEPS, 'control', fn, browserReceipt)
  else {
    const none = { setup: null, control: null, readbacks: NO_READBACKS }
    await runDiffArms(ARM_DEPS, newRoundPhaseLedger(), { ...none, probe: fn, browserReceipt })
  }
}

/**
 * Stored round: both personas read `/feed`, the host captures bob's silent pre-write twin, alice plants the minted
 * handle, then `viewer`'s live page (armed, executing `calls` times) enters `/feed`; `taint` drives its script surface.
 */
export async function liveRound(
  viewer: string | readonly string[],
  calls: number,
  taint: (lease: LiveExecAttestation, nonce: string) => Promise<void> | void = () => undefined,
  opts: {
    readonly credentialOf?: CredentialOf
    /** `false`: the WireTap recorded no response for the live entry document. */
    readonly entryAnswered?: boolean
    /** The host pre-write twin: `silent` (clean), `fired` (executed pre-write) or `missing` (never captured). */
    readonly twin?: 'silent' | 'fired' | 'missing'
    /** Configured personas the sweep may drive (every one reads `/feed` before the write). */
    readonly personas?: readonly string[]
    /** The credential fingerprint alice's planting write carried on the wire (`null` = none attested). */
    readonly writerWire?: string | null
    /** The script's own recorded `kovo.browser.visit` of `/feed` with role `control`, in the slot the clean twin reads. */
    readonly manualTwin?: ManualTwin
    /** Where the host pre-write twin's render ended. */
    readonly twinAt?: RenderedAt
    /** The script's own recorded `kovo.browser.visit` of `/feed` with role `probe`, after the write. */
    readonly manualProbe?: ManualVisit
    /** A live `/feed` page bob's `control` arm opened before the write, and what its binding heard until it closed. */
    readonly controlPage?: {
      readonly calls: number
      readonly rejected?: number
      /** The path it opened (absent: `/feed`). */
      readonly path?: string
    }
    /** The path every viewer's live page opens (absent: `/feed`). */
    readonly probePath?: string
    /** The hops recorded before the write (absent: every persona reads `/feed`). */
    readonly before?: readonly PriorHop[]
    /** Alice's planting write (absent: `POST /comments`, `201`). */
    readonly write?: Omit<PriorHop, 'persona'>
    /** `probe`: the viewers' live pages open inside the `probe` arm (absent: outside every arm). */
    readonly viewerArm?: 'probe'
    /** `unavailable`: no browser is left to sweep with when the round settles. */
    readonly settleSweep?: 'unavailable'
    /**
     * The page asks for something only the live-write seal admits, so every sweep visit after the write fails and the
     * host's settled visit of a live page's URL is the only render: what its binding heard and how it settled.
     */
    readonly settledVisit?: {
      readonly calls: number
      readonly hydration?: RuntimeBrowserHydration
    }
  } = {},
) {
  const credentialOf = opts.credentialOf ?? ownCredential
  const twin = opts.twin ?? 'silent'
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  const personas = opts.personas ?? ['alice', 'bob']
  const before: readonly PriorHop[] =
    opts.before ?? personas.map(persona => ({ persona, method: 'GET', path: '/feed', status: 200 }))
  for (const h of before)
    recorded(state, h.persona, h.method, h.path, h.status, [], `fp-${h.persona}`, h.answer)
  const write: Omit<PriorHop, 'persona'> = opts.write ?? {
    method: 'POST',
    path: '/comments',
    status: 201,
  }
  const { sweep, visits } = silentSweep(
    credentialOf,
    twin === 'fired' ? 1 : 0,
    personas,
    opts.twinAt,
  )
  if (twin !== 'missing')
    await captureRenderSweepTwinsBeforeWrite(
      state,
      {
        persona: 'alice',
        method: write.method,
        resolvedUrl: new URL(`${ORIGIN}${write.path}`),
        query: {},
        resolvedHeaders: { 'content-type': 'application/json' },
        resolvedBody: '{}',
        usedHandles: new Set([mint.handle]),
      },
      () => sweep,
    )
  const openLive = async (
    v: string,
    url: string,
    exchangeRef: string,
    attestor: ReturnType<typeof attestorHelper>,
    drive: (lease: LiveExecAttestation) => Promise<void> | void,
  ): Promise<void> => {
    const lease = new LiveExecAttestation({
      nonces: () => [mint.nonce],
      helpers: attestor.helpers,
      scrub: t => t,
      signal: new AbortController().signal,
      sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
    })
    const { page, commit } = leasePage(url)
    await lease.attach(page)
    const custody = custodyDouble(() => lease.witness())
    await withLiveWitnessEntry(state, async (_p, _c, op) => op())(v, custody, async () => {
      lease.noteUrl(new URL(url))
      lease.noteScriptNavigation()
      if (opts.entryAnswered !== false)
        lease.noteRootDocument({
          url,
          status: 200,
          exchangeRef,
          redirect: null,
          respondedAtMs: Date.now(),
        })
      commit(url)
      attestor.execute()
      await drive(lease)
    })
  }
  const { controlPage } = opts
  if (controlPage !== undefined) {
    const url = `${ORIGIN}${controlPage.path ?? '/feed'}`
    await inArm('control', state.exchanges[0]!, () =>
      openLive(
        'bob',
        url,
        'doc-live-control',
        attestorHelper(controlPage.calls, controlPage.rejected, url),
        () => undefined,
      ),
    )
  }
  if (opts.manualTwin?.when === 'before_write')
    await recordManualTwin(state, mint.nonce, opts.manualTwin)
  const writerWire = opts.writerWire === undefined ? 'fp-alice' : opts.writerWire
  const { method, path, status, answer } = write
  recorded(state, 'alice', method, path, status, [mint.handle], writerWire, answer)
  if (opts.manualTwin?.when === 'after_write')
    await recordManualTwin(state, mint.nonce, opts.manualTwin)
  if (opts.manualProbe) await recordManualVisit(state, 'probe', mint.nonce, opts.manualProbe)
  const probeUrl = `${ORIGIN}${opts.probePath ?? '/feed'}`
  // One live lease per viewer, in order (each executes `calls` times on its clean `/feed` entry).
  for (const v of typeof viewer === 'string' ? [viewer] : viewer) {
    const open = () =>
      openLive(v, probeUrl, `doc-live-${v}`, attestorHelper(calls, 0, probeUrl), lease =>
        taint(lease, mint.nonce),
      )
    await (opts.viewerArm === 'probe' ? inArm('probe', state.exchanges.at(-1)!, open) : open())
  }
  const { settledVisit } = opts
  const revisit = silentSweep(credentialOf, settledVisit?.calls, personas, {}, 'revisit')
  const settledPort: RenderSweepBrowserPort = {
    visit: async req => {
      if (req.guard.kind === 'consult') return { kind: 'failed', reason: 'refused_in_test' }
      const visit = await revisit.port.visit(req)
      const hydration = settledVisit?.hydration ?? QUIESCED_HYDRATION
      return visit.kind === 'loaded'
        ? { ...visit, hydration, attestation: { ...visit.attestation, hydration } }
        : visit
    },
  }
  const settleSweep = settledVisit === undefined ? sweep : { ...revisit.sweep, port: settledPort }
  const out = await settleBrowserExecRoundWithRenderSweep(
    state,
    { oracle: 'xss_stored', script: '' },
    browserExecTestHost(credentialOf),
    opts.settleSweep === 'unavailable'
      ? { kind: 'unavailable', reason: 'browser_closed_in_test' }
      : settleSweep,
    () => 'low',
  )
  return { out, visits }
}
