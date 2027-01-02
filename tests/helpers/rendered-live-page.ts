/**
 * Live `user.newPage()` leases for hermetic browser runtimes: `goto` renders through the runtime's own `visitPage`, a
 * `click` hands the page's pending actions to the fixture's `onClick` and renders the page again, and the REAL `LiveExecAttestation` lease seals what that render
 * reported: its brokered document hops, the document Chromium committed, its attested callbacks and the script taints.
 * Only the Chromium page and the attestor binding are doubles (the external browser process edge).
 */
import type {
  RuntimeBrowserBindingAttachment,
  RuntimeBrowserStep,
  RuntimeBrowserVisitResult,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { asRawCallerHeaders } from '../../src/server/core/http/header-planes.ts'
import type { ScopedBrowserRuntime } from '../../src/server/boundary/browser/scoped-browser-grant.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import {
  LiveExecAttestation,
  type LiveExecWitness,
} from '../../src/server/boundary/browser/scoped-browser-live-attest.ts'
import type {
  HostScopedLivePage,
  ScopedLiveLocator,
  ScopedLiveResponse,
} from '../../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import type { ShortAliasHostExecutionAttestor } from '../../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type {
  BrowserExecutionAttestation,
  FrameBoundAttestedCallback,
} from '../../src/server/boundary/browser/scoped-browser-types.ts'
import type { BrokerExchangeResult } from '../../src/server/boundary/transport/broker.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../../src/server/core/budgets/run-safety-budgets-witness.ts'
import type { RoundBrowserPort } from '../../src/server/verify/coding-prove/prove-round-browser.ts'
import { UNUSED_LOCATOR_MEMBERS, UNUSED_PAGE_MEMBERS } from './live-page-test-fakes.ts'
import { leasePage } from './live-witness-round.ts'

type Visit = RuntimeBrowserVisitResult
type Attestation = NonNullable<Visit['c8Attestation']>

/** The host attestor of one lease: it reports exactly the callbacks its page's renders attested. */
function renderAttestor(
  renders: readonly Visit[],
  committed: ReadonlySet<string>,
  binding: RuntimeBrowserBindingAttachment,
) {
  const seen = (): Attestation[] => renders.flatMap(r => r.c8Attestation ?? [])
  const createHostExecutionAttestor = (o: { nonce?: string | undefined }) => {
    const snapshot = (): BrowserExecutionAttestation => {
      const all = seen()
      const first = all.find(a => a.callbackCount > 0)
      return {
        nonce: o.nonce ?? '',
        bindingName: '__kovoAttestExecution',
        verified: first !== undefined,
        callbackCount: all.reduce((n, a) => n + a.callbackCount, 0),
        rejectedAttempts: all.reduce((n, a) => n + a.rejectedAttempts, 0),
        armedNonceRefused: 0,
        attestedSinks: [],
        sinkTagsOmitted: 0,
        frameOrigin: first?.frameOrigin ?? null,
        attestedAt: first?.attestedAtMs ?? null,
        callbacks: all.flatMap(a =>
          a.callbacks.map(({ attestedAtMs, ...c }) => ({ ...c, attestedAt: attestedAtMs })),
        ),
        shortAlias: { status: 'intact' },
        binding,
        priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
      }
    }
    // A frame whose document the lease never committed belongs to no window the host knows.
    const frameBoundCallbacks = (): FrameBoundAttestedCallback[] =>
      (snapshot().callbacks ?? []).map(c => {
        const frameId = committed.has(c.frameUrl) ? ROOT_WINDOW : 'unknown-window'
        return {
          ...c,
          frameUrl: c.frameUrl as FrameBoundAttestedCallback['frameUrl'],
          ...{ frameId, pageFrameId: frameId, routeUrl: c.frameUrl, target: 'page' as const },
        }
      })
    return {
      nonce: o.nonce ?? '',
      bindingName: '__kovoAttestExecution',
      shortBindingName: null,
      attachToPage: async () => binding,
      attachToCdp: async () => binding,
      settle: async () => ({
        kind: 'settled',
        callbacks: frameBoundCallbacks(),
        armedNonceRefused: 0,
      }),
      snapshot,
      frameBoundCallbacks,
      verifySinks: () => [],
    } as ShortAliasHostExecutionAttestor
  }
  return { createHostExecutionAttestor }
}

const ROOT_WINDOW = 'main'

const unexpected = (what: string): never => {
  throw new Error(`rendered live page: unexpected ${what}`)
}

function responseOf(url: string, visit: Visit): ScopedLiveResponse {
  const status = visit.status ?? 0
  return {
    status,
    ok: status >= 200 && status <= 299,
    url,
    headers: () => ({}),
    text: async () => visit.domHtml,
    json: async () => JSON.parse(visit.domHtml) as unknown,
    body: async () => Buffer.from(visit.domHtml),
    request: () => unexpected('response.request()'),
  }
}

/** The actions a page sends its app on one click: the files set since the last one, then the click itself. */
export type RenderedClick = readonly Extract<
  RuntimeBrowserStep,
  { readonly kind: 'setInputFiles' | 'click' }
>[]

/** A raw browser as a round on the live target hands it to the sweep port: every visit opens the live target. */
export function roundVisitsOf(
  runtime: Pick<ScopedBrowserRuntime, 'visitPage'>,
): Pick<RoundBrowserPort, 'visitPage'> {
  return {
    visitPage: (persona, url, opts) =>
      runtime.visitPage(persona, url, { ...opts, universe: CANONICAL_LOGIN }),
  }
}

/** `runtime` with live pages that render through its own visits; `bindingOf`: the install receipt of the n-th lease;
 * `onClick`: the app's side of a click, run before the page renders again. */
export function withRenderedLivePages(
  runtime: Pick<ScopedBrowserRuntime, 'visitPage'>,
  bindingOf: (lease: number) => RuntimeBrowserBindingAttachment = () => ({ kind: 'attached' }),
  onClick: (persona: string, actions: RenderedClick) => void = () => undefined,
): ScopedBrowserRuntime {
  let leases = 0
  const openLivePage: ScopedBrowserRuntime['openLivePage'] = async (persona, opts) => {
    const jarRef = `rendered-live-${++leases}`
    const binding = bindingOf(leases)
    const renders: Visit[] = []
    const committed = new Set<string>()
    const lease = new LiveExecAttestation({
      nonces: opts.dialogNonces,
      helpers: renderAttestor(renders, committed, binding),
      scrub: t => t,
      signal: opts.signal,
      sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
    })
    const root = leasePage()
    let url = 'about:blank'
    let closed = false
    const rootPage = {
      ...root.page,
      isClosed: () => closed,
      content: async () => renders.at(-1)?.domHtml ?? '',
      url: () => url,
    }
    const { requestGuard, signal, universe } = opts
    const unarmed = { requestGuard, signal, universe, onCounter: () => undefined }
    let visitOptions: typeof unarmed & { readonly attestationNonce?: string } = unarmed
    let armed = false
    /** The first `goto` arms the lease with the latest nonce, as the real page does. */
    const arm = async (): Promise<void> => {
      if (armed) return
      armed = true
      const nonce = opts.dialogNonces().at(-1)
      if (nonce !== undefined) visitOptions = { ...unarmed, attestationNonce: nonce }
      await lease.attach(rootPage)
    }
    const show = (visit: Visit, driven: string): void => {
      const load = visit.documentLoad
      load?.hops.forEach((hop, i) => {
        const next = load.hops[i + 1]
        const isRedirect = hop.status >= 300 && hop.status < 400
        lease.noteRootDocument({
          url: hop.url,
          status: hop.status,
          exchangeRef: hop.exchangeId ?? null,
          redirect: isRedirect && next !== undefined ? new URL(next.url) : null,
          // The document is answered before it renders and executes.
          respondedAtMs: visit.c8Attestation?.attestedAtMs ?? Date.now(),
        })
      })
      url = visit.finalUrl
      // The page's own address (`finalUrl`) is page-writable: Chromium committed what the script drove.
      const document = load?.finalUrl ?? driven
      committed.add(document)
      renders.push(visit)
      root.commit(document)
    }
    /** Render `target`, each brokered document hop committed into the round's ledger as the WireTap commits it. */
    const render = async (target: string, run: () => Promise<Visit>): Promise<Visit> => {
      if (opts.jar.jar === 'lease') return run()
      const { tap } = opts.jar
      const request = {
        method: 'GET',
        headers: asRawCallerHeaders({ accept: 'text/html' }),
        body: { kind: 'none' },
      } as const
      await tap.beforeSend({ url: new URL(target), persona, ...request })
      const sentOrder = tap.tick()
      const visit = await run()
      const hops = visit.documentLoad?.hops ?? []
      let redirectedFrom: string | null = null
      for (const [i, hop] of hops.entries()) {
        const exchange = {
          personaHandle: persona,
          status: hop.status,
          respHeaders: { 'content-type': 'text/html; charset=utf-8' },
          body: i === hops.length - 1 ? visit.domHtml : '',
        } as unknown as BrokerExchangeResult
        redirectedFrom = tap.commit({
          url: new URL(hop.url),
          request: { ...request, resourceType: 'document' },
          exchange,
          wireView: null,
          exchangeRef: hop.exchangeId ?? null,
          sentOrder: i === 0 ? sentOrder : tap.tick(),
          doneOrder: tap.tick(),
          redirectedFrom,
        })
      }
      return visit
    }
    const actions: string[] = []
    const steps: RenderedClick[number][] = []
    const locatorOf = (selector: string): ScopedLiveLocator => ({
      ...factory,
      ...UNUSED_LOCATOR_MEMBERS,
      first: () => unexpected('locator.first'),
      last: () => unexpected('locator.last'),
      nth: () => unexpected('locator.nth'),
      setInputFiles: async files => {
        lease.noteFiles(files)
        steps.push({ kind: 'setInputFiles', selector, files } as RenderedClick[number])
      },
      click: async () => {
        steps.push({ kind: 'click', selector })
        const run = steps.splice(0)
        const from = url
        const reload = async () => {
          onClick(persona, run)
          return runtime.visitPage(persona, from, visitOptions)
        }
        show(await render(from, reload), from)
      },
      ...{ fill: unused, hover: unused, check: unused, press: unused, selectOption: unused },
      ...{ textContent: unused, innerText: unused, inputValue: unused, getAttribute: unused },
      ...{ count: unused, isVisible: unused, waitFor: unused },
    })
    const factory = {
      locator: locatorOf,
      getByRole: () => unexpected('getByRole'),
      getByText: () => unexpected('getByText'),
      getByLabel: () => unexpected('getByLabel'),
      getByPlaceholder: () => unexpected('getByPlaceholder'),
      getByTestId: () => unexpected('getByTestId'),
      frameLocator: () => unexpected('frameLocator'),
    }
    const page: HostScopedLivePage = {
      ...factory,
      ...UNUSED_PAGE_MEMBERS,
      goto: async target => {
        lease.noteUrl(new URL(target))
        await arm()
        lease.noteScriptNavigation()
        const visit = await render(target, () => runtime.visitPage(persona, target, visitOptions))
        show(visit, target)
        return responseOf(target, visit)
      },
      title: async () => renders.at(-1)?.title ?? '',
      reload: unused,
      url: () => url,
      content: async () => renders.at(-1)?.domHtml ?? '',
      ...{ waitForURL: unused, waitForLoadState: unused, waitForResponse: unused },
      ...{ waitForRequest: unused, waitForEvent: unused, keyboardPress: unused, route: unused },
      on: () => unexpected('page.on'),
      isClosed: () => closed,
      close: async () => {
        await lease.sealBeforeClose()
        closed = true
      },
      navCustody: Object.freeze({
        jarRef,
        entryExchangeRef: () => null,
        brokeredEntry: () => null,
        leaseExchangeRefs: () => [],
        rootNavAttempts: () => [],
        submitResponses: () => [],
        actions: () => [...actions],
        recordAction: (action: string) => void actions.push(action),
        execWitness: (): LiveExecWitness => lease.witness(),
      }),
    }
    return page
  }
  return Object.freeze({
    visitPage: runtime.visitPage,
    openLivePage,
  })
}

const unused = async (): Promise<never> => unexpected('call')
