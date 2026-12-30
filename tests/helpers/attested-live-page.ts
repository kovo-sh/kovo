/**
 * `ScopedBrowserRuntime.openLivePage` of an in-memory browser: each `page.goto(url)` renders through the test's own
 * `visit` double and seals what that render attested as the lease's execution witness, so a script drives
 * `persona.newPage()` while the round's live-witness selection, render sweep and kernel stay the production ones.
 * `page.locator(sel).fill(v)` / `.click()` hand the value to `onClick`; a value carrying the armed nonce taints the lease,
 * as the real page's typed-value observer does. Each document GET is committed to the round's ledger, as the WireTap does.
 */
import type { RuntimeBrowserVisitResult } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type {
  AttestedWindow,
  LiveExecWitness,
  LiveScriptTaint,
} from '../../src/server/boundary/browser/scoped-browser-live-attest.ts'
import type { ScopedBrowserRuntime } from '../../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  HostScopedLivePage,
  LiveNavCustody,
  LiveRoundHop,
} from '../../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { UNUSED_PAGE_MEMBERS } from './live-page-test-fakes.ts'

/** One render of `url` as `persona`, attested against the armed nonce (`undefined`: the round minted none). */
type AttestedVisit = (
  persona: string,
  url: string,
  nonce: string | undefined,
) => Promise<RuntimeBrowserVisitResult>

/** A click on the page: the values filled so far, by selector. */
type PageClick = (persona: string, filled: ReadonlyMap<string, string>) => void

const NO_FORM: PageClick = () => {
  throw new Error('test fake: this page has no form')
}

export function attestedLivePages(
  visit: AttestedVisit,
  onClick: PageClick = NO_FORM,
): ScopedBrowserRuntime['openLivePage'] {
  return async (persona, opts) => {
    // Armed as the real lease arms: with the latest nonce minted when the first `goto` starts.
    let nonce: string | undefined
    const tap = opts.jar.jar === 'round' ? opts.jar.tap : null
    const taints: LiveScriptTaint[] = []
    const actions: string[] = []
    const filled = new Map<string, string>()
    let shown: { readonly result: RuntimeBrowserVisitResult; readonly respondedAtMs: number } | null
    shown = null
    let navigations = 0
    let closed = false

    const load = async (url: string) => {
      const respondedAtMs = Date.now()
      const sentOrder = tap?.tick() ?? 0
      const result = await visit(persona, url, nonce)
      shown = { result, respondedAtMs }
      const headers = { 'content-type': 'text/html' }
      const { status, domHtml: body } = result
      tap?.commit({
        url: new URL(url),
        request: { method: 'GET', headers: {}, body: { kind: 'none' } },
        exchange: { personaHandle: persona, status, respHeaders: headers, body },
        wireView: { headers, body },
        exchangeRef: result.documentLoad?.hops.at(-1)?.exchangeId ?? null,
        ...{ sentOrder, doneOrder: tap.tick(), redirectedFrom: null },
      } as unknown as LiveRoundHop)
    }
    const seal = async () => {
      if (nonce === undefined || shown === null) throw new Error('test fake: sealed an unread page')
      const { result, respondedAtMs } = shown
      const attestation = result.c8Attestation
      if (attestation === null) throw new Error('test fake: an armed render carries no attestation')
      const window = {
        ...{ windowId: 'root', target: 'root' },
        documents:
          result.documentLoad === undefined ? [] : [{ wire: result.documentLoad, respondedAtMs }],
        committedUrls: [result.finalUrl],
        ...{ finalUrl: result.finalUrl, domHtml: result.domHtml },
      } as unknown as AttestedWindow
      const { attestedAtMs } = attestation
      return {
        ...{ nonce, attestation, windows: [window], scriptNavigations: navigations, taints },
        execution: attestedAtMs === null ? null : { window, attestedAtMs, clientRoute: null },
      }
    }
    const execWitness = (): LiveExecWitness =>
      nonce !== undefined
        ? { kind: 'armed', seal }
        : { kind: 'unarmed', reason: navigations === 0 ? 'never_navigated' : 'no_minted_nonce' }
    const navCustody: LiveNavCustody = {
      jarRef: `live-${persona}`,
      entryExchangeRef: () => null,
      brokeredEntry: () => null,
      leaseExchangeRefs: () => [],
      rootNavAttempts: () => [],
      submitResponses: () => [],
      actions: () => [...actions],
      recordAction: action => void actions.push(action),
      execWitness,
    }
    const page = {
      ...UNUSED_PAGE_MEMBERS,
      navCustody,
      goto: async (url: string) => {
        if (navigations === 0) nonce = opts.dialogNonces().at(-1)
        navigations += 1
        if (nonce !== undefined && url.includes(nonce)) taints.push({ kind: 'url', part: 'query' })
        await load(url)
        return null
      },
      locator: (selector: string) => ({
        fill: async (value: string) => {
          if (nonce !== undefined && value.includes(nonce))
            taints.push({ kind: 'typed', what: 'fill' })
          filled.set(selector, value)
        },
        click: async () => {
          onClick(persona, filled)
          if (shown !== null) await load(shown.result.finalUrl)
        },
      }),
      url: () => shown?.result.finalUrl ?? 'about:blank',
      content: async () => shown?.result.domHtml ?? '',
      on: () => undefined,
      isClosed: () => closed,
      close: async () => {
        closed = true
      },
    }
    return page as unknown as HostScopedLivePage
  }
}
