/**
 * Raw host facts the `browser_exec` settlement words behind a kernel reason (`layer: verify`): the binding install,
 * where the nonce was sent, served and rendered, and the page's passive subresources. No kernel verdict reads them; the
 * typed reflection alone also decides whether an uninvoked binding may read as a safe target.
 */
import type { NonceReflection } from '../../core/coverage/nonce-reflection.ts'
import { BINDING_NOT_INVOKED } from '../leads/reject-lattice.ts'
import { redact, redactSignedUrlQueryParams } from '../../redact.ts'
import type { SealedBrowserExecRound } from './prove-causal-browser-exec-producer.ts'
import { exploreWirePathOf } from './prove-explore-path.ts'
import { cspFact, nonceWireFactsOf, type NonceWireInput } from './prove-nonce-wire-facts.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { storedTwinParityHint } from './prove-browser-exec-twin-controls.ts'
import { navigationSubresourcesOf } from './prove-browser-sweep-telemetry.ts'
import type { StoredTwinParityDrift } from './prove-reject-facts-types.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'

/**
 * Raw host facts of the probe page's subresources: the parsed document's size, every origin a subrequest was refused
 * to (a refused `<script src>` / stylesheet never ran, so a widget it initialises never rendered the sink) and the
 * pinned third-party code that did run. Empty when the port reported none.
 */
function subresourceFacts(probe: BrowserAttestationRecord): string {
  const facts = navigationSubresourcesOf(probe)
  if (facts === undefined) return ''
  const denied = facts.denied.map(d => `${d.origin} x ${d.count}`).join(', ')
  const pinned = facts.pinned.map(p => `${p.href} sha256:${p.sha256}`).join(', ')
  // Best-effort CDP initiator split of the refused requests (parser-inserted markup vs script-inserted loaders).
  const initiators = facts.deniedInitiators
    ? ` subresourceDeniedInitiators=[${facts.deniedInitiators
        .map(d => `${d.origin} parser:${d.parser} script:${d.script} other:${d.other}`)
        .join(', ')}]`
    : ''
  const heldBack = facts.heldBack.map(h => ` pageChangeHeldBack=${h.reason} x ${h.count}`).join('')
  return (
    `probeDocumentBytes=${facts.documentBytes ?? 'none'} ` +
    `subresourceDenied=[${denied}]${initiators} subresourcePinned=[${pinned}]${heldBack}`
  )
}

/**
 * Whether the armed nonce reached the probe page's live markup. A nonce the host found is there even on a clipped page;
 * one it did not find is `absent` only when it read the whole page.
 */
export function probeNonceReflectionOf(
  probe: Pick<BrowserAttestationRecord, 'renderedMarkupCarriesNonce' | 'renderedMarkupTruncated'>,
): NonceReflection {
  if (probe.renderedMarkupCarriesNonce) return 'live_markup'
  return probe.renderedMarkupTruncated ? 'unattested' : 'absent'
}

function nonceFacts(input: NonceWireInput): string {
  const { sent, served, dom, alsoServedOn } = nonceWireFactsOf(input)
  const others = alsoServedOn.map(o => `${o.sinkPage} as ${o.viewer ?? 'anonymous'} (${o.context})`)
  const csp = cspFact(input.probe.csp)
  return [
    `sent=${sent ?? 'unrecorded'}`,
    `served=${served}`,
    `dom=${dom}`,
    ...(others.length > 0 ? [`alsoServedOn=[${others.join(', ')}]`] : []),
    ...(csp === null ? [] : [`csp=${csp}`]),
  ].join('; ')
}

/** What of the clean twin's answer the host could not read as a whole page; empty when only its status says so. */
function twinBodyGapsOf(load: RawFactExchangeInput): readonly string[] {
  const { responseBinary: binary, responseBody: text } = load
  const recorded = binary == null ? text : binary.bodyBase64
  return [
    ...(load.status === 206 ? ['partial_content'] : []),
    ...(recorded === '' ? ['empty'] : []),
    ...(binary?.truncated === true ? ['truncated'] : []),
  ]
}

/** The clean twin's sealed document load as the target answered it: which page, what status, and what its body lacked. */
function twinLoadFacts(
  load: RawFactExchangeInput | undefined,
  scrub: (text: string) => string,
): string | null {
  if (load === undefined) return null
  const url = `${load.origin ?? ''}${load.pathAndQuery ?? load.route ?? ''}`
  const gaps = twinBodyGapsOf(load)
  return (
    `cleanTwinUrl=${redactSignedUrlQueryParams(redact(scrub(url)))} cleanTwinStatus=${load.status ?? 'none'}` +
    (gaps.length > 0 ? ` cleanTwinBody=${gaps.join('+')}` : '')
  )
}

/**
 * Raw host facts behind a kernel reason: the failed install of an absent probe binding, how a clean twin of another
 * route differs (`drift`), or where the nonce of a
 * `binding_not_invoked` page was sent, served and rendered, with its subresource metrics. `wireOf` reads the round's
 * sealed exchanges, so it runs for that one reason alone.
 */
export function kernelReasonFacts(
  reason: string,
  probe: BrowserAttestationRecord,
  wireOf: () => Omit<NonceWireInput, 'probe'>,
  twinLoadOf: () => RawFactExchangeInput | undefined,
  drift: StoredTwinParityDrift | null,
): string | null {
  if (probe.binding.kind === 'failed')
    return `bindingInstall=${probe.binding.reason} (${probe.binding.detail})`
  if (reason === 'clean_twin_unserved') return twinLoadFacts(twinLoadOf(), wireOf().scrub)
  if (reason === 'clean_twin_not_same_page')
    return drift === null ? null : storedTwinParityHint(drift)
  if (reason !== 'binding_not_invoked') return null
  return [nonceFacts({ probe, ...wireOf() }), subresourceFacts(probe)].filter(Boolean).join('; ')
}

/**
 * A sealed round whose judged page never showed the nonce, held to every other page the write may show on: while one of
 * them is unread (never reached, refused, clipped, or itself showing the nonce) the sink is `unattested`, never `absent`,
 * and the reason names those pages.
 */
export function withUnreadPages(
  sealed: SealedBrowserExecRound,
  unreadOf: () => readonly string[],
  scrub: (text: string) => string,
): SealedBrowserExecRound {
  if (sealed.kind !== 'armed' || sealed.nonceReflection !== 'absent') return sealed
  const unread = unreadOf()
  if (unread.length === 0) return sealed
  const shown = unread.map(href => {
    const { pathname, search } = new URL(href)
    return exploreWirePathOf(`${pathname}${search}`, text =>
      redactSignedUrlQueryParams(redact(scrub(text))),
    )
  })
  const reasonFacts = (reason: string): string | null => {
    const facts = sealed.reasonFacts(reason)
    if (reason !== BINDING_NOT_INVOKED) return facts
    return [...(facts === null ? [] : [facts]), `unreadPages=[${shown.join(', ')}]`].join('; ')
  }
  return { ...sealed, nonceReflection: 'unattested', reasonFacts }
}

/** Name the script's own pages the host could not arm (`hint`, empty: none) when a sweep judged in their place heard nothing. */
export function withUnarmedPages(
  sealed: SealedBrowserExecRound,
  hint: string,
): SealedBrowserExecRound {
  if (sealed.kind !== 'armed' || hint === '') return sealed
  const reasonFacts = (reason: string): string | null => {
    const facts = sealed.reasonFacts(reason)
    if (reason !== BINDING_NOT_INVOKED) return facts
    return [...(facts === null ? [] : [facts]), hint].join('; ')
  }
  return { ...sealed, reasonFacts }
}
