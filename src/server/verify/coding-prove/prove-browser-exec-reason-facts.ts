/**
 * Raw host facts the `browser_exec` settlement words behind a kernel reason (`layer: verify`): the binding install, the
 * probe page's raw reflection and its passive subresources. Wording only: no verdict reads them.
 */
import type { RuntimeBrowserSubresources } from '../../core/ports/kovo-scan-runtime.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'

/**
 * Passive subresource gate facts of each recorded navigation (keyed by its frozen round record, so they live and die
 * with the round's `browserAttestations`).
 */
const navigationSubresources = new WeakMap<BrowserAttestationRecord, RuntimeBrowserSubresources>()

export const recordNavigationSubresources = (
  rec: BrowserAttestationRecord,
  subresources: RuntimeBrowserSubresources,
): void => void navigationSubresources.set(rec, subresources)

/**
 * Raw host facts of the probe page's subresources: the parsed document's size, every origin a subrequest was refused
 * to (a refused `<script src>` / stylesheet never ran, so a widget it initialises never rendered the sink) and the
 * pinned third-party code that did run. Empty when the port reported none.
 */
function subresourceFacts(probe: BrowserAttestationRecord): string {
  const facts = navigationSubresources.get(probe)
  if (facts === undefined) return ''
  const denied = facts.denied.map(d => `${d.origin} x ${d.count}`).join(', ')
  const pinned = facts.pinned.map(p => `${p.href} sha256:${p.sha256}`).join(', ')
  // Best-effort CDP initiator split of the refused requests (parser-inserted markup vs script-inserted loaders).
  const initiators = facts.deniedInitiators
    ? ` subresourceDeniedInitiators=[${facts.deniedInitiators
        .map(d => `${d.origin} parser:${d.parser} script:${d.script} other:${d.other}`)
        .join(', ')}]`
    : ''
  return (
    `probeDocumentBytes=${facts.documentBytes ?? 'none'} ` +
    `subresourceDenied=[${denied}]${initiators} subresourcePinned=[${pinned}]`
  )
}

/**
 * Raw host facts behind a kernel reason: the failed install of an absent probe binding, or a `binding_not_invoked`
 * page's raw reflection and subresource metrics.
 */
export function kernelReasonFacts(reason: string, probe: BrowserAttestationRecord): string | null {
  if (probe.binding.kind === 'failed')
    return `bindingInstall=${probe.binding.reason} (${probe.binding.detail})`
  if (reason !== 'binding_not_invoked') return null
  // Host-computed: whether the armed nonce reached the probe page's live markup (both answers are stated).
  const reflection = probe.renderedMarkupCarriesNonce ? 'rawReflection=true' : 'rawReflection=false'
  return [reflection, subresourceFacts(probe)].filter(Boolean).join(' ')
}
