/**
 * Host-derived judged class of a `browser_exec` probe (`layer: verify`): the round's attributable planting write and
 * the kernel `vulnClass` it implies. One derivation shared by the settlement judge and its pre-kernel reflected
 * inert-mint gate, so both always agree on whether a round is judged stored or reflected.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import {
  bindPlantingWriteViewer,
  findHandlePlantingWrites,
  originatingPlantingWrites,
} from './prove-browser-planting-write.ts'
import type {
  BrowserAttestationRecord,
  BrowserExecNonceMintRecord,
  RoundState,
} from './prove-round-state.ts'

/**
 * The navigation delivered the variant input: a URL the script drove (start or `navigate` step), a host wire-tap
 * document-load hop (a server redirect it followed), or a value it typed carries the nonce. Past the start URL, the
 * trailing `navigatedUrls` entry is the page's own current URL (`page.url()`), which page script rewrites at will
 * (`history.replaceState`), so it never counts as delivery: only host-driven or wire-observed URLs do.
 */
export const carriesNonceOf = (
  rec: BrowserAttestationRecord,
  mint: BrowserExecNonceMintRecord,
): boolean => {
  const carries = (u: string) => u.includes(mint.nonce) || u.includes(mint.handle)
  // The start URL always counts (the script drove it); past it, the trailing page-reported URL never does.
  const [start, ...after] = rec.navigatedUrls
  return (
    rec.stepsCarryNonce ||
    [start, ...after.slice(0, -1)].some(carries) ||
    (rec.documentLoad?.hops ?? []).some(h => carries(h.url))
  )
}

export const XSS_STORED = 'xss_stored'

/**
 * Host-derived kernel class (bh-proof-9499a8723-18). Stored writer / viewer separation follows from how the variant input
 * reached the probe page, never from the script's claim: a host-observed planting write (accepted, handle-carrying,
 * non-read, recorded before the probe started) or a probe that executed the nonce without its own navigation
 * carrying it (the variant input came from persisted state) is judged `xss_stored`, so a script-supplied `xss_dom` /
 * `xss_reflected` can never let a writer confirm by rendering its own stored input. Otherwise the claim stands.
 */
function kernelVulnClassOf(claimed: string, planted: boolean, probeCarriesNonce: boolean): string {
  return planted || !probeCarriesNonce ? XSS_STORED : claimed
}

type RoundExchange = RoundState['exchanges'][number]

/**
 * Planting writes (`findHandlePlantingWrites`, the sweep's own primitive): host-ordered before the probe started,
 * carried the minted handle, decoded as a non-read operation and committed 2xx or PRG. A refused or read hop stored
 * nothing, so it never names the writer. `ambiguous` = originating writes by several actors (writer unattributable).
 */
export function plantingWriteOf(
  state: RoundState,
  probe: BrowserAttestationRecord,
  mint: BrowserExecNonceMintRecord,
):
  | { readonly kind: 'ambiguous' }
  | { readonly kind: 'resolved'; readonly write: RoundExchange | undefined } {
  const committed = findHandlePlantingWrites(state.exchanges, probe.priorExchangeCount, mint.handle)
  // A later write re-submitting the nonce the server already served its actor is an echo, not a second plant.
  const planted = originatingPlantingWrites(state.exchanges, committed, mint)
  const actors = planted.map(w => `${w.exchange.actorPersona}\0${w.exchange.credentialFingerprint}`)
  if (new Set(actors).size > 1) return { kind: 'ambiguous' }
  // A PRG write binds only a distinct-principal render (a self-render may be a validation flash). The sweep already
  // emitted its PRG-bound counter when it bound this write, so the judge does not count it again.
  const write = planted
    .filter(w => bindPlantingWriteViewer(w, probe.persona, () => undefined).kind === 'bound')
    .at(-1)?.exchange
  return { kind: 'resolved', write }
}

/** The host-derived kernel class of the judged probe (`kernelVulnClassOf` over the script's claim). */
export function judgedVulnClassOf(
  state: RoundState,
  input: ProofScriptInput,
  probe: BrowserAttestationRecord,
  mint: BrowserExecNonceMintRecord,
  write: RoundExchange | undefined,
): string {
  const claimed = String(effectiveProveArgs(state.bindings)['vulnClass'] ?? input.oracle)
  return kernelVulnClassOf(claimed, write !== undefined, carriesNonceOf(probe, mint))
}
