/**
 * Host-derived judged class of a `browser_exec` probe (`layer: verify`): the round's attributable planting write and
 * the kernel `vulnClass` it implies. One derivation shared by the settlement judge and its pre-kernel reflected
 * inert-mint gate, so both always agree on whether a round is judged stored or reflected.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { sinkNoncePlaneMayCarry } from '../../core/http/sink-nonce-plane.ts'
import { assertNever } from '../../run-status.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { browserPrincipalOf, type BrowserCredentialOf } from './prove-browser-principal.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import {
  bindPlantingWriteViewer,
  findHandlePlantingWrites,
  originatingPlantingWrites,
} from './prove-browser-planting-write.ts'
import {
  nonceReleaseFactOf,
  type NonceBreach,
  type NonceBreachSender,
  type NonceRecipient,
  type NonceReleaseFact,
} from './prove-handle-subst.ts'
import type {
  BrowserAttestationRecord,
  BrowserExecNonceMintRecord,
  RoundState,
} from './prove-round-state.ts'

/**
 * The navigation delivered the variant input: a URL it committed (the start URL included), a host wire-tap document-load
 * hop (a server redirect it followed), or a value it typed may carry the nonce, in any encoding. The page's own current
 * URL (`finalPageUrl`) never counts: page script rewrites it at will (`history.replaceState`).
 */
export const carriesNonceOf = (
  rec: BrowserAttestationRecord,
  mint: BrowserExecNonceMintRecord,
): boolean => {
  const carries = (u: string) => u.includes(mint.handle) || sinkNoncePlaneMayCarry(u, mint.nonce)
  return (
    rec.stepsCarryNonce ||
    rec.committedUrls.some(carries) ||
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
 * carried the minted handle, decoded as a non-read operation and committed (`plantingWriteCommitOf`). A refused or read hop stored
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
  // A PRG or WebSocket write binds only a distinct-principal render (a self-render may be a validation flash). The sweep already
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

/** Why the cited write is not provably the only way the nonce left the host. */
export type NonceEgressGap =
  | NonceBreach['reason']
  | 'released_to_other_principal'
  | 'cross_site_route_carried_nonce'

/** `sealed`: every release of the nonce before it executed went to the cited write's own writer. */
export type StoredNonceEgress =
  | { readonly kind: 'sealed'; readonly releases: readonly NonceReleaseFact[] }
  | { readonly kind: 'unsealed'; readonly reason: NonceEgressGap }

/**
 * Provably one principal: the same persona, or two that rode one credential. A jar is only ever itself, because it may be
 * signed in as anyone.
 */
function samePrincipal(
  a: NonceRecipient,
  b: NonceRecipient,
  credentialOf: BrowserCredentialOf,
): boolean {
  if (a.kind === 'jar') return b.kind === 'jar' && a.jarId === b.jarId
  if (a.kind !== 'persona' || b.kind !== 'persona') return a.kind === b.kind
  if (a.persona === b.persona) return true
  const x = browserPrincipalOf(a.persona, credentialOf, a.credentialFingerprint)
  const y = browserPrincipalOf(b.persona, credentialOf, b.credentialFingerprint)
  return (
    x.kind === 'attested' &&
    y.kind === 'attested' &&
    x.credentials.some(c => y.credentials.includes(c))
  )
}

/** Why `release` leaves another way the nonce could have reached the viewer (`null`: it is the writer's own, and landed). */
function gapOf(
  release: NonceReleaseFact,
  writer: NonceRecipient,
  credentialOf: BrowserCredentialOf,
): NonceEgressGap | null {
  if (release.recipient.kind === 'cross_site_page') return 'cross_site_route_carried_nonce'
  if (!samePrincipal(writer, release.recipient, credentialOf)) return 'released_to_other_principal'
  switch (release.via) {
    // The writer's own page may hold what was typed into it; a hop or frame that takes it off the ledger is a breach.
    case 'page_url':
    case 'page_value':
    case 'cross_site':
      return null
    case 'http':
    case 'ws':
    case 'page_replay':
      return release.settledExchangeId === null ? 'unrecorded_nonce_release' : null
    default:
      return assertNever(release.via, 'NonceReleaseFact via')
  }
}

/**
 * The breach is a static resource (an avatar URL that repeats the stored name) the judged page itself asked for once its
 * document was answered: that document already held whatever executed, so the request planted nothing in it.
 */
function askedByJudgedDocument(
  sender: Extract<NonceBreachSender, { kind: 'page' }>,
  probe: BrowserAttestationRecord,
): boolean {
  const judged = probe.documentLoad?.hops.at(-1)?.exchangeId ?? null
  return judged !== null && sender.documentRef === judged && sender.persona === probe.persona
}

/**
 * Whether the host can account for every hand-over of the stored round's nonce. Only a release or breach sent up to the
 * judged execution counts: a later one cannot have caused it. A breach of a page the host cannot name always counts.
 */
export function storedNonceEgressOf(
  state: RoundState,
  probe: BrowserAttestationRecord,
  mint: BrowserExecNonceMintRecord,
  write: RoundExchange,
  credentialOf: BrowserCredentialOf,
): StoredNonceEgress {
  const executedAtMs = probe.callback?.attestedAtMs ?? Number.POSITIVE_INFINITY
  const beforeExecution = (sentAtMs: number): boolean => sentAtMs <= executedAtMs
  const releases = state.nonceEgress.releases
    .filter(r => r.handle === mint.handle && beforeExecution(r.releasedAtMs))
    .map(nonceReleaseFactOf)
  const { actorPersona: persona, credentialFingerprint } = write
  // The write's own release tells a jar from the anonymous persona; a write the script handed nothing to has none.
  const writer: NonceRecipient =
    releases.find(r => r.settledExchangeId === write.exchangeId)?.recipient ??
    (persona === ANONYMOUS_PERSONA
      ? { kind: 'anonymous' }
      : { kind: 'persona', persona, credentialFingerprint: credentialFingerprint ?? null })
  for (const release of releases) {
    const reason = gapOf(release, writer, credentialOf)
    if (reason !== null) return { kind: 'unsealed', reason }
  }
  const breach = state.nonceEgress.breaches.find(
    ({ handle, sender, sentAtMs }) =>
      handle === mint.handle &&
      (sender.kind === 'unattributed' ||
        (beforeExecution(sentAtMs) && !askedByJudgedDocument(sender, probe))),
  )
  return breach === undefined
    ? { kind: 'sealed', releases }
    : { kind: 'unsealed', reason: breach.reason }
}

/** What the host saw, and the one next step, for a round whose nonce another channel could have delivered. */
export function nonceEgressHint(reason: NonceEgressGap): string {
  const seen = ((): string => {
    switch (reason) {
      case 'released_to_other_principal':
        return 'another user, page or kovo.jar() was also handed the browserExecNonce before it executed'
      case 'cross_site_route_carried_nonce':
        return 'a kovo.crossSite() route or page was also handed the browserExecNonce before it executed'
      case 'unrecorded_nonce_release':
        return (
          'a request or WebSocket that may have carried the browserExecNonce has no recorded exchange (it was refused, ' +
          'aborted or failed, or a page sent binary or unattributable socket frames after the nonce was typed into it)'
        )
      case 'recorded_frame_carried_nonce':
        return "a page's own WebSocket also sent the app text that may hold the browserExecNonce, in any encoding, before it executed"
      case 'uncommitted_hop_carried_nonce':
        return (
          'a page sent a request that may have carried the browserExecNonce and that no recorded exchange shows as text (binary ' +
          'body, repeated query key, no answer or a static file)'
        )
      default:
        return assertNever(reason, 'NonceEgressGap')
    }
  })()
  return (
    `The planting write may not be the only source of the executed payload: ${seen}. Mint a fresh browserExecNonce and send ` +
    'it once, as one user, in one user.fetch(<write url>, <init>); then only open the page as the viewer.'
  )
}
