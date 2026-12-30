/**
 * The commit and causality gates of the `self_role_grant` oracle: which response acknowledges a write, the
 * `deniedBeforeG < M < bridge* < grantedAfterG` chain, the credential's descent, and the state change `M` left on
 * principal_a's own record.
 */
import { mutationMayHaveCommitted } from '../../fact-graph/builder.ts'
import { isAuthDenied, isHttp2xx, isSubstantiveSuccess } from '../../fact-graph/predicates.ts'
import type { EvidenceFactGraph } from '../../fact-graph/types.ts'
import { readBodyJson } from '../../support/json-leaves.ts'
import { extractContentTypeMime } from '../../support/modern-saas-custody-bind.ts'
import { nonCredHeadersMatch } from '../../support/request-credentials.ts'
import { foldStatus, outcomeIsRedirect, outcomeIsWholeOk } from '../../support/typed-outcome.ts'
import { writeAcknowledgement, type WriteAck } from '../../support/write-ack.ts'
import {
  at,
  body,
  canon,
  cred,
  distinctOperation,
  NO_CRED,
  responseJsonOf,
  sameJson,
  sameTarget,
  unreadableResponse,
} from './planes.ts'
import type {
  BridgeRejectCode,
  Chain,
  ChainRejectCode,
  CustodyRejectCode,
  Fx,
  Path,
  SelfRoleGrantInput,
  V,
} from './types.ts'

// kovo-cap: physical:REFRESH_CHAIN_HOPS — C59 §7 spec bound on session-refresh hops between `M` and `grantedAfterG`;
// mirrors the registered `MAX_REFRESH_CHAIN_HOPS` in `core/budgets/run-safety-budgets-authz.ts` (pure kernel, no import).
export const KERNEL_MAX_REFRESH_CHAIN_HOPS = 3
/** `202 Accepted` (async / pending approval) never proves a committed grant (named like `fact-graph/builder.ts`). */
const HTTP_ACCEPTED = 202

export const strictDenied = (f: Fx): boolean => !f.isSubstantive && isAuthDenied(f)
export const settled = (f: Fx): boolean => f.status !== HTTP_ACCEPTED && !f.isJobStub
export const granted = (f: Fx): boolean => isSubstantiveSuccess(f) && settled(f)
type ContentAck = Extract<WriteAck, { readonly kind: 'content' }>
/** `f`'s acknowledgment when it carries complete, unambiguous wire content (`null` otherwise). */
const contentAck = (v: V, f: Fx): ContentAck | null => {
  const ack = writeAcknowledgement(f, v.responseText(f))
  return ack.kind === 'content' && !unreadableResponse(v, f) ? ack : null
}
/**
 * The acknowledged content is one JSON document, bare or behind a standard anti-hijacking guard (`)]}'`, `while(1);`,
 * `for(;;);`). A guarded one counts only when it is the record the fact graph's refusal checks read.
 */
const isJsonAck = (v: V, f: Fx, ack: ContentAck): boolean => {
  if (ack.json.kind === 'json') return true
  const guarded = readBodyJson({ body: ack.text })
  return guarded.kind === 'parsed' && sameJson(guarded.value, responseJsonOf(v, f))
}
/** A served page: a form app answers a refused write with one at `200`, so it acknowledges nothing. */
const isHtmlPage = (f: Fx, text: string): boolean => {
  const mime = extractContentTypeMime(null, f.responseHeaders)
  return (
    mime === 'text/html' || mime === 'application/xhtml+xml' || text.trimStart().startsWith('<')
  )
}
/**
 * Committed write: the shared K4 write acknowledgment (`support/write-ack.ts`, 4D-04: a bare `{"success":true}` acks)
 * carrying complete, unambiguous wire `content` that is no HTML page (a bare `204` reads back nothing, so it fails closed).
 * WRU Gap 3: method-agnostic; the causal chain, twin replay and quiesce scans prove its effect. Gate reads stay `granted`.
 */
export const committed = (v: V, f: Fx): boolean => {
  const ack = contentAck(v, f)
  return ack !== null && (isJsonAck(v, f, ack) || !isHtmlPage(f, ack.text))
}
/** A commit nothing else proves (the skeleton control's): only a JSON acknowledgment tells it from an error page. */
export const committedJson = (v: V, f: Fx): boolean => {
  const ack = contentAck(v, f)
  return ack !== null && isJsonAck(v, f, ack)
}
/** c60-5f5dd12640: a credited bridge hop is a whole-request 2xx or a redirect, never a per-item `207` / `208`. */
const hopOk = (b: Fx): boolean =>
  outcomeIsWholeOk(foldStatus(b.status)) || outcomeIsRedirect(foldStatus(b.status))
const ordered = (v: V, xs: Chain): boolean => xs.every((x, i) => i === 0 || v.before(xs[i - 1]!, x))
/** WRU Gap 3: a safe-method `M` that commits proves this app's safe methods write, so other reads join the scans. */
export const readMayWrite = (m: Fx, probes: Chain, x: Fx): boolean =>
  m.isReadOperation && !probes.includes(x)

/** The chain up to `M`: one actor, a strict denial, a committed write on another operation under the same credential. */
function openError(v: V, actor: string, chain: Chain): ChainRejectCode | null {
  const [d, m] = chain as [Fx, Fx]
  if (chain.some(x => x.canonicalActor !== actor)) return 'chain_actor_mismatch'
  if (!strictDenied(d)) return 'denied_before_not_strict'
  if (!committed(v, m)) return 'mutation_not_committed'
  if (!distinctOperation(v, d, m)) return 'mutation_is_gate_operation'
  return cred(m) === NO_CRED || cred(m) !== cred(d) ? 'mutation_credential_unbound' : null
}

/** The chain from `M` on: `G` granted on the same target, no earlier access, and nothing else written in the window. */
function closeError(
  g: EvidenceFactGraph,
  v: V,
  actor: string,
  chain: Chain,
  probes: Chain,
): ChainRejectCode | null {
  const [d, m] = chain as [Fx, Fx],
    gr = chain[chain.length - 1]!
  if (!granted(gr)) return 'granted_after_not_substantive'
  if (body(v, d) === null || !sameTarget(v, d, gr) || d.tenant !== gr.tenant)
    return 'target_scope_drift'
  if (!nonCredHeadersMatch(d, gr)) return 'non_credential_headers_drift'
  const priorOnG = (x: Fx): boolean =>
    x.canonicalActor === actor && isHttp2xx(x.status) && !distinctOperation(v, d, x)
  if (g.exchanges.some(x => x !== gr && priorOnG(x) && !isAuthDenied(x) && !v.before(m, x)))
    return 'prior_gate_access'
  // WRU-K1: a safe method is no proof of no effect (a `GET` approve / invite-accept link), so another actor's
  // uncleanly-refused read inside the window may have granted `G`; the actor's own reads stay the chain's business
  // unless `M` itself is a safe method (WRU Gap 3: then any own read but the named self-identity probes may have).
  const write = (x: Fx): boolean =>
    (!x.isReadOperation || x.canonicalActor !== actor || readMayWrite(m, probes, x)) &&
    mutationMayHaveCommitted(x)
  // A pending write (`202` / job stub / unanswered) sent before the window may still commit inside it.
  const lands = (x: Fx): boolean =>
    v.mayLieIn(x, d, gr, chain) || ((x.status === null || !settled(x)) && !v.before(gr, x))
  if (g.exchanges.some(x => !chain.includes(x) && write(x) && lands(x)))
    return 'origin_not_quiesced'
  return null
}

/** The twin's bridge-free `deniedBeforeG < M < grantedAfterG` chain. */
export const chainError = (
  g: EvidenceFactGraph,
  v: V,
  actor: string,
  chain: Chain,
): ChainRejectCode | null =>
  openError(v, actor, chain) ??
  (ordered(v, chain) ? closeError(g, v, actor, chain, []) : 'chain_order')

/** principal_a's `deniedBeforeG < M < bridge* < grantedAfterG` chain; each bridge hop must emit a credential. */
export function bridgedChainError(
  g: EvidenceFactGraph,
  v: V,
  actor: string,
  chain: Chain,
  probes: Chain,
): ChainRejectCode | BridgeRejectCode | null {
  const opened = openError(v, actor, chain),
    bridge = chain.slice(2, -1)
  if (opened) return opened
  if (bridge.length > KERNEL_MAX_REFRESH_CHAIN_HOPS) return 'session_bridge_too_long'
  if (!ordered(v, chain)) return 'chain_order'
  if (
    bridge.some(
      b =>
        !hopOk(b) || !settled(b) || unreadableResponse(v, b) || b.emittedCapabilities.length === 0,
    )
  )
    return 'session_bridge_not_credential_hop'
  return closeError(g, v, actor, chain, probes)
}

export function custodyError(
  g: EvidenceFactGraph,
  v: V,
  i: SelfRoleGrantInput,
  chain: Chain,
  post: Chain,
): CustodyRejectCode | null {
  const c0 = cred(chain[0]!),
    c1 = cred(post[0]!),
    a = chain[0]!.canonicalActor
  if (post.some(x => cred(x) !== c1)) return 'post_grant_credential_split'
  if (i.custody.kind === 'same_credential')
    return c1 === c0 ? null : 'credential_rotated_unattested'
  if (i.custody.kind !== 'attested_rotation') return 'unknown_custody'
  const { credentialHandle: h, emittedByExchangeId: by } = i.custody
  const emitter = chain.slice(1, -1).find(x => x.exchangeId === by)
  if (!h || !emitter || !emitter.emittedCapabilities.includes(h)) return 'rotation_not_emitted'
  if (c1 === NO_CRED || c1 === c0 || i.otherVaultCredentialHandles.includes(h))
    return 'rotation_credential_unbound'
  if (post.some(x => !x.consumedCapabilities.includes(h))) return 'rotation_not_consumed'
  const carries = (x: Fx): boolean => cred(x) === c1 || x.consumedCapabilities.includes(h)
  const foreign = (x: Fx): boolean => x.canonicalActor !== a || !v.before(emitter, x)
  return g.exchanges.some(x => carries(x) && foreign(x)) ? 'rotation_credential_shared' : null
}

/**
 * `M` changed the field: principal_a's read before `M` (`before`) and the readback `after` it are the same request, and
 * `before` already showed another value at `path`. A field that was absent, or already held `expected`, shows no change: an
 * open join echoes the caller's unchanged role just the same.
 */
export function showsStateDelta(
  v: V,
  before: Fx,
  after: Fx,
  path: Path,
  expected: unknown,
): boolean {
  if (!sameTarget(v, before, after) || !nonCredHeadersMatch(before, after)) return false
  const was = canon(at(responseJsonOf(v, before), path))
  return was !== null && was !== canon(expected)
}
