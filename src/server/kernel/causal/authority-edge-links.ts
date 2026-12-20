/**
 * PGI W1.8 (split from `./authority-edge.ts`): the causal authority edge's two link readings and the pure value-plane
 * helpers they share with the edge. Pure k2 leaf, veto polarity only:
 *   - `unattestedLink`: B4 H2 (`authority_unattested_link`, `cross_tenant` only): a pre-run cross-tenant link;
 *   - `outsiderLink`: W1.7 `authority_outsider_linked`: a third-tenant candidate tied to the prober side.
 *
 * The inputs are structural (`LinkEdgeInput`, `LinkCandidate`, `LinkHop`), so the edge's own types satisfy them and this
 * module never imports `./authority-edge.ts` (no import cycle). Imports only `./grant-window.ts` types, the pure
 * `support/wire-identity-floor.ts` floor (H2 reading 2) and the pure `support/value-provenance.ts` canary floor (W1.9
 * `inRunOf`), so it adds no member to the kernel file SCC.
 */
import { isHighEntropyTenancyCanary } from '../support/value-provenance.ts'
import { isWireIdentityValue } from '../support/wire-identity-floor.ts'
import type { GrantHopSent } from './grant-window.ts'

function unreachable(x: never): never {
  throw new Error(`authority-edge-links: unhandled variant ${JSON.stringify(x)}`)
}

const EMPTY: ReadonlySet<string> = new Set()

/** Every value a request may carry (`held` plus decoder `readings`); `null` = blind. Veto polarity only. */
export function relayPlane(sent: GrantHopSent): ReadonlySet<string> | null {
  switch (sent.kind) {
    case 'blind':
      return null
    case 'read':
      return new Set([...sent.held, ...sent.readings])
    default:
      return unreachable(sent)
  }
}

/** Values the request literally carried (a blind request held nothing). Exemption polarity only. */
function heldPlane(sent: GrantHopSent): ReadonlySet<string> {
  switch (sent.kind) {
    case 'blind':
      return EMPTY
    case 'read':
      return sent.held
    default:
      return unreachable(sent)
  }
}

const isAsciiDigits = (s: string): boolean => {
  if (s.length === 0) return false
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c < 48 || c > 57) return false
  }
  return true
}

const isShortDecimal = (v: string): boolean => v.length <= 3 && isAsciiDigits(v)

/** Identity fold: NFKC, lower case, and decimal zero-padding stripped. Folding only merges, so it only adds vetoes. */
export function foldIdentity(v: string): string {
  const s = v.normalize('NFKC').toLowerCase()
  if (!isAsciiDigits(s)) return s
  let i = 0
  while (i < s.length - 1 && s.charCodeAt(i) === 48) i++
  return s.slice(i)
}

/** Two value planes may share a candidate; a blind plane shares whenever the other may hold one (fail closed). */
function mayShare(a: readonly string[] | null, b: readonly string[] | null): boolean {
  if (a === null) return b === null || b.length > 0
  if (b === null) return a.length > 0
  const bs = new Set(b)
  return a.some(v => bs.has(v))
}

export const candidatesOf = (
  values: ReadonlySet<string> | null,
  exempt: (v: string) => boolean,
): string[] | null => (values === null ? null : [...values].filter(v => !exempt(v)))

/** Union of two planes (`null` if either is blind). */
export function unionPlane(
  a: ReadonlySet<string> | null,
  b: ReadonlySet<string> | null,
): ReadonlySet<string> | null {
  return a === null || b === null ? null : new Set([...a, ...b])
}

interface Sealed {
  readonly id: string
}

/** Request path segment readings (index = segment); the only request slot plane the link readings compare. */
interface LinkPathSlots {
  readonly path: readonly ReadonlySet<string>[]
}

/** The planes of one sealed exchange the link readings compare. */
interface LinkExchange extends Sealed {
  readonly sent: GrantHopSent
  readonly requestPath: LinkPathSlots
  readonly issued: ReadonlySet<string> | null
}

/** A non-prober candidate as the link readings read it (`AuthorityCandidate` satisfies it). */
interface LinkCandidate extends LinkExchange {
  readonly actor: { readonly grantor: 'owner' | 'outsider' | 'null' }
  readonly refusal: 'clean_refusal' | 'may_have_taken_effect'
}

/** A non-probe prober hop as the link readings read it (`AuthorityProberHop` satisfies it). */
interface LinkHop extends LinkExchange {
  readonly refusal: 'clean_refusal' | 'may_have_taken_effect'
  readonly operation: 'read' | 'write'
}

/** The slice of `AuthorityEdgeInput` the link readings read. */
interface LinkEdgeInput {
  readonly anchor: Omit<LinkExchange, 'requestPath'>
  readonly probe: LinkExchange
  readonly candidates: readonly LinkCandidate[]
  readonly proberHops: readonly LinkHop[]
  readonly hostMinted: ReadonlySet<string>
  readonly probedObjectIds: ReadonlySet<string>
}

/** The edge's sealed reads the link readings share (order, identity hit, first sighting, in-run seed). */
interface LinkReads {
  readonly before: (a: Sealed, b: Sealed) => boolean
  readonly identityHit: (values: ReadonlySet<string> | null) => boolean
  readonly sightedBefore: (v: string, w: Sealed) => boolean
  readonly inRun: (v: string) => boolean
}

/**
 * W1.9 the one in-run seed predicate (exemption polarity) the link readings and the edge's `hostExempt` share: a value
 * is an in-run seed when the mint ledger holds it (`hostMinted`: this run's `victim_seed` / `attacker_mutation` draws
 * only, never a `victim_baseline_id` or `grant_seed`), or when it is a high-entropy host-format tenancy canary that the
 * anchor or an owner candidate's request literally held (`held`, never decoder `readings`) before any other sealed
 * exchange's response surely issued it (first sighting): the owner side planted it, so it is an earlier round's own
 * seed absent from this run's ledger, never a handed-over link. A baseline id, a low-entropy or a blind-plane value is
 * never in run (fail closed).
 */
export function inRunOf(
  input: Pick<LinkEdgeInput, 'anchor' | 'candidates' | 'hostMinted'>,
  sightedBefore: (v: string, w: Sealed) => boolean,
): (v: string) => boolean {
  const planters = [input.anchor, ...input.candidates.filter(w => w.actor.grantor === 'owner')]
  return v =>
    input.hostMinted.has(v) ||
    (isHighEntropyTenancyCanary(v) &&
      planters.some(w => heldPlane(w.sent).has(v) && !sightedBefore(v, w)))
}

/**
 * W1.9 `outsiderLink` identity-token floor (Residual Heuristic (Debt), veto readings beside the existing rules only): a
 * value with no decimal digit and no `@` shorter than 16 characters (a JSON boolean `true`, a plain field word
 * `description`) is no identity token, so it is no tie. Deliberately not `isWireIdentityValue`: an opaque decimal
 * (`1234`) stays a tie. Deletion trigger: `FRESH_TENANTS_UNATTESTED` retirement.
 */
const isIdentityToken = (v: string): boolean => /[\d@]/.test(v) || v.length >= 16

/**
 * B4 H2 (`cross_tenant` only), two veto-polarity readings of one premise (a pre-run cross-tenant link):
 *  1. an owner candidate that may have taken effect and is not surely after the probe carries an attested prober
 *     identity in a readable request or response (an owner directory read is link evidence, never an exoneration; a cut
 *     response is left to reading 2, so this reading only ever adds vetoes);
 *  2. a non-refused, non-probe prober hop was volunteered a value (one its own request did not send) that the anchor
 *     (either plane) or such an owner candidate's request also carries. A cut prober response may hold any value the
 *     anchor carries. A hop surely after the probe is no exception (beyond a re-read probe target id, below): nothing
 *     on the wire proves its value was born in the proof (fail closed).
 *
 * Reading 2 exempts (b1.3) a value the hop re-read as the claimed leak (`sameClaimedLeak`): a non-refused read hop
 * whose request-path leaf a pre-anchor owner exchange freshly server-issued before it (first sighting, never sent by
 * that owner), for a value the probe response also discloses and no owner request (anchor included) may hold.
 *
 * Reading 2 compares identity folds (NFKC, case, decimal zero-padding) of both sides, so it only over-matches. Its
 * exemptions are exact: in-run seeds (`inRunOf`: host mints and owner-planted canaries) on either side; on the
 * volunteered side only, the hop's own request values, the claimed-leak re-read, and a bound probe target id
 * (`probedObjectIds`) the probe's own request held when the hop is surely after the probe (it re-reads what the probe
 * already addressed). A probe target id the anchor or an owner
 * candidate carries is never exempt on the carried side: a prober hop volunteered it before the probe is a link.
 *
 * Residual Heuristic (Debt): reading 2 counts only volunteered values that pass the `isWireIdentityValue` floor
 * (`support/wire-identity-floor.ts`: baseline object ids, host-format canaries and concrete mailboxes, never dotted
 * enum codes, SCREAMING_SNAKE constants or release versions; reading 1 and the anchor rule stay unfiltered). Deletion
 * trigger: `FRESH_TENANTS_UNATTESTED` retirement (a runner that attests fresh tenants retires reading 2's shared-value
 * premise).
 */
export function unattestedLink(
  input: LinkEdgeInput,
  reads: LinkReads,
): { readonly exchangeId: string; readonly why: string } | null {
  const { before, identityHit, sightedBefore, inRun } = reads
  const { anchor, probe } = input
  const owners = input.candidates.filter(
    w => w.actor.grantor === 'owner' && w.refusal === 'may_have_taken_effect' && !before(probe, w),
  )
  for (const w of owners) {
    const sent = relayPlane(w.sent)
    if ((sent !== null && identityHit(sent)) || (w.issued !== null && identityHit(w.issued)))
      return {
        exchangeId: w.id,
        why: `owner exchange carries an attested prober identity: run-wide grant ${w.id}`,
      }
  }
  const folded = (vs: string[] | null): string[] | null =>
    vs === null ? null : vs.map(foldIdentity)
  const carried = [
    unionPlane(relayPlane(anchor.sent), anchor.issued),
    ...owners.map(w => relayPlane(w.sent)),
  ].map(o => folded(candidatesOf(o, inRun)))
  const probeHeld = heldPlane(probe.sent)
  const ownerRequests = [
    anchor.sent,
    ...input.candidates.filter(w => w.actor.grantor === 'owner').map(w => w.sent),
  ].map(relayPlane)
  const ownerMayHold = (v: string): boolean => ownerRequests.some(r => r === null || r.has(v))
  // A pre-anchor owner exchange freshly server-issued the hop's request-path leaf before the hop was sent.
  const leafMintedForHop = (h: LinkHop): boolean => {
    const leaf = h.requestPath.path.at(-1)
    if (leaf === undefined) return false
    return [...leaf].some(l =>
      owners.some(w => {
        const sent = relayPlane(w.sent)
        return (
          w.issued !== null &&
          w.issued.has(l) &&
          sent !== null &&
          !sent.has(l) &&
          !sightedBefore(l, w) &&
          before(w, anchor) &&
          before(w, h)
        )
      }),
    )
  }
  for (const h of input.proberHops) {
    if (h.id === probe.id || h.refusal === 'clean_refusal') continue
    const own = heldPlane(h.sent)
    const leakRead = h.operation === 'read' && leafMintedForHop(h)
    const sameClaimedLeak = (v: string): boolean =>
      leakRead && probe.issued !== null && probe.issued.has(v) && !ownerMayHold(v)
    // W1.7: no undischarged candidate straddles the hop (each is refused, surely before the probe or surely after `h`).
    const afterProbe =
      before(probe, h) &&
      input.candidates.every(w => w.refusal === 'clean_refusal' || before(w, probe) || before(h, w))
    const reReadTarget = (v: string): boolean =>
      afterProbe && input.probedObjectIds.has(v) && probeHeld.has(v)
    const volunteered = folded(
      candidatesOf(
        h.issued,
        v =>
          inRun(v) ||
          own.has(v) ||
          sameClaimedLeak(v) ||
          reReadTarget(v) ||
          !isWireIdentityValue(v),
      ),
    )
    if (carried.some(c => mayShare(volunteered, c)))
      return {
        exchangeId: h.id,
        why: `prober hop ${h.id} was volunteered a value an owner exchange carries: run-wide grant ${h.id}`,
      }
  }
  return null
}

/**
 * W1.7 `authority_outsider_linked` (veto polarity, identity folds, host mints exempt): a third-tenant candidate is tied
 * to the prober side when
 *  - its request carries a value (W1.8 b: never a 1-3 digit decimal) issued to the prober side (the probe's or a prober
 *    hop's response; a cut response may hold anything), except one it carries at the very path segment index where the
 *    probe's own request holds it (a third-tenant replay of the probe's target); or
 *  - its response issues a value (never a 1-3 digit decimal) the probe or a prober hop not surely before `w` presents (a
 *    blind request may present anything; a value the prober presented before `w` was sent was never handed over by `w`).
 * An enumerable 1-3 digit decimal (`/roles/1`, a short user id `7`) is no tie on either reading: it collides by chance.
 * W1.9: in-run seeds (`inRunOf`) are exempt on both sides, and the `w` side counts only identity tokens
 * (`isIdentityToken`: a JSON boolean or a plain field word is no tie; `1234` still is).
 */
export function outsiderLink(
  input: LinkEdgeInput,
  w: LinkCandidate,
  { sent, issued }: { readonly sent: ReadonlySet<string>; readonly issued: ReadonlySet<string> },
  { before, inRun }: Pick<LinkReads, 'before' | 'inRun'>,
): string | null {
  const { probe, proberHops } = input
  const tie = (v: string): boolean => !inRun(v) && !isShortDecimal(v) && isIdentityToken(v)
  const fold = (vs: string[] | null): string[] | null => (vs === null ? null : vs.map(foldIdentity))
  const atProbeIndex = (v: string): boolean =>
    w.requestPath.path.some((slot, k) => slot.has(v) && probe.requestPath.path[k]?.has(v) === true)
  const proberIssued = proberHops.reduce((acc, h) => unionPlane(acc, h.issued), probe.issued)
  const carried = fold([...sent].filter(v => tie(v) && !atProbeIndex(v)))
  if (mayShare(carried, fold(candidatesOf(proberIssued, inRun))))
    return 'third-tenant request carries a value issued to the prober side'
  const presents = proberHops
    .filter(h => !before(h, w))
    .reduce((acc, h) => unionPlane(acc, relayPlane(h.sent)), relayPlane(probe.sent))
  const offered = fold([...issued].filter(tie))
  if (mayShare(offered, fold(candidatesOf(presents, inRun))))
    return 'third-tenant response issues a value the prober side presents'
  return null
}
