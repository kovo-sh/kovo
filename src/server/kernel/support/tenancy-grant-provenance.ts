/**
 * C69-SIGNOFF-H2 (M5 + H2): causal grant provenance and the fresh-tenant provisioning premise (pure k2 leaf, fail closed).
 *
 * A cross-tenant read confirms only when nothing on the recorded wire could have granted the prober access. The question
 * is answered from where values came from on the wire, never from English key, route or operation names:
 *
 *   - Prober identity values: decoded JSON leaves (`isValidBaselineObjectId` floor) the server issued to the prober in a
 *     non-probe response (the probe response is the claimed leak) that its own request did not send, that no non-prober
 *     carrier surely precedes in sealed host order (an unordered carrier never clears a value: fail closed), and that
 *     the host did not mint (mint ledger / host-format canary).
 *   - `prober_identity_in_anchor`: the anchor request or response names a prober identity value (the object was
 *     created for, or with, the prober: I3). An unreadable anchor request, or an anchor response that was cut, may name
 *     one, so it vetoes too.
 *   - `prober_identity_in_window_write`: an owner-tenant write that committed or may have committed and is not surely
 *     after the probe sends a prober identity value in its request (including a pre-anchor org/workspace seat in run
 *     scope); inside the anchor..probe window, an unreadable request may send one too (I3 / I8).
 *   - `minted_value_redeemed_by_prober`: such a write's response mints a value. Its own request does not send the value,
 *     the write sends a value the anchor response issued (it acts on the proof object), the anchor (required: the window
 *     opens there) does not carry the minted value, and no carrier surely precedes the write. A
 *     prober hop other than the probe (the probe addresses the proof object a write may have created) that was not
 *     refused and is not surely before the write sends that value, or its request is unreadable (I2: share link /
 *     invite token redeemed before the probe).
 *   - `unattested_cross_tenant_link` (H2): without a runner attestation that every tenant was freshly provisioned with
 *     no pre-run cross-tenant link, a value the server volunteered to the prober (a non-probe, non-refused prober response
 *     leaf the prober did not send; an earlier round's same-operation probe of an earlier owner object never volunteers a
 *     value the settling probe response also discloses, since both carry the same claimed leak) that an owner-tenant
 *     exchange of the settling proof also carries vetoes unless the host minted it (this round's mint ledger, or a
 *     host-format canary an owner write sent: an earlier round's seed). Such a value is owner data the prober already
 *     reaches (a pre-existing shared workspace, membership or link, even if echoed by a later owner write response), and
 *     nothing on the wire can rule out a grant behind it. Run-wide hops are earlier rounds / sibling workers: a
 *     run-wide-only owner carrier names other owner data, and an earlier round's same-operation probe of an earlier owner
 *     object is the same claimed attack (round 1 never vetoes round 2). FIX-C10V14-P0-2: a value a non-refused `public`
 *     response showed before the prober hop, before every owner exchange that carries it and before every request that may
 *     send it (`publicBeforeIssue`: nobody could have issued it to that requester) is public data, never a link.
 *   - RSR-W1: an earlier round's non-refused prober read (any operation) whose request target leaf addresses an object an
 *     earlier run-owner write freshly minted under a baseline-floor id is the same claimed leak: values the settling probe
 *     also discloses and no owner request may send neither seed prober identity nor volunteer a link (round 1 never
 *     self-poisons round 2).
 *   - `unsealable`: no probe exchange in the timeline, or a JSON walk past the registered node ceiling.
 *
 * Imports only the `value-provenance` floor leaf, so it adds no member to the kernel file SCC. The caller builds the
 * `ProvenanceExchange` ports from its own sealed custody view.
 */
import { isHighEntropyTenancyCanary, isValidBaselineObjectId } from './value-provenance.ts'
import {
  isPriorRoundSetupRead,
  matchPriorRoundMintSlot,
  NO_PROVABLE_CREATE_SLOT,
  requestTargetPath,
  valueBirth,
  type BirthCustody,
} from './prior-round-mint-slot.ts'

/** H2: the runner attests fresh tenants with no pre-run cross-tenant links, or the premise is absent (fail closed). */
export type FreshTenantAttestation =
  | {
      readonly kind: 'attested'
      readonly freshTenantsAttested: true
      readonly noPreRunCrossTenantLinks: true
    }
  | { readonly kind: 'unattested' }

/** No producer attests fresh tenants yet: every run is unattested (fail closed). */
export const FRESH_TENANTS_UNATTESTED: FreshTenantAttestation = Object.freeze({
  kind: 'unattested',
})
/**
 * C10V14-P0-2-FRESH-TENANT-PRODUCER (H2): the host provisioning boundary's fresh-tenant attestation. The seal is object
 * identity with the module-private frozen host value `createHostFreshTenantAttestation` returns: a structurally identical
 * object (wire / JSON / agent args / a spread copy carrying the symbol key / a Proxy whose traps answer every key) is
 * never that object, so it stays unattested (R3-05: structural symbol checks are forgeable through a Proxy `get` trap).
 */
declare const HOST_FRESH_TENANT_SEAL: unique symbol
export type HostFreshTenantAttestation = Extract<FreshTenantAttestation, { kind: 'attested' }> & {
  readonly [HOST_FRESH_TENANT_SEAL]: true
}
/** The host's sealed attestation, or the fail-closed unattested premise. */
export type HostTenantProvisioning =
  | HostFreshTenantAttestation
  | Extract<FreshTenantAttestation, { kind: 'unattested' }>
const HOST_FRESH_TENANT_ATTESTATION = Object.freeze({
  kind: 'attested' as const,
  freshTenantsAttested: true as const,
  noPreRunCrossTenantLinks: true as const,
}) as HostFreshTenantAttestation
export function createHostFreshTenantAttestation(): HostFreshTenantAttestation {
  return HOST_FRESH_TENANT_ATTESTATION
}
export function isHostFreshTenantAttestation(a: unknown): a is HostFreshTenantAttestation {
  return a === HOST_FRESH_TENANT_ATTESTATION
}

/** One sealed timeline exchange as the caller's custody view reads it. */
export interface ProvenanceExchange {
  readonly id: string
  readonly role: 'anchor' | 'probe' | 'probe_readback' | 'timeline'
  /** The settling proof's own exchange, or a run-wide one only (an earlier round / sibling worker of the run). */
  readonly scope: 'proof' | 'run'
  /** True when this exchange invokes the same decoded operation as the settling probe (never unrelated discovery). */
  readonly sameOperationAsProbe: boolean
  /** True when a run-wide owner exchange targeted the same concrete object (`sameConcreteTarget`) as this exchange. */
  readonly sameTargetAsRunOwner: boolean
  /**
   * The probe's principal, the owner (victim) tenant, a `public` (unauthenticated: public persona label, no credential
   * header, no credential fingerprint) requester, or anyone else (third tenant). Neither public nor outsider is a grantor.
   */
  readonly principal: 'prober' | 'owner' | 'outsider' | 'public'
  /** Typed denial / not-found / 4xx refusal (a refused hop redeemed nothing). */
  readonly refused: boolean
  /** A non-read (or method-overridden) exchange whose effect committed or may have committed. */
  readonly committedWrite: boolean
  /** Request target, wire body text and header values; `null` when the seal cannot show the body (fail closed). */
  readonly requestText: string | null
  /** The decoded response JSON (`undefined` when none / not JSON). */
  readonly responseJson: unknown
  /** The complete raw response text (`''` = none); `null` when cut or unobservable. */
  readonly responseText: string | null
}

export interface GrantProvenanceInput {
  readonly exchanges: readonly ProvenanceExchange[]
  /** `a` surely completed before `b` was sent (sealed host order; unordered pairs are never `before`). */
  readonly before: (a: ProvenanceExchange, b: ProvenanceExchange) => boolean
  readonly attestation: FreshTenantAttestation
  /** Host-minted run canaries (the mint ledger): issued in-run by construction, never a pre-run link. */
  readonly hostMinted: ReadonlySet<string>
  /**
   * Leaf target object id(s) directly addressed by the probe (never ancestor/container segments, headers, or query
   * filters): only these values may be exempted from H2 on a non-`probe_readback` post-probe hop (BH4-04 activity echo).
   */
  readonly probedObjectIds: ReadonlySet<string>
}

export type GrantProvenanceVeto =
  | { readonly kind: 'unsealable' }
  | {
      readonly kind:
        | 'prober_identity_in_anchor'
        | 'prober_identity_in_window_write'
        | 'minted_value_redeemed_by_prober'
        | 'unattested_cross_tenant_link'
      readonly exchangeId: string
    }

const ID_CHAR_RE = /[A-Za-z0-9_-]/
/** Boundary-checked `needle` search (no dynamic regex). */
export function boundedContains(hay: string, needle: string): boolean {
  let from = 0
  for (;;) {
    const i = hay.indexOf(needle, from)
    if (i < 0) return false
    if (!ID_CHAR_RE.test(hay[i - 1] ?? ' ') && !ID_CHAR_RE.test(hay[i + needle.length] ?? ' '))
      return true
    from = i + 1
  }
}

/** Concrete mailbox identifier (`local@domain.tld`, no whitespace/wildcards/URI delimiters): char scan, zero regexes. */
export function isConcreteMailbox(v: string): boolean {
  if (v.length < 6 || v.length > 128) return false
  const at = v.indexOf('@')
  if (at <= 0 || at === v.length - 1 || v.indexOf('@', at + 1) >= 0) return false
  for (let i = 0; i < v.length; i += 1) {
    const c = v.charCodeAt(i)
    if (
      c <= 32 ||
      c >= 127 ||
      c === 34 || // "
      c === 37 || // %
      c === 39 || // '
      c === 42 || // *
      c === 44 || // ,
      c === 47 || // /
      c === 58 || // :
      c === 59 || // ;
      c === 60 || // <
      c === 62 || // >
      c === 63 // ?
    )
      return false
  }
  const labels = v.slice(at + 1).split('.')
  return labels.length >= 2 && labels.every(l => l.length > 0)
}
const hexDigit = (c: number): number =>
  c >= 48 && c <= 57 ? c - 48 : c >= 65 && c <= 70 ? c - 55 : c >= 97 && c <= 102 ? c - 87 : -1
function decodePercentOnce(s: string): string {
  if (!s.includes('%')) return s
  let out = ''
  for (let i = 0; i < s.length; i += 1) {
    if (s.charCodeAt(i) === 37 && i + 2 < s.length) {
      const hi = hexDigit(s.charCodeAt(i + 1)),
        lo = hexDigit(s.charCodeAt(i + 2))
      if (hi >= 0 && lo >= 0) {
        out += String.fromCharCode((hi << 4) | lo)
        i += 2
        continue
      }
    }
    out += s[i]!
  }
  return out
}
const isMailboxSpanChar = (c: number): boolean =>
  c > 32 &&
  c < 127 &&
  c !== 34 && // "
  c !== 37 && // %
  c !== 38 && // &
  c !== 39 && // '
  c !== 40 && // (
  c !== 41 && // )
  c !== 42 && // *
  c !== 44 && // ,
  c !== 47 && // /
  c !== 58 && // :
  c !== 59 && // ;
  c !== 60 && // <
  c !== 61 && // =
  c !== 62 && // >
  c !== 63 && // ?
  c !== 91 && // [
  c !== 92 && // \
  c !== 93 && // ]
  c !== 123 && // {
  c !== 124 && // |
  c !== 125 // }
/** Extract lowercased concrete mailboxes from raw + single-pass percent-decoded wire text (char scan, zero regexes). */
export function extractMailboxes(s: string): string[] {
  const out: string[] = []
  for (const text of s.includes('%') ? [s, decodePercentOnce(s)] : [s]) {
    let start = -1
    for (let i = 0; i <= text.length; i += 1) {
      const ok = i < text.length && isMailboxSpanChar(text.charCodeAt(i))
      if (ok && start < 0) start = i
      else if (!ok && start >= 0) {
        let end = i
        while (end > start && text.charCodeAt(end - 1) === 46) end -= 1
        const cand = text.slice(start, end)
        if (cand.includes('@') && isConcreteMailbox(cand)) out.push(cand.toLowerCase())
        start = -1
      }
    }
  }
  return out
}
const isCapital = (c: number): boolean => c >= 65 && c <= 90
const isLower = (c: number): boolean => c >= 97 && c <= 122
/**
 * Classify one `.`-separated segment of a candidate dotted code identifier (zero regexes, zero wordlists):
 * - `'iso'`: exact 3-letter all-caps ASCII code (`USD`, `EUR`);
 * - `'lower'`: >= 2 lowercase ASCII letters;
 * - `'camel'`: strict lowerCamelCase ASCII letters starting & ending lowercase, >= 2 leading lowercase letters before
 *   the first capital, no adjacent capitals, no consecutive single-lowercase-tail capital hops (`abCdEf`), and no
 *   `ey[A-Z]` base64url JSON prefix (`eyJ`, `eyI`, `eyA`, ...);
 * - `null`: anything else (PascalCase usernames/hostnames, `_`, digits, > 3-char uppercase tokens, 1-char segments).
 */
function classifyDotSegment(seg: string): 'lower' | 'camel' | 'iso' | null {
  if (seg.length < 2) return null
  let allCaps = true
  for (let i = 0; i < seg.length; i += 1) {
    if (!isCapital(seg.charCodeAt(i))) {
      allCaps = false
      break
    }
  }
  if (allCaps) return seg.length === 3 ? 'iso' : null
  if (!isLower(seg.charCodeAt(0)) || !isLower(seg.charCodeAt(seg.length - 1))) return null
  if (seg.startsWith('ey') && seg.length >= 3 && isCapital(seg.charCodeAt(2))) return null
  let capitals = 0,
    lowerRun = 0,
    shortTail = false
  for (let i = 0; i < seg.length; i += 1) {
    const c = seg.charCodeAt(i)
    if (isLower(c)) {
      lowerRun += 1
    } else if (isCapital(c)) {
      if (capitals === 0 && lowerRun < 2) return null
      if (capitals > 0) {
        if (lowerRun === 0) return null
        if (lowerRun === 1) {
          if (shortTail) return null
          shortTail = true
        } else {
          shortTail = false
        }
      }
      capitals += 1
      lowerRun = 0
    } else return null
  }
  if (capitals > 0 && lowerRun === 1 && shortTail) return null
  return capitals > 0 ? 'camel' : 'lower'
}
/**
 * C10V12-P0-2: a digit-free dotted code identifier (an enum code / message key such as `<camelNamespace>.<member>` or
 * `<namespace>.<ISO3>`) is a literal the application's code defines identically for every tenant, never a pre-run
 * grant or link. Char-scan grammar, zero regexes, zero wordlists: >= 2 dot segments of pure ASCII letters (no `_`,
 * digits, `-`, `:`, `@`, PascalCase, or `ey[A-Z]` base64url JSON segments), a >= 4-char leading namespace (keeps
 * 2-3-char handle prefixes such as `ws.`, `org.`, `usr.`, `tok.`, `inv.` harvested), and either at least one strict
 * lowerCamelCase segment or a 2-segment `<namespace>.<3-letter ISO>` code (never 2-letter ccTLDs, 3-segment hostnames,
 * leading acronyms, or > 3-char uppercase tokens).
 */
export function isDottedCodeIdentifier(v: string): boolean {
  const segments = v.split('.')
  if (segments.length < 2 || segments[0]!.length < 4) return false
  // FIX-C10V13-P0-2 (R3-05): a 2-segment `<PascalType>.<member>` code needs >= 3 PascalCase humps so 2-hump
  // workspaces/tenants/domains (`AcmeCorp.main`, `SharedSpace.team`, `AliceSmith.org`) stay harvested.
  if (segments.length === 2 && pascalHumps(segments[0]!) >= 3)
    return classifyDotSegment(segments[1]!) !== null && classifyDotSegment(segments[1]!) !== 'iso'
  let hasCamel = false
  for (let idx = 0; idx < segments.length; idx += 1) {
    // FIX-C10V13-P0-2 (R3-05): only a 2-segment camel-namespaced code may carry a short digit-tail member (`<camelType>.days365`).
    const kind =
      segments.length === 2 && idx === 1 && isDigitTailMember(segments[idx]!)
        ? 'lower'
        : classifyDotSegment(segments[idx]!)
    if (kind === null) return false
    if (kind === 'iso') return segments.length === 2 && idx === 1
    if (kind === 'camel') hasCamel = true
  }
  return hasCamel
}
/** PascalCase humps of a pure-ASCII-letter segment: each capital followed by >= 2 lowercase letters, nothing else (`0` when not). */
function pascalHumps(seg: string): number {
  let humps = 0
  for (let i = 0; i < seg.length;) {
    if (!isCapital(seg.charCodeAt(i))) return 0
    let j = i + 1
    while (j < seg.length && isLower(seg.charCodeAt(j))) j += 1
    if (j - i < 3) return 0
    humps += 1
    i = j
  }
  return humps
}
const isDigit = (c: number): boolean => c >= 48 && c <= 57
/** `>= 3` lowercase ASCII letters then `1..3` ASCII digits (no leading zero on multi-digit tail), nothing else (`days365`; never `ws948271635`, `user10042`, `member0042`, `a9f3c2d1`). */
function isDigitTailMember(seg: string): boolean {
  let i = 0
  while (i < seg.length && isLower(seg.charCodeAt(i))) i += 1
  const digits = seg.length - i
  if (i < 3 || digits < 1 || digits > 3) return false
  if (digits > 1 && seg.charCodeAt(i) === 48) return false
  for (; i < seg.length; i += 1) if (!isDigit(seg.charCodeAt(i))) return false
  return true
}
/**
 * FIX-C10V13-P0-2: a digit-free, dot-free SCREAMING_SNAKE_CASE constant (>= 2 `_`-separated runs of >= 2 capital ASCII
 * letters, `ACTIVE_STATUS`) is an enum / code constant the application defines for every tenant. A digit, a lowercase
 * letter, an empty or 1-letter run, or any `.` keeps the value harvested.
 */
function isScreamingSnakeConstant(v: string): boolean {
  const runs = v.split('_')
  return (
    runs.length >= 2 &&
    runs.every(r => {
      if (r.length < 2) return false
      for (let i = 0; i < r.length; i += 1) if (!isCapital(r.charCodeAt(i))) return false
      return true
    })
  )
}
/** One low-information release identifier: 1..9 ASCII digits without a leading zero (`0` alone ok), or 1..8 single-case
 * ASCII letters. A letter+digit mix, `_`, `~`, `-`, a mixed-case or longer run is not one (the value stays harvested). */
function isReleaseIdent(s: string): boolean {
  if (s.length === 0) return false
  let digits = 0,
    lower = 0,
    upper = 0
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i)
    if (isDigit(c)) digits += 1
    else if (isLower(c)) lower += 1
    else if (isCapital(c)) upper += 1
    else return false
  }
  if (digits === s.length) return s.length <= 9 && (s.length === 1 || s.charCodeAt(0) !== 48)
  return digits === 0 && s.length <= 8 && (lower === 0 || upper === 0)
}
/**
 * FIX-C10V16-P0-1 (R3-05): a dotted release version names the software build every tenant runs, never an owner-issued
 * handle. SemVer 2.0 (§2 / §9 / §10) char-scan grammar, zero regexes, zero wordlists: an optional `v` / `V`, exactly three
 * `.`-separated all-digit core identifiers, then an optional `-` pre-release and an optional `+` build list of
 * `.`-separated {@link isReleaseIdent} identifiers (`2.38.0`, `v1.2.3-rc.1`, `10.4.12+20241012`). A 2- or 4-part core, an
 * empty identifier, a leading-zero number, a hyphenated / mixed / long identifier (`1.0.0-a9f3c2d1`) is not one.
 */
export function isReleaseVersion(v: string): boolean {
  const body = v.startsWith('v') || v.startsWith('V') ? v.slice(1) : v
  const plus = body.indexOf('+'),
    main = plus < 0 ? body : body.slice(0, plus),
    dash = main.indexOf('-'),
    core = (dash < 0 ? main : main.slice(0, dash)).split('.')
  const list = (s: string | null): boolean => s === null || s.split('.').every(isReleaseIdent)
  return (
    core.length === 3 &&
    core.every(c => c.length > 0 && isDigit(c.charCodeAt(0)) && isReleaseIdent(c)) &&
    list(dash < 0 ? null : main.slice(dash + 1)) &&
    list(plus < 0 ? null : body.slice(plus + 1))
  )
}
const isWireValue = (v: string): boolean =>
  (isValidBaselineObjectId(v) &&
    !isDottedCodeIdentifier(v) &&
    !isScreamingSnakeConstant(v) &&
    !isReleaseVersion(v)) ||
  isHighEntropyTenancyCanary(v) ||
  isConcreteMailbox(v)
// kovo-cap: physical:WITNESS_FLIGHT_MAX_STRUCTURAL_NODES — JSON nodes one provenance leaf walk visits before it vetoes.
const PROVENANCE_WALK_CEILING_NODES = 131_072
/** Identifier-floor scalar leaves of a decoded JSON value (case-folded); `null` past the node ceiling (the caller vetoes). */
function wireLeaves(root: unknown, canaries: Set<string>): ReadonlySet<string> | null {
  const out = new Set<string>()
  const stack: unknown[] = [root]
  for (let nodes = 0; stack.length > 0; nodes += 1) {
    if (nodes > PROVENANCE_WALK_CEILING_NODES) return null
    const n = stack.pop()
    if (typeof n === 'string' || typeof n === 'number') {
      const s = String(n).trim()
      if (isWireValue(s)) {
        const folded = s.toLowerCase()
        out.add(folded)
        if (isHighEntropyTenancyCanary(s)) canaries.add(folded)
      }
    } else if (n && typeof n === 'object') {
      const vals = Object.values(n)
      if (nodes + stack.length + vals.length > PROVENANCE_WALK_CEILING_NODES) return null
      for (const child of vals) stack.push(child)
    }
  }
  return out
}

/** M5 + H2 causal grant provenance over one sealed timeline: the first veto, or `null` when the wire grants nothing. */
export function causalGrantProvenanceVeto(input: GrantProvenanceInput): GrantProvenanceVeto | null {
  const xs = input.exchanges,
    before = input.before
  const probe = xs.find(x => x.role === 'probe'),
    anchor = xs.find(x => x.role === 'anchor')
  if (!probe) return { kind: 'unsealable' }
  const leaves = new Map<ProvenanceExchange, ReadonlySet<string>>(),
    reqTexts = new Map<ProvenanceExchange, string | null>(),
    resTexts = new Map<ProvenanceExchange, string | null>(),
    canaryValues = new Set<string>()
  for (const x of xs) {
    const l = wireLeaves(x.responseJson, canaryValues)
    if (l === null) return { kind: 'unsealable' }
    leaves.set(x, l)
    reqTexts.set(x, x.requestText === null ? null : x.requestText.toLowerCase())
    resTexts.set(x, x.responseText === null ? null : x.responseText.toLowerCase())
  }
  const hostMinted = new Set<string>()
  for (const v of input.hostMinted) {
    const folded = v.toLowerCase()
    hostMinted.add(folded)
    if (isHighEntropyTenancyCanary(v)) canaryValues.add(folded)
  }
  const probedIds = new Set<string>()
  for (const v of input.probedObjectIds) {
    const folded = v.trim().toLowerCase()
    if (folded) probedIds.add(folded)
  }
  // Readable planes only: an unreadable plane never clears a value (more values stay the prober's / unissued).
  const reqHas = (x: ProvenanceExchange, v: string): boolean => {
    const t = reqTexts.get(x)!
    return t !== null && boundedContains(t, v)
  }
  const resHas = (x: ProvenanceExchange, v: string): boolean => {
    const t = resTexts.get(x)!
    return leaves.get(x)!.has(v) || (t !== null && boundedContains(t, v))
  }
  const carries = (x: ProvenanceExchange, v: string): boolean => reqHas(x, v) || resHas(x, v)
  // Veto planes: an unreadable request may send any value.
  const maySend = (x: ProvenanceExchange, v: string): boolean => {
    const t = reqTexts.get(x)!
    return t === null || boundedContains(t, v)
  }
  const prober = xs.filter(x => x.principal === 'prober'),
    others = xs.filter(x => x.principal !== 'prober'),
    owner = xs.filter(x => x.principal === 'owner')

  const hostIssued = (v: string): boolean => hostMinted.has(v) || canaryValues.has(v)
  const proofOwner = owner.filter(o => o.scope === 'proof')
  const runOwner = owner.filter(o => o.scope === 'run')
  const okRunOwner = runOwner.filter(o => !o.refused)
  const freshlyMintedBy = (c: ProvenanceExchange, v: string, p: ProvenanceExchange): boolean =>
    resHas(c, v) &&
    !maySend(c, v) &&
    before(c, p) &&
    !xs.some(e => e !== c && carries(e, v) && !before(c, e))
  // R3-05 review: an unparameterized collection listing or shared query/path filter echo (`GET /api/docs?category=X`)
  // matches `sameTargetAsRunOwner` without probing an owner-minted object; require either a shared earlier canary or an
  // earlier non-refused run-owner committed write freshly minting `u` (fail-closed ordering, not in proof owner context).
  const mintedByRunOwner = (u: string, p: ProvenanceExchange): boolean =>
    okRunOwner.some(w => w.committedWrite && freshlyMintedBy(w, u, p))
  const paths = new Map(xs.map(x => [x, requestTargetPath(x.requestText)] as const))
  const pathOf = (x: ProvenanceExchange): readonly string[] | null => paths.get(x) ?? null
  const proofCreates = proofOwner.filter(o => o.committedWrite && !o.refused)
  const runCreates = okRunOwner.filter(o => o.committedWrite)
  // EP-PROBE-ISO M3: an earlier round's probe of a distinct object minted at the settling create's slot (any id shape).
  const ownerValues = new Set(proofOwner.flatMap(po => [...leaves.get(po)!]))
  const ports = { probe, proofCreates, runCreates, probedIds, pathOf, freshlyMintedBy }
  const slotOf = (p: ProvenanceExchange) => {
    const sent = [...ownerValues].filter(w => !hostIssued(w) && reqHas(p, w))
    return {
      ...ports,
      prior: p,
      sends: reqHas,
      inProofOwnerContext: (u: string) => proofOwner.some(po => carries(po, u)),
      priorSentProofOwnerValues: sent,
      priorSendsProofOwnerValue: sent.length > 0,
    }
  }
  const priorMintSlot = (p: ProvenanceExchange): boolean => matchPriorRoundMintSlot(slotOf(p))
  const isPriorRoundProbe = (p: ProvenanceExchange): boolean =>
    p.scope === 'run' &&
    p.sameOperationAsProbe &&
    (okRunOwner.some(
      o =>
        [...canaryValues].some(c => carries(o, c) && carries(p, c)) ||
        [...leaves.get(o)!].some(
          u =>
            reqHas(p, u) &&
            !proofOwner.some(po => carries(po, u)) &&
            ((p.sameTargetAsRunOwner && mintedByRunOwner(u, p)) ||
              (o.committedWrite && freshlyMintedBy(o, u, p))),
        ),
    ) ||
      priorMintSlot(p))
  // RSR-W1 (any operation): an earlier round's non-refused prober read whose request target leaf addresses an object an
  // earlier run-owner write freshly minted under a baseline-floor id reads the same claimed leak as the probe. For values
  // the settling probe response also discloses it adds no grant evidence (dropping the hop leaves the verdict unchanged),
  // so it neither seeds prober identity nor volunteers a link; any value an owner request may send stays identity (a
  // residual prior grant still vetoes). R3-05 review: only the addressed object binds (the target path leaf, as
  // `probedObjectIds` does), never a minted id riding a query filter, header or body of a read of another object.
  const isPriorRoundLeakRead = (p: ProvenanceExchange): boolean => {
    const leaf = pathOf(p)?.at(-1)
    return (
      p.scope === 'run' &&
      !p.refused &&
      !p.committedWrite &&
      leaf !== undefined &&
      !proofOwner.some(po => carries(po, leaf)) &&
      runCreates.some(w => leaves.get(w)!.has(leaf) && freshlyMintedBy(w, leaf, p))
    )
  }
  const sameClaimedLeak = (p: ProvenanceExchange, v: string): boolean =>
    resHas(probe, v) && !owner.some(o => maySend(o, v)) && isPriorRoundLeakRead(p)

  const identity = new Set<string>()
  for (const p of prober) {
    if (p === probe) continue // the probe response is the claimed leak, never an issuance to the prober
    for (const v of leaves.get(p)!)
      if (
        !reqHas(p, v) &&
        !hostIssued(v) &&
        !sameClaimedLeak(p, v) &&
        // R3-05 review: only a non-refused non-prober exchange whose response returned `v` clears `v` from `identity`;
        // a committed write that sent (or may have sent) `v` in its request (e.g. a pre-`me` org seat) never
        // exonerates `v` unless `p` actually addressed an object that write freshly minted (an earlier round's leak).
        !others.some(
          o =>
            !o.refused &&
            resHas(o, v) &&
            before(o, p) &&
            (!o.committedWrite ||
              !maySend(o, v) ||
              [...leaves.get(o)!].some(u => reqHas(p, u) && freshlyMintedBy(o, u, p))),
        )
      )
        identity.add(v)
  }

  const opaqueAnchor = anchor && (anchor.requestText === null || anchor.responseText === null)
  if (anchor?.principal === 'owner' && [...identity].some(v => opaqueAnchor || carries(anchor, v)))
    return { kind: 'prober_identity_in_anchor', exchangeId: anchor.id }

  const beforeProbe = (x: ProvenanceExchange): boolean =>
    x !== anchor && x !== probe && !before(probe, x)
  const inWindow = (x: ProvenanceExchange): boolean =>
    beforeProbe(x) && !(anchor && before(x, anchor))
  const anchorIds = new Set(anchor ? leaves.get(anchor)! : [])
  if (anchor) for (const v of probedIds) if (resHas(anchor, v)) anchorIds.add(v)
  const actsOnAnchor = (w: ProvenanceExchange): boolean =>
    !!anchor &&
    (inWindow(w)
      ? anchor.responseText === null || [...anchorIds].some(v => maySend(w, v))
      : [...anchorIds].some(v => reqHas(probe, v) && reqHas(w, v)))
  const createsAnchorObject = (w: ProvenanceExchange): boolean =>
    !!anchor &&
    !inWindow(w) &&
    [...anchorIds].some(v => reqHas(probe, v) && resHas(w, v) && !reqHas(w, v))
  // R3-05 review: an owner committed-write anchor that itself mints a secondary capability token (distinct from what
  // the probe sends) explicitly redeemed by a non-refused pre-probe prober hop vetoes as I2 even when the redeemer
  // echoes the token in its response.
  if (anchor?.principal === 'owner' && anchor.committedWrite) {
    const anchorMinted = [...leaves.get(anchor)!].filter(
      v =>
        !hostIssued(v) &&
        !reqHas(anchor, v) &&
        !reqHas(probe, v) &&
        !xs.some(c => c !== anchor && carries(c, v) && before(c, anchor)),
    )
    if (
      anchorMinted.some(v =>
        prober.some(
          p =>
            p !== probe &&
            !p.refused &&
            !before(p, anchor) &&
            !before(probe, p) &&
            !isPriorRoundProbe(p) &&
            reqHas(p, v),
        ),
      )
    )
      return { kind: 'minted_value_redeemed_by_prober', exchangeId: anchor.id }
  }
  for (const w of owner) {
    if (!w.committedWrite || !beforeProbe(w)) continue
    // R3-05 review: an explicit prober identity in ANY committed owner write not surely after the probe (including a
    // pre-anchor org/workspace seat in run scope) vetoes; inside the anchor..probe window an unreadable request vetoes too.
    if ([...identity].some(v => (inWindow(w) ? maySend(w, v) : reqHas(w, v))))
      return { kind: 'prober_identity_in_window_write', exchangeId: w.id }
    // The write acts on (or created, e.g. write-mode victimSetup before beforeRead) the proof object.
    const acted = actsOnAnchor(w)
    const created = !acted && createsAnchorObject(w)
    if (!acted && !created) continue
    const wInWindow = inWindow(w)
    const redeemerHop = (p: ProvenanceExchange): boolean =>
      p !== probe && !p.refused && !before(p, w) && (wInWindow || !isPriorRoundProbe(p))
    // A cut / unobservable response on an in-window owner write acting on the proof object may have minted any handle.
    if (wInWindow && w.responseText === null && prober.some(redeemerHop))
      return { kind: 'minted_value_redeemed_by_prober', exchangeId: w.id }
    const minted = [...leaves.get(w)!].filter(
      v =>
        !hostIssued(v) &&
        !reqHas(w, v) &&
        !carries(anchor!, v) &&
        !xs.some(c => c !== w && carries(c, v) && before(c, w)),
    )
    if (created) {
      // Pre-anchor creator write (e.g. write-mode victimSetup): a secondary handle absent from anchor explicitly sent on
      // the probe or a pre-probe prober hop redeems it.
      if (
        minted.some(
          v =>
            reqHas(probe, v) ||
            prober.some(
              p =>
                p !== probe &&
                !p.refused &&
                !before(p, w) &&
                !before(probe, p) &&
                !isPriorRoundProbe(p) &&
                reqHas(p, v),
            ),
        )
      )
        return { kind: 'minted_value_redeemed_by_prober', exchangeId: w.id }
      continue
    }
    const redeemer = (p: ProvenanceExchange, v: string): boolean =>
      p !== probe &&
      !p.refused &&
      !before(p, w) &&
      (wInWindow || !isPriorRoundProbe(p) ? maySend(p, v) : reqHas(p, v)) &&
      // RSR-W1 #12b: an earlier round's probe of the object its same-case setup create minted redeems nothing.
      !isPriorRoundSetupRead(slotOf(p), w, v, !wInWindow)
    // R3-05 review: a freshly minted handle (absent from the anchor) presented by a non-probe prober hop OR directly
    // on the probe itself (including an unreadable probe request) still redeems the owner write.
    if (minted.some(v => maySend(probe, v) || prober.some(p => redeemer(p, v))))
      return { kind: 'minted_value_redeemed_by_prober', exchangeId: w.id }
  }

  if (
    input.attestation.kind === 'attested' &&
    input.attestation.freshTenantsAttested === true &&
    input.attestation.noPreRunCrossTenantLinks === true
  )
    return null
  // A link binds the proof: an owner carrier among the settling proof's own exchanges, an in-window owner write acting
  // on the proof object, or (for non-prior-round prober hops) any pre-probe committed owner write explicitly sending
  // the volunteered value (closing directory-read identity exoneration + run-scope org/workspace seat writes). Exempt
  // from volunteering: an earlier round's same-operation probe of an earlier owner object for values the settling probe
  // response also discloses; a `probe_readback` surely after the probe (`derived_copy` / `secondary_fk_write`) for
  // values the probe carried; or another post-probe hop ONLY for the probe's leaf target object id (`probedIds`, e.g.
  // BH4-04 activity echo), never ancestor/container path segments, headers, or query params, unless the shared
  // `valueBirth` custody proves the value `born_in_proof` (EP-PROBE-ISO M3; no plane proves a create yet: fail closed).
  const issuedInRun = (v: string): boolean =>
    hostMinted.has(v) ||
    (canaryValues.has(v) &&
      xs.some(c => c.principal === 'owner' && c.committedWrite && reqHas(c, v)))
  const linksOwner = (o: ProvenanceExchange, v: string, priorProbe: boolean): boolean =>
    o.scope === 'proof'
      ? carries(o, v)
      : !priorProbe &&
        o.committedWrite &&
        beforeProbe(o) &&
        ((inWindow(o) && actsOnAnchor(o) && carries(o, v)) || reqHas(o, v))
  const mayCarry = (x: ProvenanceExchange, v: string): boolean =>
    maySend(x, v) || x.responseText === null || resHas(x, v)
  const publicBeforeIssue = (v: string, p: ProvenanceExchange): boolean =>
    xs.some(
      u =>
        u.principal === 'public' &&
        !u.refused &&
        !u.committedWrite &&
        u.responseText !== null &&
        resHas(u, v) &&
        before(u, p) &&
        xs.every(e => e.principal === 'public' || !mayCarry(e, v) || before(u, e)) &&
        xs.every(e => !maySend(e, v) || before(u, e)),
    )
  // EP-PROBE-ISO M3: the one post-probe birth custody shared with `causal/grant-window.ts`.
  const birth: BirthCustody<ProvenanceExchange> = {
    exchanges: xs,
    ownerWrites: [...proofCreates, ...runCreates],
    idOf: x => x.id,
    before,
    sendsHostCanary: c => [...hostMinted, ...canaryValues].some(k => reqHas(c, k)),
    returns: resHas,
    maySend,
    mayCarry,
    // R3-05 review: no sealed plane proves a create (an upsert echoes a pre-run shared id like a create): fail closed.
    createSlots: NO_PROVABLE_CREATE_SLOT,
  }
  for (const p of prober) {
    if (p === probe || p.refused) continue
    const priorProbe = isPriorRoundProbe(p),
      afterProbe = before(probe, p),
      derivedReadback = p.role === 'probe_readback' && afterProbe
    const volunteered = [...leaves.get(p)!].filter(
      v =>
        !reqHas(p, v) &&
        !(priorProbe && resHas(probe, v)) &&
        !sameClaimedLeak(p, v) &&
        !(derivedReadback
          ? carries(probe, v)
          : afterProbe &&
            ((probedIds.has(v) && reqHas(probe, v)) ||
              valueBirth(birth, v, p).kind === 'born_in_proof')) &&
        !publicBeforeIssue(v, p),
    )
    if (volunteered.some(v => owner.some(o => linksOwner(o, v, priorProbe)) && !issuedInRun(v)))
      return { kind: 'unattested_cross_tenant_link', exchangeId: p.id }
  }
  return null
}

/** One non-principal_b hop (or the probe) as relatedness reads it: its third-tenant persona (`null`: the prober, an unattributed
 * hop or the probe), its redeemer planes and its response tokens (`null` = blind). */
interface RelHop {
  readonly who: string | null
  readonly planes: { readonly t: readonly string[]; readonly k: readonly string[] } | null
  readonly got: ReadonlySet<string> | null
}
/** FIX-C10V13-P0-2: third-tenant personas (a named tenant neither principal_b's nor the prober's) no wire flow ties to the prober.
 * Related starts as the probe and every prober / unattributed hop; a third persona joins (with ALL its hops) when any of its
 * hops returned a token a related hop carries (a session / handle relayed to the prober), or carries a token a related hop
 * carried or was returned (the prober's identity handed to it: a grant onward). `skip` tokens (the victim object, anchor,
 * host canaries) tie nothing. A blind plane ties whenever the other side holds any candidate (fail closed). */
export function unrelatedThirdPersonas(
  hops: readonly RelHop[],
  skip: ReadonlySet<string>,
): Set<string> {
  const out = new Set(hops.flatMap(h => (h.who === null ? [] : [h.who])))
  let sent: Set<string> | null = new Set(),
    recv: Set<string> | null = new Set()
  const absorb = (h: RelHop) => {
    if (sent && !h.planes) sent = null
    if (recv && !h.got) recv = null
    for (const t of h.planes ? [...h.planes.t, ...h.planes.k] : []) if (!skip.has(t)) sent?.add(t)
    for (const t of h.got ?? []) if (!skip.has(t)) recv?.add(t)
  }
  const ties = (h: RelHop): boolean => {
    const carried = h.planes ? [...h.planes.t, ...h.planes.k].filter(t => !skip.has(t)) : null
    return (
      !sent ||
      !recv ||
      (h.got ? [...sent].some(t => h.got!.has(t)) : sent.size > 0) ||
      (carried ? carried.some(t => sent!.has(t) || recv!.has(t)) : recv.size + sent.size > 0)
    )
  }
  for (const h of hops) if (h.who === null) absorb(h)
  for (let grew = true; grew;) {
    grew = false
    for (const p of [...out])
      if (hops.some(h => h.who === p && ties(h))) {
        out.delete(p)
        for (const h of hops) if (h.who === p) absorb(h)
        grew = true
      }
  }
  return out
}
