/**
 * P2-2B-Pre-3k2: the `browser_sink` self-controlled causal effect (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist) for reflected / DOM browser execution. The probe navigation's own sealed top-level document
 * load delivered the host-minted sink nonce (the claim's probe), and the leaf judges its own control: the silent clean
 * twin, an independent navigation of the same page without the payload. Judged only on one sealed fact projection:
 *  - twin: a sealed, served document load other than the probe's, on the probe load's origin, HTTP method and page
 *    route (`pageRoute`: the same page), whose sealed request never carries the nonce (`false` only: an unobservable
 *    plane never rules it out);
 *  - reflected: the probe load's sealed request target or raw body (a plane another origin can force a victim's
 *    navigation to send; never only a header) carries the nonce verbatim (the host `carriesNonce` flag alone never
 *    attests delivery); a DOM execution may ride a fragment the wire never sees, so it binds no request plane;
 *  - sole delivery: no other sealed exchange carries (or may carry) the nonce, save a read sealed after the probe load;
 *  - Playwright custody: the veto-only `browserSinkGate` (`../adapters/browser-exec-parity.ts`) with no stored write, so
 *    the `c56-h2` nonce tier / channel, binding installed + invoked, in-window witness from the frame's origin, the
 *    `gen10-w1` / `peel4` executing contexts (`about:srcdoc`, sandboxed, off-page and cross-origin frames reject) and the
 *    silent twin (installed, never invoked, no payload, bound to the sealed twin load) all hold; a stored execution
 *    cites a sealed write and never discharges here (`execution_write_mismatch`).
 * P2-2B-Pre-3k3: an authorized stored write (`delivery: stored_write`): a declared `low` / wire-attested credential-free
 * `anon` writer's own sealed, committed (`2xx` or Post-Redirect-Get) write planted the host-minted nonce (any tier:
 * `mintedByHost` only), and a DISTINCT viewer's later load (the probe) executed it. Never a boundary claim
 * (`writerOutranked`): the boundary is the second principal. Each seal only vetoes: twin before write before view, the
 * twin the viewer's own visit (same principal), the view's sealed request never carrying the nonce, and writer !=
 * viewer (a credentialed write contradicts the viewer's principal AND both hops are broker-attested personas that
 * contradict; a credential-free write's viewer is a broker-attested persona). W1-K2: an attested persona writer's viewer
 * may instead be a broker-attested credential-free visitor (`StoredViewerCustody`), on both the twin and the view.
 * S2-B: a session cookie the server renewed is its persona's (`sealedPersonaSession`), read as the vault value it descends from.
 * DJ-CBR-1a: a cross-origin message delivery (`delivery: cross_origin_message`, execution `cross_origin_message`): the
 * gate's `messageGate` holds the sealed receipts, and the leaf adds the wire half of sole delivery: the probe load's
 * sealed request (target, `Referer`, body) never carries the nonce, and no other sealed exchange planted it (the
 * embedder route body is a response plane, never a planting request).
 * The leaf carries the sink nonce's base64url entropy (`6` bits per char; the gate admits only `>= 72`-bit nonces).
 */
import { all, evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../../primitives/obligation-types.ts'
import { pageOfHttpUrl } from '../../support/browser-page-route.ts'
import { isPathInputTwin } from '../../support/browser-path-input-twin.ts'
import { bindEvidence } from '../../support/evidence-binding.ts'
import { sealedPersonaSession, sharesSealedLineage } from '../../support/evidence-binding-types.ts'
import {
  exchangeIsPostRedirectGet,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { browserSinkGate, type BrowserSinkCustody } from '../adapters/browser-exec-parity.ts'
import { namedCharRefAt } from '../../../core/http/html-char-refs.ts'
import { credentialHeaderEntries, hasNoCredential } from '../../support/request-credentials.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import {
  canonicalizeReflectionText,
  threeAlignmentBase64Cores,
} from '../../fact-graph/text-codecs.ts'
import { foldStatus, outcomeIsOk } from '../../support/typed-outcome.ts'
import { requestCarries, served, writeLanded } from './read-disclosure-effect.ts'
import {
  definePureEffectModule,
  type EffectDischarge,
  type EffectRejectCode,
} from './effect-module-contract.ts'

/**
 * How the nonce reached the executing page: the probe navigation itself, (3k3) a writer's authorized stored write, or
 * (DJ-CBR-1a) a cross-site `postMessage` the probe navigation's frame received.
 */
export type BrowserSinkDelivery<A> =
  | { readonly kind: 'navigation' }
  | { readonly kind: 'stored_write'; readonly write: A }
  | { readonly kind: 'cross_origin_message' }

/** A browser execution's custody and its clean twin's sealed document load (the probe is the claim's). */
export interface BrowserSinkEffectInput {
  /** The host Playwright sink custody of the probe navigation and its clean twin. */
  readonly custody: BrowserSinkCustody
  /** Sealed exchange id of the clean twin navigation's top-level document load. */
  readonly twinLoad: string
  /** `navigation`: reflected / DOM; `stored_write`: the sealed exchange id of the writer's authorized stored write. */
  readonly delivery: BrowserSinkDelivery<string>
}

interface BrowserSinkStageMove {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_boundary_uncontrolled: 'witness_dimension_control'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
}
/** A fail-closed miss no obligation leaf reports (shape of the evaluator's `CausalPrimitiveMiss`). */
interface BrowserSinkMiss {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'browser_sink'
  readonly reason: string
  readonly nextMove: BrowserSinkStageMove[EffectRejectCode]
}
type Discharge = EffectDischarge<ObligationUnsat<string> | BrowserSinkMiss>

const STAGE_MOVE: BrowserSinkStageMove = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const miss = (rejectCode: EffectRejectCode, reason: string): Discharge =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'browser_sink',
      reason,
      nextMove: STAGE_MOVE[rejectCode],
    }),
  })

/** The sealed load's page (`pageOfHttpUrl`: origin + route); an origin-form target only, else `null`. */
const pageOf = (arm: CustodyArm) =>
  arm.fact.pathAndQuery.startsWith('/') && !arm.fact.pathAndQuery.startsWith('//')
    ? pageOfHttpUrl(`${arm.fact.origin}${arm.fact.pathAndQuery}`)
    : null

/**
 * The clean twin renders the probe's page: one origin (bound, `bindEvidence`), one HTTP method and one `pageRoute`
 * (the `:id` fold extended to an id segment with a literal extension: `/f/<uuidA>.svg` and `/f/<uuidB>.svg` are one
 * page; `.svg` vs `.png`, or another directory, are not). An unparseable or non-origin-form target fails closed.
 * An input in the path itself is one page too when the server sent one document for both values (`isPathInputTwin`).
 */
function samePageRoute(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  twin: CustodyArm,
  nonce: string,
): boolean {
  const a = pageOf(probe)
  const b = pageOf(twin)
  if (a === null || b === null) return false
  const origin = {
    dimension: 'origin',
    claim: probe.fact.origin,
    citation: twin.fact.origin,
  } as const
  return (
    bindEvidence([origin]).bound &&
    probe.fact.method === twin.fact.method &&
    a.origin === b.origin &&
    (a.pathTemplate === b.pathTemplate || isPathInputTwin(p.view, probe, twin, nonce))
  )
}

/**
 * The stored write committed on the wire: the shared `writeLanded` (served `2xx`, or an RFC 9110 empty `204`, never a
 * `202` or a `204` carrying bytes), or the kernel's own Post-Redirect-Get (a same-origin `302` / `303` of a decoded
 * non-read, never a login sink). A PRG or a `204` alone may be a validation flash re-rendered to its writer:
 * `storedViewGate`'s writer != viewer seals rule that out, exactly as for a `2xx` write.
 */
function writeCommitted(p: FactEvidenceProjection, write: CustodyArm): boolean {
  // `writeLanded` admits a PRG without decoding it, so every PRG is settled here: an undecodable one never commits.
  if (exchangeIsPostRedirectGet(write.fact)) {
    const op = p.view.decodedOperation(write.ref)
    return op.ok && !op.value.isReadOperation
  }
  return writeLanded(p, write)
}

/** The sealed arm a declared exchange id names (`null`: no admitted ledger exchange carries it). */
function sealedArm(p: FactEvidenceProjection, id: unknown): CustodyArm | null {
  const f = typeof id === 'string' ? p.facts.find(x => x.exchangeId === id) : undefined
  return f === undefined ? null : p.arm(f)
}

/** The token rides the sealed load's request target or its whole raw body (an unreadable body carries nothing). */
function forceableCarries(p: FactEvidenceProjection, arm: CustodyArm, token: string): boolean {
  if (arm.fact.pathAndQuery.includes(token)) return true
  const body = p.view.rawBodyText(arm.ref, 'request')
  return !('kind' in body) && p.view.read(body).includes(token)
}

const isHex = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)

/**
 * CSS Syntax 4.3.7 escapes decoded (a backslash + 1-6 hex digits + one optional whitespace, else a backslash + the char
 * itself), the way a stored style sheet / attribute renders them; an escaped newline or a trailing backslash stays verbatim.
 */
function cssUnescaped(t: string): string {
  let out = ''
  for (let i = 0; i < t.length; i += 1) {
    const next = t[i + 1]
    if (t[i] !== '\\' || next === undefined || next === '\n') {
      out += t[i]
      continue
    }
    let j = i + 1
    while (j < t.length && j < i + 7 && isHex(t.charCodeAt(j))) j += 1
    if (j === i + 1) {
      out += next
      i += 1
      continue
    }
    const cp = Number.parseInt(t.slice(i + 1, j), 16)
    out +=
      cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)
        ? '\uFFFD'
        : String.fromCodePoint(cp)
    i = t[j] === ' ' || t[j] === '\t' || t[j] === '\n' ? j : j - 1
  }
  return out
}

/** The `n` hex digits at `t[i]` as a number (`null`: fewer than `n`, or a non-hex digit). */
function hexAt(t: string, i: number, n: number): number | null {
  if (i + n > t.length) return null
  for (let k = i; k < i + n; k += 1) if (!isHex(t.charCodeAt(k))) return null
  return Number.parseInt(t.slice(i, i + n), 16)
}
/** The run of characters at `t[i]` passing `ok` (its end index). */
function runEnd(t: string, i: number, ok: (c: number) => boolean): number {
  let j = i
  while (j < t.length && ok(t.charCodeAt(j))) j += 1
  return j
}
const isDigit = (c: number): boolean => c >= 48 && c <= 57
const isOctal = (c: number): boolean => c >= 48 && c <= 55
/** An HTML character reference's code point as the parser maps it (`0`, a surrogate or past U+10FFFF: U+FFFD). */
const htmlCodePoint = (cp: number): string =>
  cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) ? '\uFFFD' : String.fromCodePoint(cp)
/** A JS `SingleEscapeCharacter`'s value; any other non-escape character is an identity escape (`\p` reads `p`). */
function jsSingleEscape(c: string): string {
  switch (c) {
    case 'b':
      return '\b'
    case 'f':
      return '\f'
    case 'n':
      return '\n'
    case 'r':
      return '\r'
    case 't':
      return '\t'
    case 'v':
      return '\v'
    default:
      return c
  }
}

type Pass = { readonly kind: 'text'; readonly text: string } | { readonly kind: 'opaque' }
type Step = readonly [out: string, end: number] | 'opaque' | null

/**
 * `%XX` runs (UTF-8: a malformed run is opaque) and the legacy `unescape` `%uHHHH`; a `%` before anything else stays
 * literal (WHATWG percent-decode leaves it).
 */
function percentStep(t: string, i: number): Step {
  if (t[i + 1] === 'u' || t[i + 1] === 'U') {
    const cp = hexAt(t, i + 2, 4)
    return cp === null ? null : [String.fromCharCode(cp), i + 6]
  }
  let j = i
  while (t[j] === '%' && hexAt(t, j + 1, 2) !== null) j += 3
  if (j === i) return null
  const run = decodeComponentOrNull(t.slice(i, j))
  return run === null ? 'opaque' : [run, j]
}

/**
 * A JS / JSON string-literal escape (ECMA-262 sloppy mode): `\xHH`, `\uHHHH`, ES6 `\u{H...}`, a legacy octal `\NNN`, a
 * single-character escape, a line continuation (dropped) and an identity escape (`\p` reads `p`). A malformed
 * `\x` / `\u` (a SyntaxError in JS, never a character) and a trailing backslash stay literal.
 */
function backslashStep(t: string, i: number): Step {
  const c = t[i + 1]
  if (c === undefined) return null
  if (c === 'x') {
    const cp = hexAt(t, i + 2, 2)
    return cp === null ? null : [String.fromCharCode(cp), i + 4]
  }
  if (c === 'u' && t[i + 2] === '{') {
    const end = runEnd(t, i + 3, isHex)
    const cp = end > i + 3 && t[end] === '}' ? Number.parseInt(t.slice(i + 3, end), 16) : NaN
    return cp <= 0x10ffff ? [String.fromCodePoint(cp), end + 1] : null
  }
  if (c === 'u') {
    const cp = hexAt(t, i + 2, 4)
    return cp === null ? null : [String.fromCharCode(cp), i + 6]
  }
  if (isOctal(c.charCodeAt(0))) {
    // At most three digits and never past `\377` (a fourth digit, or `\400`, reads as a literal after the escape).
    const max = c <= '3' ? 3 : 2
    const end = runEnd(t.slice(0, i + 1 + max), i + 1, isOctal)
    return [String.fromCharCode(Number.parseInt(t.slice(i + 1, end), 8)), end]
  }
  if (c === '\r') return ['', t[i + 2] === '\n' ? i + 3 : i + 2]
  if (c === '\n' || c === '\u2028' || c === '\u2029') return ['', i + 2]
  return [jsSingleEscape(c), i + 2]
}

/** An HTML numeric reference (`&#D...` / `&#xH...`, `;` optional) or a named one (the canonical WHATWG table; else literal). */
function ampStep(t: string, i: number): Step {
  if (t[i + 1] === '#') {
    const hex = t[i + 2] === 'x' || t[i + 2] === 'X'
    const from = hex ? i + 3 : i + 2
    const end = runEnd(t, from, hex ? isHex : isDigit)
    if (end === from) return null
    const cp = Number.parseInt(t.slice(from, end), hex ? 16 : 10)
    return [htmlCodePoint(cp), t[end] === ';' ? end + 1 : end]
  }
  const named = namedCharRefAt(t, i)
  return named === null ? null : [named.text, named.end]
}

/** A codec a render or the app may decode: WHATWG percent, a JS / JSON string literal, HTML character references. */
type Codec = 'percent' | 'js' | 'html'
/**
 * The decoders a request plane may meet (P0 a748735136): each codec alone (the browser's HTML-only parse, a JSON parse,
 * a URL decode) and all three in one pass. The combined pass alone is unsound: a JS introducer before a nonce whose
 * first character is a single / octal escape letter consumes it there, while the HTML-only decode still spells it.
 */
const DECODERS: readonly (readonly Codec[])[] = [
  ['percent', 'js', 'html'],
  ['percent'],
  ['js'],
  ['html'],
]

/** One left-to-right pass of `codecs` (each decode strictly shortens the text; another introducer stays literal). */
function decodePass(t: string, codecs: readonly Codec[]): Pass {
  let out = ''
  let i = 0
  while (i < t.length) {
    const c = t[i]
    const step =
      c === '%' && codecs.includes('percent')
        ? percentStep(t, i)
        : c === '\\' && codecs.includes('js')
          ? backslashStep(t, i)
          : c === '&' && codecs.includes('html')
            ? ampStep(t, i)
            : null
    if (step === 'opaque') return { kind: 'opaque' }
    if (step === null) {
      out += c
      i += 1
    } else [out, i] = [out + step[0], step[1]]
  }
  return { kind: 'text', text: out }
}

/**
 * S1-RK7: the raw plane and every text any sequence of `DECODERS` passes reaches (a superset of each single-codec
 * fixpoint and of every interleaving of them). Each changing pass strictly shortens the text and a reached text is
 * expanded once, so the closure is finite; a pass that does not shorten (never expected) or an opaque spelling (a
 * malformed `%XX` run) yields `null`.
 */
function decodedLayers(raw: string): readonly string[] | null {
  const seen = new Set([raw])
  const layers = [raw]
  for (let k = 0; k < layers.length; k += 1) {
    const cur = layers[k]!
    for (const codecs of DECODERS) {
      const next = decodePass(cur, codecs)
      if (next.kind === 'opaque') return null
      if (next.text === cur || seen.has(next.text)) continue
      if (next.text.length >= cur.length) return null
      seen.add(next.text)
      layers.push(next.text)
    }
  }
  return layers
}

/**
 * Custody holds no single reading of the request's header plane: it was never recorded (an empty stand-in, not a request
 * that sent no header), or a name repeats, so the server may have read another copy.
 */
function headerPlaneUnread(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const names = Object.keys(arm.fact.requestHeaders)
  // An unrecorded plane is unobserved under any name, so an empty one is asked for a name every request sends.
  return (names.length === 0 ? ['host'] : names).some(name => {
    const lines = p.view.wireHeaders(arm.ref, 'request', name)
    return 'kind' in lines || lines.length > 1
  })
}

/**
 * The sealed request may carry `nonce` (a5a9, S1-RK7): `requestCarries` sees it (verbatim, percent-decoded or in the
 * decoded JSON tree), or a request plane carries it under a codec the browser or the app may decode on render: any layer
 * of its decode closure (`decodedLayers`: percent, JS / JSON string escapes, HTML references, alone or combined, at any
 * nesting), canonical reflection text included, spells it verbatim, as CSS escapes, or as a Base64 / Base64URL core at
 * any byte alignment (the CSS and Base64 scans read the raw plane AND every decoded layer). An unreadable body, an unread
 * header plane (`headerPlaneUnread`) or an opaque plane fails closed; a bare `%` or an unrelated escape no longer does (`requestCarries`'s undecidable `null` is decided here).
 */
function requestMayCarry(p: FactEvidenceProjection, arm: CustodyArm, nonce: string): boolean {
  if (headerPlaneUnread(p, arm) || requestCarries(p, arm, nonce) === true) return true
  const planes = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders)]
  const body = p.view.rawBodyText(arm.ref, 'request')
  if ('kind' in body && body.suffix !== 'envelope_absent') return true
  if (!('kind' in body)) planes.push(p.view.read(body))
  const cores = threeAlignmentBase64Cores(nonce)
  return planes.some(raw => {
    const layers = decodedLayers(raw)
    if (layers === null) return true
    return layers
      .flatMap(t => [t, canonicalizeReflectionText(t).text])
      .some(
        t => t.includes(nonce) || cssUnescaped(t).includes(nonce) || cores.some(c => t.includes(c)),
      )
  })
}

/**
 * The probe load (direct navigation) or the cited stored write (`write`, 3k3) must be the sink nonce's sole sealed
 * delivery. Any other projected exchange (an
 * unprojectable one included) that carries, may carry or cannot be read for the nonce is an alternate planting path (a
 * stored write the `reflected` / `dom` label would launder past the privileged-writer veto), unless the host seals it
 * strictly after the probe load as a decoded read (the probe page's own subresource echoing its URL never plants).
 * A request that may carry it under any decoded layer (`requestMayCarry`: an escape, a nested encoding) is such a path.
 * K1d: the cited writer's own request sealed before the view (`writerPriorRequest`: a retry after a `422`, a draft before
 * its publish) is that writer's delivery too, so it is no alternate path.
 */
function nonceDeliveredOffProbe(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  nonce: string,
  write: CustodyArm | null,
): boolean {
  return p.facts.some(fact => {
    if (fact.exchangeId === probe.fact.exchangeId) return false
    if (write !== null && fact.exchangeId === write.fact.exchangeId) return false
    const arm = p.arm(fact)
    if (arm === null) return true
    if (!requestMayCarry(p, arm, nonce)) return false
    if (write !== null && writerPriorRequest(p, probe, write, arm, nonce)) return false
    const op = p.view.decodedOperation(arm.ref)
    const laterRead = op.ok && op.value.isReadOperation
    return !(laterRead && p.view.order(probe.ref, arm.ref) === 'before')
  })
}

const TWIN_BEFORE_WRITE = need(
  { kind: 'before', a: 'twin', b: 'write' },
  'clean_twin_after_sink_write',
)
const WRITE_BEFORE_VIEW = need(
  { kind: 'before', a: 'write', b: 'probe' },
  'frame_precedes_sink_write',
)
/** The sealed order alone: `same` binds neither two credential-free visits nor a renewed cookie (`sameRenewedSession`). */
const STORED_ORDER = all(TWIN_BEFORE_WRITE, WRITE_BEFORE_VIEW)
/** 3k3: the clean twin is the viewer's own visit before the write, and the write precedes the executing view. */
const STORED_VIEW = all(
  TWIN_BEFORE_WRITE,
  WRITE_BEFORE_VIEW,
  need({ kind: 'same', a: 'twin', b: 'probe', axis: ['principal'] }, 'clean_twin_not_viewer'),
)
/** 3k3: a credentialed writer's principal contradicts the viewer's (a same-principal render is self-XSS). */
const WRITER_NOT_VIEWER = all(
  need(
    { kind: 'neg_control', a: 'write', ctrl: 'probe', dimension: 'principal' },
    'frame_is_writer_self_render',
  ),
)
const tree = (
  p: FactEvidenceProjection,
  node: typeof STORED_ORDER | typeof STORED_VIEW | typeof WRITER_NOT_VIEWER,
  arms: Readonly<Record<string, string>>,
): Discharge | null => {
  const r = evaluateObligationTree(node, p.view, { arms, groups: {} })
  return r.ok
    ? null
    : Object.freeze({ ok: false, rejectCode: 'causal_boundary_uncontrolled', unsat: r })
}
/** The broker-attested persona whose session, vault or renewed, the hop rode (`null`: unbound, jar-only or liveness-ablated). */
const attestedHandle = ({ wireAuthCustody: c }: CustodyArm['fact']): string | null =>
  c === null || c.hostPersonaBinding.kind === 'unbound' || sealedPersonaSession(c) === null
    ? null
    : c.hostPersonaBinding.personaHandle
/** Every credential atom on the wire is one the persona binding claims: no jar-mixed cookie may be the real principal. */
const personaAtomsOnly = ({ wireAuthCustody: c }: CustodyArm['fact']): boolean =>
  c !== null && sealedPersonaSession(c)?.bound.length === c.wireCredentialAtoms.length
/**
 * Every credential slot the recorded request shows is one the broker projected: each attested or credential header, each
 * `Cookie` pair once. A whole `=`-less cookie plane beside a cookie atom is a redaction stand-in (the broker mints no
 * atom from a nameless cookie); a nameless pair beside others is a credential no atom names.
 */
function recordedSlotsProjected(f: CustodyArm['fact'], atoms: ReadonlySet<string>): boolean {
  const has = (carrier: string, name: string) => atoms.has(JSON.stringify([carrier, name]))
  const cookieAtom = f.wireAuthCustody?.wireCredentialAtoms.some(a => a.carrier === 'cookie')
  const entries = credentialHeaderEntries(f).map(([n, v]) => [n.trim().toLowerCase(), v] as const)
  const names = [...entries.map(([n]) => n), ...f.attestedAuthHeaders]
  if (!names.every(n => (n === 'cookie' ? cookieAtom === true : has('header', n)))) return false
  return entries.every(([name, value]) => {
    if (name !== 'cookie' || !(value.includes('=') || value.includes(';'))) return true
    const pairs = value.split(';').filter(x => x.trim() !== '')
    const cookies = pairs.map(x => x.slice(0, Math.max(0, x.indexOf('='))).trim())
    return new Set(cookies).size === cookies.length && cookies.every(n => has('cookie', n))
  })
}
/**
 * The persona a writer's hop rode and nothing else (`null`: unproven, so the write may be another principal's): an
 * attested handle, one value per (carrier, name) slot, only the persona's atoms, and no recorded credential outside them.
 */
function soleHandle(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const handle = attestedHandle(arm.fact)
  const c = arm.fact.wireAuthCustody
  if (handle === null || c === null) return null
  const slots = new Set(c.wireCredentialAtoms.map(a => JSON.stringify([a.carrier, a.name])))
  return slots.size === c.wireCredentialAtoms.length &&
    personaAtomsOnly(arm.fact) &&
    !headerPlaneUnread(p, arm) &&
    recordedSlotsProjected(arm.fact, slots)
    ? handle
    : null
}
/**
 * The twin and the view rode one persona session, at least one of them on a cookie the server renewed: the same persona,
 * vault values, slots, jar and cookie scopes (when both are renewed), and no other credential on either. The wire values
 * moved, so `same` principal cannot bind them.
 */
function sameRenewedSession(p: FactEvidenceProjection, twin: CustodyArm, probe: CustodyArm) {
  const [a, b] = [twin, probe].map(x =>
    soleHandle(p, x) === null ? null : sealedPersonaSession(x.fact.wireAuthCustody),
  )
  return (
    !!a &&
    !!b &&
    a.session === b.session &&
    (a.renewedIn ?? b.renewedIn) !== null &&
    (a.renewedIn === null || b.renewedIn === null || a.renewedIn === b.renewedIn)
  )
}
/**
 * No plane names a principal: the broker attests zero credential atoms, no persona, no auth header and none withheld,
 * and neither the recorded headers nor the host's actor label shows one (an unattested hop is never credential-free).
 * Callers refuse an unread header plane, which may hide a session cookie: `requestMayCarry` on a view or twin,
 * `headerPlaneUnread` on a write.
 */
const attestedCredentialFree = (f: CustodyArm['fact']): boolean =>
  f.wireAuthCustody !== null &&
  f.wireAuthCustody.hostPersonaBinding.kind === 'unbound' &&
  f.wireAuthCustody.livenessAblatedAtomHmac === null &&
  f.isAnonymous &&
  f.attestedAuthHeaders.length === 0 &&
  hasNoCredential(f)

/** Who the broker attests executed the stored copy: a persona, or a visitor whose requests carried no credential. */
export type StoredViewerCustody =
  | { readonly kind: 'attested_persona'; readonly handle: string }
  | { readonly kind: 'attested_credential_free' }

/**
 * The view's attested viewer (`null`: none). A credential-free visitor counts only opposite a sole persona writer
 * (`soleHandle`) and only when the clean twin is credential-free too: beside an anonymous writer it is no second principal.
 */
function storedViewerOf(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  twin: CustodyArm,
  write: CustodyArm,
): StoredViewerCustody | null {
  const handle = attestedHandle(probe.fact)
  if (handle !== null) return { kind: 'attested_persona', handle }
  return soleHandle(p, write) !== null &&
    attestedCredentialFree(twin.fact) &&
    attestedCredentialFree(probe.fact)
    ? { kind: 'attested_credential_free' }
    : null
}

/**
 * K1d: `arm` is the cited writer's own request, sealed strictly before the view. Both hops are broker-attested personas
 * and one persona (one handle, only that persona's atoms on the wire, sharing no wire atom or vault lineage with the
 * viewer). An anonymous, unbound or jar-mixed hop, any other persona (a privileged author, the viewer) and an unordered
 * or later request never qualify. Nor does a request that only may carry the nonce (`requestMayCarry`: an HTML
 * reference, a CSS escape, an unreadable body): it must be proven.
 */
const sharesWireAtom = (a: CustodyArm['fact'], b: CustodyArm['fact']): boolean => {
  const hb = new Set(b.wireAuthCustody?.wireCredentialAtoms.map(t => t.valueHmac) ?? [])
  return a.wireAuthCustody?.wireCredentialAtoms.some(t => hb.has(t.valueHmac)) === true
}

function writerPriorRequest(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  write: CustodyArm,
  arm: CustodyArm,
  nonce: string,
): boolean {
  const handle = soleHandle(p, arm)
  return (
    requestCarries(p, arm, nonce) === true &&
    p.view.order(arm.ref, probe.ref) === 'before' &&
    handle !== null &&
    handle === soleHandle(p, write) &&
    !sharesWireAtom(arm.fact, probe.fact) &&
    !sharesSealedLineage(arm.fact.wireAuthCustody, probe.fact.wireAuthCustody)
  )
}

/** 3k3 stored-view seals on a gate-admitted stored custody (each only vetoes; `null`: every seal holds). */
function storedViewGate(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  twin: CustodyArm,
  write: CustodyArm,
  c: BrowserSinkCustody,
): Discharge | null {
  if (c.mint.mintedByHost !== true)
    return miss('causal_effect_unwitnessed', 'stored_nonce_not_host_minted')
  if (!writeCommitted(p, write)) return miss('causal_effect_unwitnessed', 'stored_write_unserved')
  const ids = { probe: probe.fact.exchangeId, twin: twin.fact.exchangeId }
  const arms = { ...ids, write: write.fact.exchangeId }
  const viewer = storedViewerOf(p, probe, twin, write)
  const visitor = viewer?.kind === 'attested_credential_free'
  const orderOnly = visitor || sameRenewedSession(p, twin, probe)
  const order = tree(p, orderOnly ? STORED_ORDER : STORED_VIEW, arms)
  if (order !== null) return order
  // a5a9: a render request that may carry the nonce (a reflection, never the stored copy). Judged after `STORED_VIEW`, which names an unrecorded
  // header plane as the principal it leaves unproven.
  if (requestMayCarry(p, probe, c.mint.nonce))
    return miss('causal_effect_unwitnessed', 'stored_render_carries_payload')
  // The writer rode its own persona's credential and the viewer none at all, so the page served the copy to the public.
  if (visitor) return null
  const viewerHandle = soleHandle(p, probe)
  const twinIsViewer = orderOnly || soleHandle(p, twin) === viewerHandle
  // A broker-attested credential-free write (the gate admits an `anon` writer only so) is no principal: the viewer must be
  // one persona and nothing else, and the clean twin that persona's own visit (`same` principal compares wire atoms only).
  if (attestedCredentialFree(write.fact) && !headerPlaneUnread(p, write)) {
    if (viewerHandle === null)
      return miss('causal_boundary_uncontrolled', 'viewer_not_attested_persona')
    return twinIsViewer ? null : miss('causal_boundary_uncontrolled', 'clean_twin_not_viewer')
  }
  const distinct = tree(p, WRITER_NOT_VIEWER, { write: arms.write, probe: arms.probe })
  if (distinct !== null) return distinct
  // Two sessions of one account contradict on atoms yet are one principal: only two broker-attested personas with
  // different handles, and no vault value behind both (a renewed cookie hides its root), prove writer != viewer. An
  // unbound, unattested or jar-mixed persona on either hop is indistinguishable from a self-render and fails closed.
  const writerHandle = soleHandle(p, write)
  if (writerHandle === null || viewerHandle === null)
    return miss('causal_boundary_uncontrolled', 'writer_viewer_persona_unattested')
  if (!twinIsViewer) return miss('causal_boundary_uncontrolled', 'clean_twin_not_viewer')
  return writerHandle === viewerHandle ||
    sharesSealedLineage(write.fact.wireAuthCustody, probe.fact.wireAuthCustody)
    ? miss('causal_boundary_uncontrolled', 'frame_is_writer_self_render')
    : null
}

/** The sealed load's wire status is a `2xx` (an integer status only: a malformed one never credits). */
const wire2xx = (arm: CustodyArm): boolean => outcomeIsOk(foldStatus(arm.fact.status))

/** A replayed custody's execution tag (`null`: no readable tag; `browserSinkGate` rejects the shape). */
export const executionKindOf = (c: unknown): unknown => {
  if (typeof c !== 'object' || c === null) return null
  const x: unknown = Reflect.get(c, 'execution')
  return typeof x === 'object' && x !== null ? Reflect.get(x, 'kind') : null
}

function evaluateBrowserSinkEffect(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  input: BrowserSinkEffectInput,
): Discharge {
  const twin = sealedArm(p, input.twinLoad)
  if (twin === null || twin.fact.exchangeId === probe.fact.exchangeId)
    return miss('causal_spec_malformed', 'clean_twin_unsealed')
  const delivered = deliveredWrite(p, probe, twin, input.delivery)
  if (delivered.kind === 'unsealed') return miss('causal_spec_malformed', 'stored_write_unsealed')
  const write = delivered.kind === 'write' ? delivered.arm : null
  const c = input.custody
  // A message delivery is exactly a message execution (either alone is a mislabelled custody).
  const messageDelivery = input.delivery.kind === 'cross_origin_message'
  if (messageDelivery !== (executionKindOf(c) === 'cross_origin_message'))
    return miss('causal_spec_malformed', 'execution_delivery_mismatch')
  // DJ-CBR-1a: a message twin's receiving frame is an out-of-process iframe whose document body only its own CDP
  // session reads; its frame-bound twin receipt (`messageGate`) witnesses the live document, so its sealed load need
  // only be a wire `2xx`. Every other twin is a served page.
  if (!(messageDelivery ? wire2xx(twin) : served(p, twin)))
    return miss('causal_boundary_uncontrolled', 'clean_twin_unserved')
  const sealedWrite =
    write === null
      ? null
      : { fact: write.fact, carries: (t: string) => requestCarries(p, write, t) === true }
  const sinkArms = { frameLoad: probe.fact, twinLoad: twin.fact, write: sealedWrite }
  const vetoed = browserSinkGate(c, sinkArms)
  if (vetoed !== null) return miss(vetoed.rejectCode, vetoed.unsat.reason)
  // `browserSinkGate` admitted the custody: its nonce is a well-formed host sink nonce.
  const nonce = c.mint.nonce
  if (requestMayCarry(p, twin, nonce))
    return miss('causal_boundary_uncontrolled', 'clean_twin_load_carries_payload')
  const delivery = deliveryGate(p, probe, twin, write, c)
  if (delivery !== null) return delivery
  // Judged last, so this reason names a round whose every other seal held: only the twin's page is unproven.
  if (!samePageRoute(p, probe, twin, nonce))
    return miss('causal_boundary_uncontrolled', 'clean_twin_not_same_page')
  return Object.freeze({ ok: true, entropyBits: nonce.length * 6 })
}

/** The sealed write a delivery cites (`unsealed`: a stored delivery naming no fresh sealed arm, or an unknown tag). */
type DeliveredWrite =
  | { readonly kind: 'none' }
  | { readonly kind: 'write'; readonly arm: CustodyArm }
  | { readonly kind: 'unsealed' }

/** A replayed input that predates the delivery tag (or names an unknown one) is typed `never` here: fails closed. */
const undeliveredTag = (_: never): DeliveredWrite => ({ kind: 'unsealed' })

function deliveredWrite(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  twin: CustodyArm,
  d: BrowserSinkDelivery<string>,
): DeliveredWrite {
  if (typeof d !== 'object' || d === null) return { kind: 'unsealed' }
  switch (d.kind) {
    case 'navigation':
    case 'cross_origin_message':
      return { kind: 'none' }
    case 'stored_write': {
      const w = sealedArm(p, d.write)
      const reused = w !== null && [probe, twin].some(a => a.fact.exchangeId === w.fact.exchangeId)
      return w === null || reused ? { kind: 'unsealed' } : { kind: 'write', arm: w }
    }
    default:
      return undeliveredTag(d)
  }
}

/** The execution arm's wire delivery seals on a gate-admitted custody (each only vetoes; `null`: every seal holds). */
function deliveryGate(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  twin: CustodyArm,
  write: CustodyArm | null,
  c: BrowserSinkCustody,
): Discharge | null {
  const nonce = c.mint.nonce
  const x = c.execution
  switch (x.kind) {
    case 'stored':
      // `browserSinkGate` admits a stored custody only with its sealed write (`execution_write_mismatch`). The cited
      // write is the nonce's sole delivery: another hop that planted it (a privileged author's copy) is not this write.
      if (write === null) return miss('causal_spec_malformed', 'stored_write_unsealed')
      return storedViewGate(p, probe, twin, write, c) ?? soleDelivery(p, probe, nonce, write)
    case 'reflected':
      if (!forceableCarries(p, probe, nonce))
        return miss('causal_effect_unwitnessed', 'reflected_load_lacks_payload')
      return soleDelivery(p, probe, nonce, null)
    case 'dom':
      return soleDelivery(p, probe, nonce, null)
    case 'cross_origin_message':
      // The receiving frame's own load (target, `Referer`, body) never carried it: only the message did.
      if (requestMayCarry(p, probe, nonce))
        return miss('causal_effect_unwitnessed', 'message_probe_load_carries_nonce')
      return soleDelivery(p, probe, nonce, null)
    default:
      return assertNever(x)
  }
}

const soleDelivery = (
  p: FactEvidenceProjection,
  probe: CustodyArm,
  nonce: string,
  write: CustodyArm | null,
) =>
  nonceDeliveredOffProbe(p, probe, nonce, write)
    ? miss('causal_effect_unwitnessed', 'sink_nonce_delivered_off_probe')
    : null

function assertNever(x: never): never {
  throw new TypeError(`unknown browser_sink execution arm ${JSON.stringify(x)}`)
}

/** The discovered `browser_sink` module (`generated-effects-index.ts`): its silent clean twin is its own control. */
export const browserSinkEffectModule = definePureEffectModule({
  kind: 'browser_sink',
  boundary: 'effect_controlled',
  evaluate: (ctx, input: BrowserSinkEffectInput): Discharge =>
    evaluateBrowserSinkEffect(ctx.projection, ctx.probe, input),
})
