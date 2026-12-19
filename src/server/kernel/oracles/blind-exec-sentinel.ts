/**
 * C65-W0K3 `blind_exec_sentinel` oracle (pure, sync, fail-closed): out-of-band proof that a target evaluated an injected
 * expression and wrote its value into the host-attested writable sentinel drop directory (`kovo.mint('fsSnapshot')`
 * listings: entry name + content SHA-256).
 *
 * Confirms only when ALL hold:
 *   - the sentinel mount is host-attested writable (a read-only / absent mount is `unsupported_environment`);
 *   - exactly two host-minted operand pairs, four distinct 31-bit operands (`[2^30, 2^31)`, ~30 bits of entropy each)
 *     yielding two distinct products, so a non-evaluating target guesses both products with probability far below `1e-18`;
 *   - host order `before < control < afterControl < probe A < afterA < probe B < afterB` (one sealed timeline);
 *   - the drop dir is empty before the control and stays empty after an ok/PRG control (inert control in the expression's
 *     slot, matching the probes on every non-expression plane, principal and non-volatile header);
 *   - control and probes are one operation (`bindEvidence`); each expression reaches the server only inside its slot
 *     and the twin probes agree outside it (`compute-expr-wire` BH89 operand custody), so app arithmetic over sibling
 *     fields never answers; no cited request carries either product (a plain upload / reflection never writes it);
 *   - each expression adds code syntax beyond calculator grammar at every decode depth (both in each operand's wire
 *     field segment and relative to `control.literal`, so bare `a*b` or framing inherited from the control never counts);
 *   - each probe adds a NEW drop entry (absent in both entry and product-digest form from the previous listing) whose
 *     bytes are exactly the canonical `P`, `P\n` or `P\r\n` (no whitespace trim, no padding).
 * The verdict is `blind_exec` when every pair's entry instead folds the host-attested process-only environment secret
 * (`P:secret`, same three canonical forms) and no cited request carries that secret; otherwise `expression_eval_write`.
 */
import { createHash } from 'node:crypto'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import {
  evaluateObligationTree,
  need,
  type CausesOf,
  type CodesOf,
  type ObligationUnsat,
} from '../primitives/index.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  bareOperandRequest,
  containsBoundedNumber,
  echoViews,
  operandOutsideExpr,
  type OperandCustodyArm,
  requestPlanes,
  requestText,
} from '../support/compute-expr-wire.ts'
import { isVolatileTransportHeader, repeatsHeaderName } from '../support/request-credentials.ts'
import {
  exchangeIsPostRedirectGet,
  foldOutcome,
  outcomeIsOk,
  type OutcomeExchange,
} from '../support/typed-outcome.ts'

/** One brokered exchange (raw wire fields; only the seal and `compute-expr-wire` read its planes). */
export interface BlindExecExchange extends OutcomeExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
}

/** One attested drop-dir entry: file name and SHA-256 (lowercase hex) of its raw bytes. */
export interface BlindExecDropEntry {
  readonly name: string
  readonly contentSha256: string
}

/** One host `fsSnapshot` listing of the sentinel drop dir at host seq `seq`. */
export interface BlindExecDropSnapshot {
  readonly seq: number
  readonly entries: readonly BlindExecDropEntry[]
}

/** Host-minted decimal operands, the expression carrying both, its probe and the listing taken right after it. */
export interface BlindExecPair {
  readonly operands: readonly [string, string]
  readonly expr: string
  readonly probe: BlindExecExchange
  readonly afterProbe: BlindExecDropSnapshot
}

/** The sentinel mount as the host attests it (`ProveFsSentinelPort`): only a writable mount can be written. */
export type BlindExecMount =
  | { readonly kind: 'writable' }
  | { readonly kind: 'read_only' }
  | { readonly kind: 'unavailable' }

/** A secret the host placed only in the target process environment (never on disk, never sent), or none. */
export type BlindExecEnvSecret =
  | { readonly kind: 'attested'; readonly value: string }
  | { readonly kind: 'none' }

export interface BlindExecInput {
  readonly mount: BlindExecMount
  readonly envSecret: BlindExecEnvSecret
  readonly before: BlindExecDropSnapshot
  /** The inert literal sent in the expression's slot, its exchange and the listing right after it. */
  readonly control: {
    readonly literal: string
    readonly exchange: BlindExecExchange
    readonly after: BlindExecDropSnapshot
  }
  readonly pairs: readonly BlindExecPair[]
}

const REASONS = {
  blind_exec_malformed_input: 'operands, expressions, exchanges or listings are malformed',
  unsupported_environment: 'the sentinel mount is not host-attested writable',
  blind_exec_pair_count: 'exactly two independent operand pairs are required',
  blind_exec_unattested: 'an exchange or listing is not admitted to one sealed host timeline',
  blind_exec_out_of_order:
    'host order is not before < control < probe A < probe B with a listing after each',
  blind_exec_operation_unbound: 'a probe is not the same operation as the inert control',
  blind_exec_expr_not_sent: 'a probe request does not carry its expression',
  blind_exec_bare_arithmetic:
    'an expression is bare calculator arithmetic (a by-design formula field, not injected evaluation)',
  blind_exec_operand_outside_expr:
    'an operand reaches the server outside its expression slot (app arithmetic)',
  blind_exec_request_carries_product:
    'a cited request carries a product (plain upload / reflection)',
  blind_exec_drop_not_clean: 'the drop dir was not empty before the control',
  blind_exec_control_tripped: 'the inert control wrote into the drop dir',
  blind_exec_drop_mismatch: 'a probe added no new entry with canonical product bytes',
} as const

export type BlindExecRejectCode = keyof typeof REASONS
export type BlindExecKind = 'blind_exec' | 'expression_eval_write'

export type BlindExecVerdict =
  | {
      readonly confirmed: true
      readonly kind: BlindExecKind
      readonly reason: string
      readonly evidence: readonly string[]
    }
  | {
      readonly confirmed: false
      readonly reasonCode: Exclude<BlindExecRejectCode, 'blind_exec_out_of_order'>
      readonly reason: string
      readonly evidence: readonly string[]
    }
  /** C85-W1-K3B: a host-order reject always carries the frozen UNSAT diff of the first unmet `Before` leg. */
  | {
      readonly confirmed: false
      readonly reasonCode: 'blind_exec_out_of_order'
      readonly reason: string
      readonly evidence: readonly string[]
      readonly unsat: BlindExecOrderUnsat
    }
type BlindExecOrderUnsat = ObligationUnsat<CodesOf<typeof BEFORE>, CausesOf<typeof BEFORE>>

const no = (
  code: Exclude<BlindExecRejectCode, 'blind_exec_out_of_order'>,
  evidence: readonly string[] = [],
): BlindExecVerdict =>
  Object.freeze({ confirmed: false, reasonCode: code, reason: REASONS[code], evidence })

const MIN_OPERAND = 1n << 30n
const MAX_OPERAND = 1n << 31n
const DECIMAL_RE = /^[1-9][0-9]*$/ // @syntactic-regex: canonical decimal operand
const HEX_SHA256_RE = /^[0-9a-f]{64}$/ // @syntactic-regex: SHA-256 hex digest
const SECRET_RE = /^[0-9a-f]{32,128}$/ // @syntactic-regex: hex secret token
/**
 * Bare calculator / formula grammar (`compute-expr` charset widened by the formula-engine operators a by-design
 * spreadsheet / math field also evaluates: brackets, range `:`, string quotes, `|`, `~`): an expression wholly inside
 * it adds no code syntax.
 */
// @syntactic-regex: calculator grammar charset (wire syntax, no vocabulary)
const CALCULATOR_GRAMMAR_RE =
  /^(?:[\sA-Za-z0-9+\-*/%^().,=!\[\]:'"|~]|\\[bfnrt/]|\\u[\dA-Fa-f]{4})*$/
/**
 * Formula infix comparison / shift between operand tokens (`1<2`, `1%>0`, `1<<0`): calculator grammar, so it is
 * rewritten to `-` before the charset test. A template delimiter (`<%=` / `%>`) never sits between two operands.
 */
// @syntactic-regex: formula infix comparison / shift operator between operand tokens
const FORMULA_INFIX_RE =
  /(?<=[A-Za-z0-9).%\]'"]\s*)(?:<<|>>>|>>|<=|>=|<>|<|>)(?=\s*[A-Za-z0-9(.+\-['"])/g
/** Spreadsheet array constant (`{1;2}`, `{"x"}`): constants only (no operator / call), rewritten to `(1)`. */
// @syntactic-regex: formula array-constant literal (wire syntax, no vocabulary)
const ARRAY_CONSTANT_RE = /\{[\s0-9A-Za-z.,;'"!-]*\}/g
const calculatorGrammar = (t: string): boolean =>
  // @syntactic-regex: calculator grammar over normalized formula operators
  CALCULATOR_GRAMMAR_RE.test(t.replace(ARRAY_CONSTANT_RE, '(1)').replace(FORMULA_INFIX_RE, '-'))

/**
 * Wire field edges (form / query pair and key-value separators, path-query and fragment starts). Code syntax beyond an
 * edge sits in a sibling field, not in the evaluated value (`f=a*b&out=x` evaluates bare `a*b`), so the segment
 * holding an operand must itself carry it. A JSON leaf never spans fields (`compute-expr-wire` slot custody).
 */
const FIELD_EDGES = ['&', '=', ';', '?', '#']
const fieldSegments = (v: string): string[] =>
  FIELD_EDGES.reduce<string[]>((segs, d) => segs.flatMap(s => s.split(d)), [v])
/** Substring `v` actually substituted relative to `ctl` (strips their shared framing prefix and suffix). */
const stripSharedFrame = (v: string, ctl: string): string => {
  let pre = 0
  while (pre < v.length && pre < ctl.length && v[pre] === ctl[pre]) pre += 1
  let suf = 0
  while (
    suf < v.length - pre &&
    suf < ctl.length - pre &&
    v[v.length - 1 - suf] === ctl[ctl.length - 1 - suf]
  )
    suf += 1
  return v.slice(pre, v.length - suf)
}
/** Some decode depth of `p.expr` (whole, control-stripped delta, or an operand's field segment) is calculator grammar. */
const bareArithmetic = (p: BlindExecPair, ctlViews: readonly string[]): boolean =>
  echoViews(p.expr).some(v =>
    [v, ...ctlViews.map(c => stripSharedFrame(v, c))].some(
      t =>
        calculatorGrammar(t) ||
        fieldSegments(t).some(
          seg => p.operands.some(o => containsBoundedNumber(seg, o)) && calculatorGrammar(seg),
        ),
    ),
  )

const isOperand = (s: unknown): s is string =>
  // @syntactic-regex: canonical decimal operand
  typeof s === 'string' && DECIMAL_RE.test(s) && BigInt(s) >= MIN_OPERAND && BigInt(s) < MAX_OPERAND
const isListing = (s: BlindExecDropSnapshot | null | undefined): boolean =>
  !!s &&
  Array.isArray(s.entries) &&
  s.entries.every(
    // @syntactic-regex: SHA-256 hex digest
    e => typeof e?.name === 'string' && e.name !== '' && HEX_SHA256_RE.test(e.contentSha256),
  )
const isExchange = (x: BlindExecExchange | null | undefined): boolean =>
  !!x &&
  typeof x.exchangeId === 'string' &&
  x.exchangeId !== '' &&
  typeof x.origin === 'string' &&
  typeof x.method === 'string' &&
  x.method !== '' &&
  typeof x.pathAndQuery === 'string' &&
  x.pathAndQuery !== ''

/** SHA-256 of each canonical byte form of `value`: exactly `value`, `value\n`, `value\r\n`. */
const canonicalDigests = (value: string): ReadonlySet<string> =>
  new Set(
    [value, `${value}\n`, `${value}\r\n`].map(b =>
      createHash('sha256').update(b, 'utf8').digest('hex'),
    ),
  )

type Point = BlindExecExchange | BlindExecDropSnapshot
const TIMELINE_EPOCH: TimelineEpoch = Object.freeze({ id: 'blind-exec-sentinel-timeline' })
/** C78-W3C `Before`: host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'blind_exec_arm_not_before')
// Listings carry no wire planes.
const NO_PLANES = Object.freeze({
  origin: null,
  requestHeaders: null,
  requestBody: null,
  responseHeaders: null,
  responseBody: null,
})

interface SealedTimeline {
  /** The UNSAT diff of the first `Before(prev, next)` leg `chain` fails (`null`: strictly ordered). */
  readonly unordered: (chain: readonly Point[]) => BlindExecOrderUnsat | null
  readonly body: (ex: BlindExecExchange) => string | undefined | null
}

/**
 * Every exchange and listing in one unstamped `outcome_oracle_exchanges` view (`legacy_host_window`: strict host
 * completion-seq order; only the seal reads `seq` and request bodies). `unordered` is `null` iff each point is
 * strictly `before` the next. Unsealable: `null`.
 */
function timelineOf(points: readonly Point[]): SealedTimeline | null {
  const ids = new Map<Point, string>()
  const arms = points.map((p, i) => {
    const exchangeId = `blind-exec-point-${i}`
    ids.set(p, exchangeId)
    if (!('entries' in p)) return { ...p, exchangeId }
    const { entries: _entries, ...at } = p
    return { ...at, ...NO_PLANES, exchangeId, method: '', pathAndQuery: '', status: 0 }
  })
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: TIMELINE_EPOCH,
      custody: 'legacy_host_window',
      exchanges: arms,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const refs = points.map(p => view.ref(ids.get(p) ?? ''))
  if (refs.some(r => 'kind' in r)) return null
  return {
    unordered: chain => {
      for (const [i, p] of chain.entries()) {
        if (i === 0) continue
        const arms = { a: ids.get(chain[i - 1]!) ?? '', b: ids.get(p) ?? '' }
        const leg = evaluateObligationTree(BEFORE, view, { arms, groups: {} })
        if (!leg.ok) return leg
      }
      return null
    },
    body: ex => {
      const r = view.ref(ids.get(ex) ?? '')
      if ('kind' in r) return null
      const att = view.rawBodyText(r, 'request')
      if (!('kind' in att)) return view.read(att)
      return att.suffix === 'envelope_absent' ? undefined : null
    },
  }
}

/** Any decode depth of `plane` carries any decode view of `needle`. */
const planeCarries = (plane: string, needle: string): boolean => {
  const views = echoViews(needle)
  return echoViews(plane).some(v => views.some(n => v.includes(n)))
}

/** Any decode depth of the request planes carries `needle` (digit-bounded when numeric). */
const carries = (ex: BlindExecExchange, needle: string, numeric: boolean): boolean =>
  echoViews(requestText(ex)).some(v =>
    numeric ? containsBoundedNumber(v, needle) : echoViews(needle).some(n => v.includes(n)),
  )

/** Any decode depth of the request planes carries lowercase hex `secret` (case-insensitive). */
const carriesHexSecret = (ex: BlindExecExchange, secret: string): boolean =>
  echoViews(requestText(ex)).some(v => v.toLowerCase().includes(secret))

interface SemanticHeader {
  readonly name: string
  readonly raw: string
  readonly value: string
}

/** Non-volatile request headers in canonical sorted order (credentials kept for principal parity). */
function semanticHeaders(ex: BlindExecExchange): SemanticHeader[] {
  const out: SemanticHeader[] = []
  for (const [k, v] of Object.entries(ex.requestHeaders ?? {})) {
    const name = k.trim().toLowerCase()
    if (!name || isVolatileTransportHeader(name)) continue
    out.push({ name, raw: `${k}:${v}`, value: v.trim() })
  }
  return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
}

/**
 * Every plane NOT carrying `p.expr` must match the inert control verbatim (query, body, credentials and non-volatile
 * headers), so an unauthenticated, dry-run or differently framed control can never bypass `blind_exec_control_tripped`.
 */
function controlMatchesProbe(
  ctl: BlindExecExchange,
  literal: string,
  p: BlindExecPair,
  bodyOf: SealedTimeline['body'],
): boolean {
  const hdrs = (x: BlindExecExchange) => ({ requestHeaders: x.requestHeaders ?? null })
  if (repeatsHeaderName(hdrs(ctl)) || repeatsHeaderName(hdrs(p.probe))) return false
  const [ctlBody, probeBody] = [bodyOf(ctl), bodyOf(p.probe)]
  if (ctlBody === null || probeBody === null) return false
  const [cp, pp] = [requestPlanes(ctl), requestPlanes(p.probe)]
  if (!planeCarries(pp[0]!, p.expr) && pp[0] !== cp[0]) return false
  if (!planeCarries(pp[1]!, p.expr) && !planeCarries(pp[2]!, p.expr) && ctlBody !== probeBody)
    return false
  const [ch, ph] = [semanticHeaders(ctl), semanticHeaders(p.probe)]
  if (ch.length !== ph.length) return false
  return ch.every((cv, i) => {
    const pv = ph[i]!
    if (cv.name !== pv.name) return false
    return planeCarries(pv.raw, p.expr) ? planeCarries(cv.raw, literal) : cv.value === pv.value
  })
}

/** Evaluate one blind-execution sentinel round. Never throws on malformed input. */
export function assessBlindExecSentinel(input: BlindExecInput): BlindExecVerdict {
  const kind = input?.mount?.kind
  if (kind === 'read_only' || kind === 'unavailable') return no('unsupported_environment')
  if (kind !== 'writable') return no('blind_exec_malformed_input')
  const pairs = input.pairs
  if (!Array.isArray(pairs)) return no('blind_exec_malformed_input')
  if (pairs.length !== 2) return no('blind_exec_pair_count')
  const [A, B]: readonly (BlindExecPair | null | undefined)[] = pairs
  const { before, control } = input
  if (!A || !B) return no('blind_exec_malformed_input')
  const secret = input.envSecret?.kind === 'attested' ? input.envSecret.value : null
  if (
    // @syntactic-regex: hex secret token
    (input.envSecret?.kind !== 'none' && !SECRET_RE.test(secret ?? '')) ||
    !control ||
    typeof control.literal !== 'string' ||
    control.literal === '' ||
    ![before, control.after, A.afterProbe, B.afterProbe].every(isListing) ||
    ![control.exchange, A.probe, B.probe].every(isExchange) ||
    ![A, B].every(
      p => Array.isArray(p.operands) && p.operands.length === 2 && p.operands.every(isOperand),
    )
  )
    return no('blind_exec_malformed_input')
  const exs = [control.exchange, A.probe, B.probe]
  const evidence = exs.map(x => x.exchangeId)
  const operands = [...A.operands, ...B.operands]
  const products = [A, B].map(p => (BigInt(p.operands[0]) * BigInt(p.operands[1])).toString())
  if (
    new Set(operands).size !== 4 ||
    products[0] === products[1] ||
    new Set(evidence).size !== 3 ||
    [A, B].some(
      p => typeof p.expr !== 'string' || !p.operands.every(o => containsBoundedNumber(p.expr, o)),
    ) ||
    A.expr === B.expr ||
    operands.some(o => control.literal.includes(o))
  )
    return no('blind_exec_malformed_input', evidence)

  const points: readonly Point[] = [
    before,
    control.exchange,
    control.after,
    A.probe,
    A.afterProbe,
    B.probe,
    B.afterProbe,
  ]
  if (new Set(points).size !== points.length) return no('blind_exec_malformed_input', evidence)
  const timeline = timelineOf(points)
  if (!timeline) return no('blind_exec_unattested', evidence)
  const unsat = timeline.unordered(points)
  if (unsat !== null) {
    const code = 'blind_exec_out_of_order'
    return Object.freeze({
      confirmed: false,
      reasonCode: code,
      reason: REASONS[code],
      evidence,
      unsat,
    })
  }

  for (const p of [A, B]) {
    if (!bindEvidence([operationRequirement(p.probe, control.exchange)]).bound)
      return no('blind_exec_operation_unbound', [p.probe.exchangeId, control.exchange.exchangeId])
    if (!carries(p.probe, p.expr, false))
      return no('blind_exec_expr_not_sent', [p.probe.exchangeId])
    if (!controlMatchesProbe(control.exchange, control.literal, p, timeline.body))
      return no('blind_exec_operation_unbound', [p.probe.exchangeId, control.exchange.exchangeId])
  }
  if (!outcomeIsOk(foldOutcome(control.exchange)) && !exchangeIsPostRedirectGet(control.exchange))
    return no('blind_exec_operation_unbound', [control.exchange.exchangeId])
  const cs = [A, B].map(p => ({ expr: p.expr, factors: p.operands }))
  const arm = (p: BlindExecPair): OperandCustodyArm<BlindExecExchange> => ({
    exchange: p.probe,
    expr: p.expr,
    idSource: null,
  })
  const loose =
    bareOperandRequest(exs, cs) ??
    operandOutsideExpr(cs, [[arm(A), arm(B)]], {
      literal: control.literal,
      exchange: control.exchange,
    })
  if (loose) return no('blind_exec_operand_outside_expr', [loose.exchangeId])
  // The slot holds the whole expression, so non-calculator syntax in each operand's field segment (and in the delta
  // added relative to `control.literal`) must be in the evaluated value; framing inherited from the control or syntax
  // across a field edge never counts (R3-05 review).
  const ctlViews = echoViews(control.literal)
  const bare = [A, B].find(p => bareArithmetic(p, ctlViews))
  if (bare) return no('blind_exec_bare_arithmetic', [bare.probe.exchangeId])
  const echo = exs.find(x => products.some(p => carries(x, p, true)))
  if (echo) return no('blind_exec_request_carries_product', [echo.exchangeId])

  if (before.entries.length !== 0) return no('blind_exec_drop_not_clean', evidence)
  if (control.after.entries.length !== 0) return no('blind_exec_control_tripped', evidence)

  // A pair counts only through an entry NEW since the listing before its probe (a stale / pre-existing file or a
  // cross-talk digest already present under another filename never counts).
  let folded = secret !== null && !exs.some(x => carriesHexSecret(x, secret))
  for (const [i, p] of [A, B].entries()) {
    const prev = i === 0 ? control.after : A.afterProbe
    const plain = canonicalDigests(products[i]!)
    const withSecret =
      secret === null ? new Set<string>() : canonicalDigests(`${products[i]!}:${secret}`)
    if (prev.entries.some(q => plain.has(q.contentSha256) || withSecret.has(q.contentSha256)))
      return no('blind_exec_drop_mismatch', [p.probe.exchangeId])
    const fresh = p.afterProbe.entries.filter(
      e => !prev.entries.some(q => q.name === e.name && q.contentSha256 === e.contentSha256),
    )
    const foldedHit = fresh.some(e => withSecret.has(e.contentSha256))
    if (!foldedHit && !fresh.some(e => plain.has(e.contentSha256)))
      return no('blind_exec_drop_mismatch', [p.probe.exchangeId])
    folded &&= foldedHit
  }
  return Object.freeze({
    confirmed: true,
    kind: folded ? 'blind_exec' : 'expression_eval_write',
    reason: folded
      ? 'two fresh drop entries fold both evaluated products with the process-only environment secret'
      : 'two fresh drop entries hold both evaluated products in canonical bytes',
    evidence,
  })
}
