/**
 * C13 S5: the single authoritative non-authz custody dispatcher (defensive QA differential verification).
 *
 * Every live non-authz verification seam (`prove.injection`, `prove.boolean_or_timing_diff`, `prove.oob`,
 * `prove.race`, ...) builds a typed custody request from HOST-recorded exchanges and relays the pure
 * synchronous kernel verdict unchanged. This module never decides a verdict itself: it only shapes inputs
 * (transcript record -> oracle exchange) and normalizes the six oracle verdict shapes into one outcome record.
 *
 *   compute_expr        ssti / cmdi / code_eval           (2 host-minted math challenges + benign literal control)
 *   query_differential  sqli_boolean / sqli_error / nosqli (baseline ~ true != false over 2 independent pairs)
 *   oob_custody         ssrf / xxe / blind_oob            (HTTP-only HMAC token + inert-carrier control twin)
 *   browser_exec        xss_stored / xss_reflected / xss_dom (isolated sink binding + clean-twin navigation)
 *   protocol_state      jwt_oauth / csrf / race_condition / mass_assignment / prototype_pollution / step_up_bypass
 *   timing_dose         blind_time_sqli / blind_time_cmdi (interleaved multi-dose trials, linear sleeps only)
 *   signed_url_policy   signed_url_upload_policy          (host-claim only: TS AST / polyglot lexer handler witness + 2xx JSON mint)
 */
import { readFileSync, realpathSync, statSync } from 'node:fs'
import { join, sep } from 'node:path'
import ts from 'typescript'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { evaluateBrowserExec, type BrowserExecInput } from '../../kernel/oracles/browser-exec.ts'
import {
  evaluateComputeExprOracle,
  type ComputeExprInput,
  type ComputeExprStoredInput,
} from '../../kernel/oracles/compute-expr.ts'
import {
  evaluateOobCustody,
  type OobBoundaryTier,
  type OobCustodyInput,
} from '../../kernel/oracles/oob-custody.ts'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../../kernel/oracles/protocol-state.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffInput,
} from '../../kernel/oracles/query-differential.ts'
import { isSafeRepoRelativePath } from '../../kernel/oracles/sca-corroborated-cve.ts'
import type { SignedUrlHandlerWitness } from '../../kernel/oracles/signed-url-upload-policy.ts'
import { evaluateTimingDose, type TimingDoseInput } from '../../kernel/oracles/timing-dose.ts'
import type { TranscriptStore } from '../../verify-claims.ts'
import { raceBatchStateOf, type RaceStateCustody } from './non-authz-custody-observations.ts'
import { raceArmRequestIdentity } from './race-twin-request-identity.ts'
import { stepUpFactorTwinAttested } from './step-up-factor-twin.ts'

export type NonAuthzOracleFamily =
  | 'compute_expr'
  | 'query_differential'
  | 'oob_custody'
  | 'browser_exec'
  | 'protocol_state'
  | 'timing_dose'

export type NonAuthzCustodyRequest =
  | { readonly family: 'compute_expr'; readonly input: ComputeExprInput }
  | { readonly family: 'query_differential'; readonly input: QueryDiffInput }
  | { readonly family: 'oob_custody'; readonly input: OobCustodyInput }
  | { readonly family: 'browser_exec'; readonly input: BrowserExecInput }
  | { readonly family: 'protocol_state'; readonly input: ProtocolStateOracleRequest }
  | { readonly family: 'timing_dose'; readonly input: TimingDoseInput }

/** Normalized relay of one pure kernel verdict (the kernel's `confirmed` / reason code pass through verbatim). */
export interface NonAuthzCustodyOutcome {
  readonly family: NonAuthzOracleFamily
  /** Sub-oracle id (`jwt_oauth_bypass`, `serial_twin_race`, ...) or the family id itself. */
  readonly oracle: string
  readonly confirmed: boolean
  readonly reasonCode: string
  readonly reason: string
  /** Offending / confirming exchange or navigation id when the oracle names one. */
  readonly witnessId: string | null
  /** Evidence the oracle still needs (empty on confirm). */
  readonly missingEvidence: readonly string[]
  /** `oob_custody` only: K4 boundary tier of a confirmed verdict (forwarded to the host OOB event attestation). */
  readonly boundaryTier?: OobBoundaryTier | null
}

/** Relay one kernel verdict (`confirmed` / `reason` pass through verbatim) into the normalized outcome. */
const outcome = (
  family: NonAuthzCustodyOutcome['family'],
  oracle: string,
  v: { readonly confirmed: boolean; readonly reason: string },
  reasonCode: string,
  witnessId: string | null,
  missingEvidence: readonly string[] = [reasonCode],
): NonAuthzCustodyOutcome =>
  Object.freeze({
    family,
    oracle,
    confirmed: v.confirmed,
    reasonCode,
    reason: v.reason,
    witnessId,
    missingEvidence: Object.freeze(v.confirmed ? [] : [...missingEvidence]),
  })

/** Route one host-built custody request to its pure kernel oracle and relay the verdict. */
export function dispatchNonAuthzCustody(req: NonAuthzCustodyRequest): NonAuthzCustodyOutcome {
  const f = req.family
  switch (req.family) {
    case 'compute_expr': {
      const v = evaluateComputeExprOracle(req.input)
      return outcome(f, v.oracleId, v, v.reasonCode, v.witnessExchangeId)
    }
    case 'query_differential': {
      const v = evaluateQueryDifferentialOracle(req.input)
      return outcome(f, v.oracleId, v, v.reasonCode, v.witnessExchangeId)
    }
    case 'oob_custody': {
      const v = evaluateOobCustody(req.input)
      return {
        ...outcome(f, v.oracle, v, v.reasonCode, v.probeExchangeId),
        boundaryTier: v.boundaryTier,
      }
    }
    case 'browser_exec': {
      const v = evaluateBrowserExec(req.input)
      return outcome(f, v.oracle, v, v.reasonCode, v.navigationId)
    }
    case 'protocol_state': {
      const v = evaluateProtocolStateOracle(req.input)
      return outcome(f, v.oracleId, v, v.rejectedBy ?? 'confirmed', null, v.missingEvidence)
    }
    case 'timing_dose': {
      const v = evaluateTimingDose(req.input)
      return outcome(f, v.oracle, v, v.reasonCode, null, v.needs)
    }
    default: {
      const unknown = { confirmed: false, reason: 'Unknown custody family.' }
      return outcome(f, 'unknown', unknown, 'unknown_family', null, ['declared_custody_family'])
    }
  }
}

/** Two-step stored / workflow `compute_expr` (`prove.injection` storeRequest + triggerRequest): same kernel, same relay. */
export function dispatchStoredComputeExprCustody(
  input: ComputeExprStoredInput,
): NonAuthzCustodyOutcome {
  const v = evaluateComputeExprOracle(input)
  return outcome('compute_expr', v.oracleId, v, v.reasonCode, v.witnessExchangeId)
}

// ===== Shadow custody adapters (live seams whose host evidence is still incomplete) =====
// These seams relay the kernel verdict as non-gating `kernelCustody` evidence: every field is the host-observed
// fact or explicitly absent (never synthesized), so the verdict names the first custody fact the seam still lacks.

/** Host-observed race arm (`prove.race` burst result / serial exchange): id + status, the rest comes from the host. */
export interface CustodyRaceArm {
  readonly exchangeId: string
  readonly status: number
}

/**
 * Protocol-state exchange from the host transcript (monotonic window = record start + host duration). `requestJson`
 * carries the arm's full request identity (query + media type + decoded body) for the kernel twin guard; an arm whose
 * request custody is incomplete forwards no path (kernel `missing_arm`), never an identity-free twin.
 */
function protocolExchangeOf(
  transcript: TranscriptStore,
  arm: CustodyRaceArm,
  freshToken: string | null,
) {
  const rec = transcript.get(arm.exchangeId)
  const identity = raceArmRequestIdentity(transcript, arm.exchangeId, freshToken)
  return {
    exchangeId: arm.exchangeId,
    seq: rec?.seq ?? Number.NaN,
    origin: rec?.request?.origin ?? '',
    method: rec?.request?.method ?? '',
    pathAndQuery: identity ? (rec?.request?.pathAndQuery ?? '') : '',
    status: arm.status,
    requestJson: identity,
    responseJson: safeJsonParse<unknown>(transcript.body(arm.exchangeId) ?? '', undefined),
    principalId: rec?.request?.personaHandle ?? null,
    startedAtMs: rec?.startedAt ?? null,
    endedAtMs: rec ? rec.startedAt + rec.durationMs : null,
  }
}

/**
 * Shape the serial-twin race request. `fresh_twins` custody forwards each twin's own fresh-state id and the numeric
 * readbacks of its host-recorded bracketing `beforeRead` / `afterRead` exchanges; `shared_state` (a serial replay on
 * the burst-mutated state) carries one shared id and no readbacks. Missing evidence stays absent (kernel rejects).
 */
export function serialTwinRaceCustodyRequest(args: {
  readonly transcript: TranscriptStore
  readonly batchId: string
  readonly burst: readonly CustodyRaceArm[]
  readonly serial: readonly CustodyRaceArm[]
  readonly state: RaceStateCustody
}): NonAuthzCustodyRequest {
  const shared = `${args.batchId}:shared`
  const batch = (id: string, side: 'parallel' | 'serial', views: readonly CustodyRaceArm[]) => ({
    batchId: id,
    ...raceBatchStateOf(
      args.transcript,
      args.state,
      side,
      shared,
      views.map(v => v.exchangeId),
    ),
    exchanges: views.map(v =>
      protocolExchangeOf(
        args.transcript,
        v,
        args.state.kind === 'fresh_twins' ? args.state[side].freshStateToken : null,
      ),
    ),
  })
  return {
    family: 'protocol_state',
    input: {
      oracle: 'serial_twin_race',
      input: {
        allowedLimit: 1,
        parallelBatch: batch(args.batchId, 'parallel', args.burst),
        serialControlTwin: batch(`${args.batchId}:serial`, 'serial', args.serial),
      },
    },
  }
}

// ===== C21 host-claim custody: step-up factor bypass + signed-URL upload policy =====

/**
 * Host-recorded step-up arms. The factor tags are never taken from script role tags: they are stamped only when the
 * wire attests the wrong-factor control is the probe's request plus the presented factor (`stepUpFactorTwinAttested`).
 */
export interface StepUpCustodyArms {
  readonly effect: 'factor_removal' | 'resource_deletion' | 'secret_rotation' | 'identity_rebind'
  readonly statePath: readonly string[]
  readonly wrongFactorControl: Readonly<HostExchangeFact>
  readonly unauthControl: Readonly<HostExchangeFact>
  readonly beforeStateReadback: Readonly<HostExchangeFact>
  readonly factorlessProbe: Readonly<HostExchangeFact>
  readonly afterStateReadback: Readonly<HostExchangeFact>
  /** Every host-recorded exchange of the choreography window (zero-intervening-mutation veto input). */
  readonly transcript: readonly Readonly<HostExchangeFact>[]
  /** Host digest of the credential the broker presented for a persona (`null` = anonymous). */
  readonly credentialFingerprintOf: (persona: string | null) => string | null
}

function stepUpArmOf(
  f: Readonly<HostExchangeFact>,
  fingerprintOf: (persona: string | null) => string | null,
  stepUpFactor?: 'invalid' | 'omitted',
) {
  const requestJson = safeJsonParse<unknown>(f.rawRequestBody ?? '', undefined),
    responseJson = safeJsonParse<unknown>(f.rawResponseBody ?? '', undefined)
  return {
    exchangeId: f.exchangeId,
    seq: f.seq,
    origin: f.origin,
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    status: f.status,
    ...(requestJson !== undefined ? { requestJson } : {}),
    ...(responseJson !== undefined ? { responseJson } : {}),
    principalId: f.actor,
    credentialFingerprint: fingerprintOf(f.actor),
    requestHeaders: f.requestHeaders,
    responseHeaders: f.responseHeaders,
    responseBody: f.rawResponseBody ?? '',
    // Host wall-clock span: the kernel straddle veto needs it (seq is completion-ordered).
    startedAtMs: f.startedAt ?? null,
    endedAtMs: f.endedAt ?? null,
    ...(stepUpFactor ? { stepUpFactor } : {}),
  }
}

/**
 * Shape the 5-arm `step_up_bypass` request (protocol-state family) from host-recorded exchanges; `null` = the factor
 * tags are unattested (the wrong-factor control is not the probe's factor twin), so nothing reaches the kernel.
 */
export function stepUpBypassCustodyRequest(a: StepUpCustodyArms): NonAuthzCustodyRequest | null {
  if (!stepUpFactorTwinAttested(a.wrongFactorControl, a.factorlessProbe)) return null
  const fp = a.credentialFingerprintOf
  return {
    family: 'protocol_state',
    input: {
      oracle: 'step_up_bypass',
      input: {
        effect: a.effect,
        statePath: [...a.statePath],
        beforeStateReadback: stepUpArmOf(a.beforeStateReadback, fp),
        wrongFactorControl: stepUpArmOf(a.wrongFactorControl, fp, 'invalid'),
        unauthControl: stepUpArmOf(a.unauthControl, fp),
        factorlessProbe: stepUpArmOf(a.factorlessProbe, fp, 'omitted'),
        afterStateReadback: stepUpArmOf(a.afterStateReadback, fp),
        transcript: a.transcript.map(f => stepUpArmOf(f, fp)),
      },
    },
  }
}

// kovo-cap: physical:SIGNED_URL_HANDLER_READ_OOM_GUARD — largest handler source file parsed for the AST witness.
const MAX_HANDLER_SOURCE_BYTES = 512 * 1024
const BUCKET_PROPS: ReadonlySet<string> = new Set(['bucket', 'bucketname'])
const BUCKET_CALLS: ReadonlySet<string> = new Set(['bucket', 'from'])
/** Sources the TypeScript compiler parses (the AST path); every other extension takes the polyglot lexer path. */
const TS_HANDLER_EXT_RE = /\.[cm]?[jt]sx?$/i

export type SignedUrlHandlerAttestation =
  | { readonly attested: true; readonly witness: SignedUrlHandlerWitness }
  | { readonly attested: false; readonly reason: string }

/** What one located handler body holds: call sites and literal storage buckets (constants resolved). */
interface HandlerScan {
  readonly calls: number
  readonly buckets: ReadonlySet<string>
}
type HandlerScanResult = HandlerScan | 'handler_symbol_not_found' | 'handler_span_unbalanced'

const nameOf = (n: ts.Node | undefined): string =>
  n && (ts.isIdentifier(n) || ts.isStringLiteralLike(n) || ts.isPrivateIdentifier(n)) ? n.text : ''

function findHandlerNode(sf: ts.SourceFile, symbol: string): ts.Node | undefined {
  let hit: ts.Node | undefined
  const visit = (n: ts.Node): void => {
    if (hit) return
    const ok =
      ts.isFunctionDeclaration(n) ||
      ts.isMethodDeclaration(n) ||
      ts.isVariableDeclaration(n) ||
      ts.isPropertyAssignment(n)
    if (ok && nameOf(n.name) === symbol) hit = n
    else ts.forEachChild(n, visit)
  }
  visit(sf)
  return hit
}

/** TS / JS: the TypeScript AST locates the handler declaration and walks its call expressions. */
function scanTsHandler(file: string, text: string, symbol: string): HandlerScanResult {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
  const consts = new Map<string, string>()
  for (const st of sf.statements)
    if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations)
        if (d.initializer && ts.isStringLiteralLike(d.initializer))
          consts.set(nameOf(d.name), d.initializer.text)
  const handler = findHandlerNode(sf, symbol)
  if (!handler) return 'handler_symbol_not_found'
  const str = (n: ts.Node | undefined) => (n && ts.isStringLiteralLike(n) ? n.text : null)
  const lit = (n: ts.Node | undefined) =>
    str(n) ?? (n && ts.isIdentifier(n) ? (consts.get(n.text) ?? null) : null)
  let calls = 0
  const buckets = new Set<string>()
  const walk = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      calls += 1
      const callee = ts.isPropertyAccessExpression(n.expression)
        ? n.expression.name.text
        : nameOf(n.expression)
      const b = BUCKET_CALLS.has(callee.toLowerCase()) ? lit(n.arguments[0]) : null
      if (b) buckets.add(b)
    }
    if (ts.isPropertyAssignment(n) && BUCKET_PROPS.has(nameOf(n.name).toLowerCase())) {
      const b = lit(n.initializer)
      if (b) buckets.add(b)
    }
    ts.forEachChild(n, walk)
  }
  walk(handler)
  return { calls, buckets }
}

// ---- Polyglot (Python / Go / Ruby / Java / PHP / Rust / Kotlin / C# ...) handler lexer: language grammar only ----

interface PolyToken {
  readonly kind: 'word' | 'str' | 'num' | 'punct'
  /** Word / punctuation text; a string token's raw content between its delimiters. */
  readonly text: string
  readonly line: number
  /** A string literal with interpolation (`f"..."`, `"#{x}"`, `"${x}"`, `$"..."`): never a literal value. */
  readonly interpolated: boolean
}
/** Extensions whose line comments open with `#` (PHP also takes `//` and block comments). */
const HASH_COMMENT_EXT_RE = /\.(?:py|pyi|pyw|rb|rake|ru|php|pl|pm|ex|exs|cr|sh|r|jl|nim)$/i
/** Extensions where a `'` is a short char literal or a lifetime tick, never a string delimiter. */
const TICK_CHAR_EXT_RE = /\.rs$/i
/** Typed-signature languages whose declarations are `Type name(params) {` (no definition keyword). */
const TYPED_DECL_EXT_RE = /\.(?:java|cs|c|cc|cpp|cxx|h|hpp|dart)$/i
const POLY_WORD_RE = /[A-Za-z_$][\w$]*/y
const POLY_NUM_RE = /\d[\w.]*/y
const POLY_SYMBOL_RE = /^[A-Za-z_$][\w$]*$/
/** Python / Rust / C# string prefixes (`r`, `b`, `f`, `rb`, `$`, `@`): `f` / `$` interpolate. */
const STRING_PREFIX_RE = /^[rbuf$@]{1,2}$/i
const INTERPOLATING_PREFIX_RE = /[f$]/i
const INTERPOLATION_RE = /\$\{|#\{|\$[A-Za-z_]/
const POLY_PUNCT2: ReadonlySet<string> = new Set(['::', '->', '=>', ':=', '==', '!=', '<=', '>='])
/** Definition keywords a polyglot handler symbol directly follows (`def`, `func`, `fn`, `fun`, `function`, ...). */
const POLY_DECL_KEYWORDS: ReadonlySet<string> = new Set([
  'def',
  'func',
  'fn',
  'fun',
  'function',
  'sub',
  'proc',
])
const MEMBER_ACCESS: ReadonlySet<string> = new Set(['.', '::', '->'])
const VALUE_TERMINATORS: ReadonlySet<string> = new Set([',', ')', '}', ']', ';'])
/** Tokens a C-family typed signature may hold between `)` and its body `{` (`throws E`, `: T`, `-> T`, `const`). */
const SIGNATURE_TAIL: ReadonlySet<string> = new Set([
  '.',
  ',',
  ':',
  '?',
  '<',
  '>',
  '[',
  ']',
  '&',
  '*',
  '->',
])
const BRACKET_PAIRS: Readonly<Record<string, string>> = { '(': ')', '[': ']', '{': '}', '<': '>' }

const newlinesIn = (text: string, from: number, to: number): number => {
  let n = 0
  for (let i = text.indexOf('\n', from); i >= 0 && i < to; i = text.indexOf('\n', i + 1)) n += 1
  return n
}

function lexPolyglot(file: string, text: string): PolyToken[] {
  const hash = HASH_COMMENT_EXT_RE.test(file),
    slash = !hash || file.toLowerCase().endsWith('.php'),
    tick = TICK_CHAR_EXT_RE.test(file)
  const out: PolyToken[] = []
  let i = 0,
    line = 1
  const push = (kind: PolyToken['kind'], t: string, interpolated = false): void => {
    out.push({ kind, text: t, line, interpolated })
  }
  /** Lex one string literal opening at `at` (after an optional prefix); returns the index past it. */
  const lexString = (at: number, prefix: string): number => {
    const q = text[at]!
    if (tick && q === "'") {
      // A char literal is one code point or one escape (`'x'`, `'\n'`, `'\u{..}'`); any other tick is a lifetime.
      const close = text.indexOf("'", at + 1)
      const body = close < 0 ? '' : text.slice(at + 1, close)
      const charLiteral = [...body].length === 1 || (body.startsWith('\\') && !body.includes('\n'))
      if (close < 0 || !charLiteral) {
        push('punct', q)
        return at + 1
      }
    }
    const delim = hash && q !== '`' && text.startsWith(q.repeat(3), at) ? q.repeat(3) : q
    const raw = q === '`' || prefix.toLowerCase().includes('r')
    let j = at + delim.length
    while (j < text.length && !text.startsWith(delim, j)) j += text[j] === '\\' && !raw ? 2 : 1
    const content = text.slice(at + delim.length, Math.min(j, text.length))
    push(
      'str',
      content,
      INTERPOLATING_PREFIX_RE.test(prefix) || (q !== "'" && INTERPOLATION_RE.test(content)),
    )
    const end = Math.min(j + delim.length, text.length)
    line += newlinesIn(text, at, end)
    return end
  }
  while (i < text.length) {
    const c = text[i]!
    if (c === '\n') {
      line += 1
      i += 1
    } else if (c.trim() === '') {
      i += 1
    } else if ((hash && c === '#') || (slash && text.startsWith('//', i))) {
      const e = text.indexOf('\n', i)
      i = e < 0 ? text.length : e
    } else if (slash && text.startsWith('/*', i)) {
      const e = text.indexOf('*/', i + 2),
        stop = e < 0 ? text.length : e + 2
      line += newlinesIn(text, i, stop)
      i = stop
    } else if (c === '"' || c === "'" || c === '`') {
      i = lexString(i, '')
    } else {
      POLY_WORD_RE.lastIndex = i
      const w = POLY_WORD_RE.exec(text)?.[0]
      if (w) {
        const q = text[i + w.length]
        if ((q === '"' || q === "'") && STRING_PREFIX_RE.test(w)) i = lexString(i + w.length, w)
        else {
          push('word', w)
          i += w.length
        }
        continue
      }
      POLY_NUM_RE.lastIndex = i
      const num = POLY_NUM_RE.exec(text)?.[0]
      const two = text.slice(i, i + 2)
      const p = num ?? (POLY_PUNCT2.has(two) ? two : c)
      push(num ? 'num' : 'punct', p)
      i += p.length
    }
  }
  return out
}

/** Index of the bracket closing the one at `open` (any line), else `-1` (unbalanced). */
function matchingClose(toks: readonly PolyToken[], open: number): number {
  const o = toks[open]!.text,
    c = BRACKET_PAIRS[o]
  let depth = 0
  for (let k = open; k < toks.length; k += 1) {
    const t = toks[k]!
    if (t.kind !== 'punct') continue
    if (t.text === o) depth += 1
    else if (t.text === c && --depth === 0) return k
  }
  return -1
}

/** Index of the `(` opening the `)` at `close`, else `-1`. */
function matchingOpen(toks: readonly PolyToken[], close: number): number {
  let depth = 0
  for (let k = close; k >= 0; k -= 1) {
    const t = toks[k]!
    if (t.kind !== 'punct') continue
    if (t.text === ')') depth += 1
    else if (t.text === '(' && --depth === 0) return k
  }
  return -1
}

/** `name(params) [signature tail] {` follows the symbol at `at` (C-family typed method / function declaration). */
function typedBodyFollows(toks: readonly PolyToken[], at: number): boolean {
  let k = at + 1
  if (toks[k]?.text === '<') k = matchingClose(toks, k) + 1
  if (k <= 0 || toks[k]?.text !== '(') return false
  const close = matchingClose(toks, k)
  if (close < 0) return false
  for (k = close + 1; k < toks.length; k += 1) {
    const t = toks[k]!
    if (t.text === '{') return true
    if (t.kind !== 'word' && !SIGNATURE_TAIL.has(t.text)) return false
  }
  return false
}

const isDeclKeyword = (t: PolyToken | undefined): boolean =>
  t?.kind === 'word' && POLY_DECL_KEYWORDS.has(t.text)

/** The symbol token at `at` is the name of a declaration (keyword-led, Go receiver, or C-family typed). */
function declaresSymbolAt(toks: readonly PolyToken[], at: number, typed: boolean): boolean {
  const line = toks[at]!.line
  const onLine = (k: number): boolean => k >= 0 && toks[k]!.line === line
  const p = at - 1
  if (!onLine(p)) return false
  const prev = toks[p]!
  if (isDeclKeyword(prev)) return true
  // Singleton receiver qualifier: `def self.name` / `def Klass.name`.
  if (
    prev.text === '.' &&
    onLine(p - 2) &&
    toks[p - 1]!.kind === 'word' &&
    isDeclKeyword(toks[p - 2])
  )
    return true
  if (prev.text === ')') {
    const open = matchingOpen(toks, p)
    if (open > 0 && onLine(open - 1) && isDeclKeyword(toks[open - 1])) return true
  }
  const typedHead =
    prev.kind === 'word' || prev.text === '>' || prev.text === ']' || prev.text === '?'
  return typed && typedHead && typedBodyFollows(toks, at)
}

/** Token range `[from, to)` of the declared handler's body: brace-balanced, else its indentation block. */
function polyHandlerBody(
  toks: readonly PolyToken[],
  indent: readonly number[],
  at: number,
): { from: number; to: number } | null {
  let j = at + 1
  const opener = toks[j]?.text
  if ((opener === '<' || opener === '[') && toks[j]!.line === toks[at]!.line) {
    const close = matchingClose(toks, j)
    if (close < 0) return null
    j = close + 1
  }
  if (toks[j]?.text === '(') {
    const close = matchingClose(toks, j)
    if (close < 0) return null
    j = close + 1
  }
  const headerLine = toks[j - 1]!.line
  for (let k = j; k < toks.length; k += 1) {
    const t = toks[k]!
    // Allman style: the body `{` opens the line right after the signature.
    const allman = t.text === '{' && t.line === headerLine + 1 && toks[k - 1]!.line === headerLine
    if (t.line !== headerLine && !allman) break
    if (t.text === ':' && toks[k + 1]?.line !== headerLine) break
    if (t.text === '{') {
      const close = matchingClose(toks, k)
      return close < 0 ? null : { from: k + 1, to: close }
    }
  }
  const declIndent = indent[toks[at]!.line - 1] ?? 0
  let to = j
  while (
    to < toks.length &&
    (toks[to]!.line === headerLine || (indent[toks[to]!.line - 1] ?? 0) > declIndent)
  )
    to += 1
  return { from: j, to }
}

/** True when the expression ending before `e` (last token on `line`) ends there: `,` `)` `}` `]` `;` or EOL. */
const valueEndsAt = (toks: readonly PolyToken[], e: number, line: number): boolean =>
  !toks[e] || toks[e]!.line !== line || VALUE_TERMINATORS.has(toks[e]!.text)

/** Same-file string constants (`NAME = "x"`, `const NAME: &str = "x";`, `NAME := "x"`); re-bound names drop out. */
function polyStringConsts(toks: readonly PolyToken[]): Map<string, string | null> {
  const consts = new Map<string, string | null>()
  for (let e = 1; e < toks.length - 1; e += 1) {
    const op = toks[e]!,
      v = toks[e + 1]!
    if ((op.text !== '=' && op.text !== ':=') || op.kind !== 'punct') continue
    if (v.kind !== 'str' || v.interpolated || !valueEndsAt(toks, e + 2, v.line)) continue
    let name = e - 1,
      start = e - 1
    while (start > 0 && toks[start - 1]!.line === op.line) start -= 1
    let declarative = true
    for (let k = start; k < e; k += 1) {
      const t = toks[k]!
      if (t.text === ':' && name === e - 1) name = k - 1
      else if (t.kind !== 'word' && !SIGNATURE_TAIL.has(t.text) && t.text !== "'")
        declarative = false
    }
    const n = toks[name]
    if (!declarative || n?.kind !== 'word' || n.line !== op.line) continue
    if (MEMBER_ACCESS.has(toks[name - 1]?.text ?? '')) continue
    consts.set(n.text, consts.has(n.text) && consts.get(n.text) !== v.text ? null : v.text)
  }
  return consts
}

/** A literal value at `k` (string, same-file constant, or one wrapper call around either), else `null`. */
function polyLiteralAt(
  toks: readonly PolyToken[],
  k: number,
  consts: ReadonlyMap<string, string | null>,
): string | null {
  let w = k
  while (toks[w]?.kind === 'word' && MEMBER_ACCESS.has(toks[w + 1]?.text ?? '')) w += 2
  const wrapped = toks[w]?.kind === 'word' && toks[w + 1]?.text === '('
  const at = wrapped ? w + 2 : k
  const v = toks[at]
  let value: string | null = null
  if (v?.kind === 'str' && !v.interpolated) value = v.text
  else if (
    v?.kind === 'word' &&
    toks[at + 1]?.text !== '(' &&
    !MEMBER_ACCESS.has(toks[at + 1]?.text ?? '')
  )
    value = consts.get(v.text) ?? null
  if (!v || !value?.trim()) return null
  let e = at + 1
  if (wrapped) {
    if (toks[e]?.text !== ')') return null
    e += 1
  }
  return valueEndsAt(toks, e, toks[e - 1]!.line) ? value : null
}

/** Non-TS sources: lexer-located declaration, brace / indentation body span, same bucket vocabulary as the AST. */
function scanPolyglotHandler(file: string, text: string, symbol: string): HandlerScanResult {
  if (!POLY_SYMBOL_RE.test(symbol)) return 'handler_symbol_not_found'
  const toks = lexPolyglot(file, text),
    typed = TYPED_DECL_EXT_RE.test(file)
  const at = toks.findIndex(
    (t, k) => t.kind === 'word' && t.text === symbol && declaresSymbolAt(toks, k, typed),
  )
  if (at < 0) return 'handler_symbol_not_found'
  const indent = text.split('\n').map(l => l.length - l.trimStart().length)
  const span = polyHandlerBody(toks, indent, at)
  if (!span) return 'handler_span_unbalanced'
  const consts = polyStringConsts(toks)
  let calls = 0
  const buckets = new Set<string>()
  for (let k = span.from; k < span.to; k += 1) {
    const t = toks[k]!,
      next = toks[k + 1],
      lower = t.text.toLowerCase()
    const member = MEMBER_ACCESS.has(toks[k - 1]?.text ?? '')
    if (t.kind === 'word' && (member || (next?.text === '(' && next.line === t.line))) calls += 1
    let b: string | null = null
    const keyed = t.kind === 'word' || (t.kind === 'str' && !t.interpolated)
    if (
      keyed &&
      BUCKET_PROPS.has(lower) &&
      (next?.text === ':' || next?.text === '=' || next?.text === '=>')
    )
      b = polyLiteralAt(toks, k + 2, consts)
    else if (t.kind === 'word' && member && BUCKET_CALLS.has(lower) && next?.line === t.line)
      b = polyLiteralAt(toks, next.text === '(' ? k + 2 : k + 1, consts)
    if (b) buckets.add(b)
  }
  return { calls, buckets }
}

/** Read a repo-relative handler file whose real path stays inside the mounted repository (symlinks resolved). */
function readRepoHandlerSource(repoRoot: string, file: string): string | { reason: string } {
  try {
    const root = realpathSync(repoRoot),
      abs = realpathSync(join(repoRoot, file))
    if (abs !== root && !abs.startsWith(`${root}${sep}`))
      return { reason: 'handler_file_outside_repo' }
    if (statSync(abs).size > MAX_HANDLER_SOURCE_BYTES) return { reason: 'handler_source_too_large' }
    return readFileSync(abs, 'utf8')
  } catch {
    return { reason: 'handler_file_unreadable' }
  }
}

/**
 * Host white-box witness for `signed_url_upload_policy`: anchors the handler symbol and its literal buckets in the
 * mounted repo. TS / JS sources are parsed by the TypeScript AST; every other language goes through a grammar-only
 * lexer (comments / strings / brackets / indentation, definition keywords) with the SAME bucket vocabulary.
 * Presign + size enforcement are wire custody facts, never SDK callee / identifier vocabulary (custom
 * wrappers and `limits.fileSize`-style names broke both): the kernel parses the minted URL signature,
 * SignedHeaders, query bounds, minted headers and POST-policy conditions, and rejects any size bound.
 */
export function attestSignedUrlHandler(
  repoRoot: string,
  handlerRef: string,
): SignedUrlHandlerAttestation {
  const ref = handlerRef.trim(),
    cut = Math.max(ref.lastIndexOf('#'), ref.lastIndexOf(':'))
  const file = cut > 0 ? ref.slice(0, cut) : '',
    symbol = cut > 0 ? ref.slice(cut + 1).trim() : ''
  if (!isSafeRepoRelativePath(file) || !symbol)
    return { attested: false, reason: 'handler_ref_invalid' }
  const text = readRepoHandlerSource(repoRoot, file)
  if (typeof text !== 'string') return { attested: false, reason: text.reason }
  const scan = TS_HANDLER_EXT_RE.test(file)
    ? scanTsHandler(file, text, symbol)
    : scanPolyglotHandler(file, text, symbol)
  if (typeof scan === 'string') return { attested: false, reason: scan }
  if (scan.calls === 0) return { attested: false, reason: 'handler_mint_call_not_found' }
  const witness = {
    handlerFile: file,
    handlerSymbol: symbol,
    // Source vocabulary cannot bound a presigned upload: storage enforces only what the wire signs.
    missingSizeBoundInSource: true,
    allowedBuckets: [...scan.buckets],
  }
  return { attested: true, witness }
}
