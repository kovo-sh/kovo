/**
 * `kovo-run` CLI grammar + compact model-facing renderers (C40 Wave 2): the ONE host builtin that runs a `kovo.*`
 * verification script; the script's shape picks the mode (`kovo-run-unified-route.ts`: a `kovo.prove(...)` call or
 * `--oracle <o>` proves, anything else explores; `--prove [<oracle>]` stays the accepted legacy alias):
 *
 *   - explore (`kovo-run`, script on a heredoc / `stdin`): one zero-custody round (`rt.kernel.runExploreScript`) that
 *     never settles. Rendered as a `[r<N>]` table of the host-recorded exchanges (persona, method, path, status,
 *     length, host-scrubbed preview, and — when the host archived it — the container path, content type, size and
 *     `bodyTruncated` flag of the full exact-scrubbed body under `/kovo-scratch/exchanges/`), an `ids:` line of host exchange ids by row (`#1=<exchangeId>`), buffered
 *     `console.*` lines, host notes (the host's run-wide route-ledger differentials and round facts ride
 *     here: `kovo-run-diff.ts`), and the return value;
 *   - prove (a `kovo.prove(...)` script, or `kovo-run --oracle <o> [--mode m] [--from r<N>]`): two fresh isolated
 *     rounds settled ONLY by the host confirmation kernel (`rt.kernel.runProofScript`). Every verdict (confirmation, rejection, a script the host's
 *     static check refused) renders as the compact plain text of `kovo-run-prove-text.ts` (header grammar line 1), or
 *     its `--json` v2 document — never raw headers or nested receipt dumps. `--args '<json>'` forwards one JSON
 *     object as `kovo.args` (explore too); `--dry-run` runs the host's static preflight + registry contract listing
 *     only (no round, no request; one JSON document); the session's first contract miss of an (oracle, mode) carries
 *     a one-line registry `recipe` (`KovoRunRecipeCards`).
 *   - help (`kovo-run --help`): zero-LLM, zero-round flag usage + oracle catalog rendered straight from
 *     `ORACLE_SPEC_REGISTRY`; each oracle's full contract is `/kovo-sdk/oracles/<oracle>.md` beside
 *     `/kovo-sdk/kovo.d.ts` (`KOVO_SDK_DOCS`).
 *
 * Every preview, console line and return value arrives already bounded and secret-scrubbed by the prove host's
 * registered IO budgets (`PROVE_SCRIPT_IO_BUDGETS`): this module only lays them out, it never re-clips.
 */
import type { ReplayState, ReplayView } from './run-replay-store.ts'
import type {
  ExploreScriptOutcome,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import { PROVE_DRY_RUN_STAGE } from '../../core/ports/kovo-scan-runtime.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import { renderForeignCanaryHit } from '../../verify/coding-prove/prove-explore-foreign-canary.ts'
import { renderKovoSdkDts } from '../../verify/coding-prove/kovo-sdk-dts.ts'
import { KOVO_SDK_EXAMPLE_DOCS } from '../../verify/coding-prove/kovo-sdk-examples.ts'
import {
  KOVO_SDK_ORACLE_DOCS,
  KOVO_SDK_ORACLE_DOCS_DIR,
} from '../../verify/coding-prove/kovo-sdk-oracle-docs.ts'
import { ORACLE_SPEC_REGISTRY } from '../../verify/coding-prove/oracle-spec-registry.ts'
import type { KovoRunProveOutput } from '../../verify/coding-prove/kovo-run-grammar.ts'
import type { UnifiedKovoRunKind } from '../../verify/coding-prove/kovo-run-unified-route.ts'
import { inlineScriptAt, KOVO_RUN_INLINE_FLAG, KOVO_RUN_INLINE_USAGE } from './kovo-run-inline.ts'
import type { KovoRunRecipeCards } from './kovo-run-prove-render.ts'
import { parseProveHeader, renderProveRunText } from './kovo-run-prove-text.ts'
import { proveDispositionOf } from './prove-rejection-disposition.ts'
import { KOVO_SDK_RECIPE_LINES } from './swarm-proof-api-preamble.ts'
import { resolveProveRoundTimeoutMs } from '../../run-safety-budgets.ts'
import {
  KOVO_RUN_FLAG_SPEC,
  KOVO_RUN_FLAGS,
  type KovoRunFlag,
  flagUsage,
  kovoRunFlagAllowsMode,
  KOVO_RUN_ORACLE_FLAG,
  kovoRunModeOf,
  renderKovoRunArgs,
  renderKovoRunPremiseArgs,
  strayKovoRunFlagReason,
  UNIVERSAL_PROVE_ORACLE,
} from '../../verify/coding-prove/kovo-run-grammar.ts'

/** Where the generated SDK types + per-oracle docs are readable inside every workspace (and the read-only fallback). */
export const KOVO_SDK_DIR = '/kovo-sdk'
/** File names of the generated SDK docs under `KOVO_SDK_DIR`. */
export const KOVO_SDK_DTS_FILE = 'kovo.d.ts'
const KOVO_SDK_EXAMPLES_INDEX = 'examples/index.md'
/** The per-oracle contract doc path pattern every help / discovery line names. */
const KOVO_SDK_ORACLE_DOC = `${KOVO_SDK_DIR}/${KOVO_SDK_ORACLE_DOCS_DIR}/<oracle>.md`

/** Parsed `kovo-run` arguments. An absent `prove` selects explore mode. */
export interface KovoRunArgs {
  readonly prove?: string
  readonly mode?: string
  /** Explore round id (own `r<N>`, or any worker's `w<N>:r<M>`) whose script and `kovo.state` the proof replays. */
  readonly from?: string
  readonly op?: string
  readonly path?: string
  readonly hypothesis?: string
  /** `--args <json>`: one plain JSON object forwarded read-only as the round's `kovo.args`. */
  readonly args?: Readonly<Record<string, unknown>>
  /** `--timeout-ms <ms>`: the requested round wall clock (a positive integer; clamped by {@link kovoRunTimeoutInput}). */
  readonly timeoutMs?: number
  /** `--dry-run`: the host's static preflight + registry contract listing only (no round, no request). */
  readonly dryRun: boolean
  /** `--json`: an explore round / a `--prove` verdict as one JSON document (explore table / plain-text verdict otherwise). */
  readonly json: boolean
  /** `--parent-receipt <id[,id]>`: distinct lineage receipt ids (`[]` when absent); the host validates them. */
  readonly parentReceiptIds: readonly string[]
  /** `--premise '<METHOD> <path>'` (+ `--as`): the zero-send RBAC premise query of one operation. */
  readonly premise?: string
  readonly as?: string
  /** `-e <code>`: the inline script (`kovo-run-inline.ts`), the same script input as a heredoc / stdin script. */
  readonly inline?: string
}

/** Flags whose values map directly to string fields on `KovoRunArgs`. */
type KovoRunValueFlag = Exclude<
  KovoRunFlag,
  'args' | 'timeout-ms' | 'dry-run' | 'json' | 'parent-receipt'
>
type KovoRunStringKey = Exclude<
  keyof KovoRunArgs,
  'args' | 'timeoutMs' | 'dryRun' | 'json' | 'parentReceiptIds'
>
const ARG_KEY: Readonly<Record<KovoRunValueFlag, KovoRunStringKey>> = {
  prove: 'prove',
  mode: 'mode',
  from: 'from',
  op: 'op',
  path: 'path',
  hypothesis: 'hypothesis',
  premise: 'premise',
  as: 'as',
}

/** Full `kovo-run` usage (synopsis + one help line per flag), generated from `KOVO_RUN_FLAG_SPEC`. */
export function renderKovoRunUsage(): string {
  return [
    `usage: kovo-run ${renderKovoRunArgs()} [<<'EOF' script]`,
    '       (a script calling kovo.prove(...) or naming --oracle <o> settles as a kernel verdict in two fresh',
    '       isolated rounds; any other script explores once; --prove [<oracle>] stays the legacy alias)',
    `     | kovo-run ${renderKovoRunPremiseArgs()} (zero-send RBAC premise query)`,
    `       ${KOVO_RUN_HELP_SYNOPSIS}`,
    ...KOVO_RUN_FLAGS.map(f => `  ${flagUsage(f)}: ${KOVO_RUN_FLAG_SPEC[f].help}`),
  ].join('\n')
}

const KOVO_RUN_HELP_SYNOPSIS = `kovo-run --help (flags + oracle catalog) | cat ${KOVO_SDK_ORACLE_DOC} (one oracle's contract)`
const KOVO_RUN_USAGE = renderKovoRunUsage()
const isKovoRunFlag = (name: string): name is KovoRunFlag =>
  (KOVO_RUN_FLAGS as readonly string[]).includes(name)

/** `--args` text as one plain JSON object, or a usage error. */
function parseArgsJson(text: string): Readonly<Record<string, unknown>> | string {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch (err) {
    return `--args is not valid JSON (${err instanceof Error ? err.message : String(err)})`
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    const got = Array.isArray(value) ? 'an array' : value === null ? 'null' : typeof value
    return `--args must be one JSON object like '{"key":"value"}' (got ${got})`
  }
  return Object.freeze(value as Record<string, unknown>)
}

/** `--timeout-ms <ms>` as a positive integer of milliseconds, or a usage error (a too-large value clamps later). */
function timeoutMsOf(text: string | undefined): number | undefined | string {
  if (text === undefined) return undefined
  const ms = Number(text)
  return Number.isSafeInteger(ms) && ms > 0
    ? ms
    : `--timeout-ms needs a positive integer of milliseconds (got '${text}')`
}

/**
 * The round input's `timeoutMs` of one `kovo-run --timeout-ms` call (`{}` when absent: the host's default), clamped to
 * `min(MAX_PROVE_ROUND_TIMEOUT_MS, the run's remaining wall clock)`; a clamp counts `kovo_run.timeout_ms_clamped.<bound>`.
 */
export function kovoRunTimeoutInput(
  a: KovoRunArgs,
  deadlineMs: (() => number | null) | undefined,
  now: () => number,
  counter: (name: string) => void,
): { readonly timeoutMs?: number } {
  if (a.timeoutMs === undefined) return {}
  const deadline = deadlineMs?.() ?? null
  const r = resolveProveRoundTimeoutMs(a.timeoutMs, deadline === null ? null : deadline - now())
  if (r.bound !== 'requested') counter(`kovo_run.timeout_ms_clamped.${r.bound}`)
  return { timeoutMs: r.timeoutMs }
}

/** `--parent-receipt a,b` as distinct trimmed ids (`[]` when absent), or a usage error on an empty list entry. */
function parentReceiptIdsOf(text: string | undefined): readonly string[] | string {
  if (text === undefined) return []
  const ids = text.split(',').map(id => id.trim())
  if (ids.some(id => id.length === 0))
    return `--parent-receipt needs comma-separated receipt ids (got '${text}')`
  return [...new Set(ids)]
}

/** One actionable usage line: every parse error points at the full `kovo-run --help` instead of inlining usage. */
const usageError = (why: string): string => `kovo-run: ${why}. ${KOVO_RUN_HELP_HINT}`
const KOVO_RUN_HELP_HINT = 'Run: kovo-run --help'

/** Closed `error` codes of a `--prove` CLI usage error (`empty_proof_script`: no heredoc / stdin script, no `--from`). */
type KovoRunProveUsageCode = 'usage_error' | 'empty_proof_script'

/**
 * A `--prove` CLI usage error as ONE JSON document shaped like a prove rejection (`confirmed: false`, the oracle, the
 * reason and the hint) plus the closed `{ ok: false, error }` code, so a prove command line answers in JSON on every
 * path (exit 2, never the help text), `| jq` included.
 */
function proveUsageError(
  oracle: string | undefined,
  why: string,
  error: KovoRunProveUsageCode = 'usage_error',
  hint: string = KOVO_RUN_HELP_HINT,
): string {
  const view = { confirmed: false, oracle, usageError: why, hint, ok: false, error }
  return proveDocument(view)
}

const EMPTY_PROOF_SCRIPT_HINT =
  "pipe the proof script on stdin (kovo-run --oracle <o> <<'EOF' ... EOF) or replay one with --from r<N>; " +
  KOVO_RUN_HELP_HINT

/**
 * The oracle a well-formed `--prove <oracle>` / `--prove=<oracle>` names (a bare `--prove` names the universal proof);
 * `undefined` = not a prove command line.
 */
function proveOracleOf(rawArgv: readonly string[]): string | undefined {
  const argv = withOracleAlias(rawArgv)
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === '--prove' && isBareProve(argv[i + 1])) return UNIVERSAL_PROVE_ORACLE
    if (a !== '--prove' && !a.startsWith('--prove=')) continue
    const value = a === '--prove' ? argv[i + 1] : a.slice('--prove='.length)
    return value === undefined || value.trim() === '' || value.startsWith('--') ? undefined : value
  }
  return undefined
}

/** A `--prove` followed by nothing, another flag or `-e`: the universal proof (no `<oracle>` token). */
const isBareProve = (next: string | undefined): boolean =>
  next === undefined || next.startsWith('--') || next === KOVO_RUN_INLINE_FLAG

const ORACLE_ALIAS = KOVO_RUN_ORACLE_FLAG
const isOracleAlias = (a: string | undefined): boolean =>
  a !== undefined && (a === ORACLE_ALIAS || a.startsWith(`${ORACLE_ALIAS}=`))

/**
 * `--oracle <o>` is the `--prove <o>` alias, and `--prove --oracle
 * <o>` names the oracle once; every other token is left to the strict grammar (a second oracle still fails closed).
 */
function withOracleAlias(argv: readonly string[]): readonly string[] {
  return argv.flatMap((a, i) => {
    if (a === '--prove' && isOracleAlias(argv[i + 1])) return []
    if (!isOracleAlias(a)) return [a]
    return [a === ORACLE_ALIAS ? '--prove' : `--prove=${a.slice(ORACLE_ALIAS.length + 1)}`]
  })
}

/** `--mode --hypothesis x` style misuse: a value-taking flag followed by another flag token. */
function flagShapedValueError(name: KovoRunFlag, value: string): string {
  return `--${name} needs a value, got the flag '${value}'`
}

/**
 * Strict `--flag value` / `--flag=value` grammar; unknown flags, positionals and repeats fail closed (a string): one
 * JSON document (`proveUsageError`) on a `--prove <oracle>` command line, one actionable text line otherwise.
 */
export function parseKovoRunArgv(argv: readonly string[]): KovoRunArgs | string {
  const parsed = parseKovoRunArgvOrWhy(argv)
  if (typeof parsed !== 'string') return parsed
  const oracle = proveOracleOf(argv)
  return oracle === undefined ? usageError(parsed) : proveUsageError(oracle, parsed)
}

/**
 * Zero-egress `kovo-run` argv: registry `--help`, `--prove <oracle> --dry-run` (the host's static preflight +
 * contract listing) and the `--premise` query send zero requests.
 */
export function isZeroEgressKovoRun(argv: readonly string[]): boolean {
  if (kovoRunHelpOf(argv) !== null) return true
  const parsed = parseKovoRunArgvOrWhy(argv)
  if (typeof parsed === 'string') return false
  return parsed.premise !== undefined || (parsed.prove !== undefined && parsed.dryRun)
}

/** `parseKovoRunArgv` with a bare reason string (no prefix, hint or JSON) on a usage error. */
function parseKovoRunArgvOrWhy(rawArgv: readonly string[]): KovoRunArgs | string {
  const argv = withOracleAlias(rawArgv)
  const out: Partial<Record<KovoRunFlag, string>> = {}
  let inline: string | undefined
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === KOVO_RUN_INLINE_FLAG) {
      const at = inlineScriptAt(argv, i, inline)
      if (typeof at === 'string') return at
      ;[inline, i] = [at.code, at.next]
      continue
    }
    if (!a.startsWith('--')) return `unexpected argument '${a}'`
    const eq = a.indexOf('=')
    const name = eq < 0 ? a.slice(2) : a.slice(2, eq)
    if (!isKovoRunFlag(name)) return `unknown flag '--${name}'`
    if (out[name] !== undefined) return `--${name} given twice`
    if (KOVO_RUN_FLAG_SPEC[name].arg === null) {
      if (eq >= 0) return `--${name} takes no value`
      out[name] = ''
      continue
    }
    if (name === 'prove' && eq < 0 && isBareProve(argv[i + 1])) {
      out[name] = UNIVERSAL_PROVE_ORACLE // bare `--prove`: the universal witness-gated set settlement
      continue
    }
    const value = eq < 0 ? argv[++i] : a.slice(eq + 1)
    if (value === undefined || value.trim() === '') return `--${name} needs a value`
    if (value.startsWith('--') || value === KOVO_RUN_INLINE_FLAG)
      return flagShapedValueError(name, value)
    out[name] = value
  }
  const mode = kovoRunModeOf(new Set(Object.keys(out) as KovoRunFlag[]))
  if (inline !== undefined && mode === 'premise') return '-e is an explore / --prove script source'
  // A flagless script run explores OR settles an inline `kovo.prove(...)` (its AST routes it): its proof-only flags are
  // checked against that route by `kovoRunRouteUsageError`, never refused before the script is read.
  const deferred = (f: KovoRunFlag): boolean =>
    mode === 'explore' && kovoRunFlagAllowsMode(f, 'prove')
  const stray = (Object.keys(out) as KovoRunFlag[]).find(
    f => !kovoRunFlagAllowsMode(f, mode) && !deferred(f),
  )
  if (stray !== undefined) return strayKovoRunFlagReason(stray, mode)
  const parsedArgs = out.args === undefined ? undefined : parseArgsJson(out.args)
  if (typeof parsedArgs === 'string') return parsedArgs
  const parentReceiptIds = parentReceiptIdsOf(out['parent-receipt'])
  if (typeof parentReceiptIds === 'string') return parentReceiptIds
  const timeoutMs = timeoutMsOf(out['timeout-ms'])
  if (typeof timeoutMs === 'string') return timeoutMs
  if (out.prove === UNIVERSAL_PROVE_ORACLE && out.mode !== undefined)
    return "--mode names one oracle's contract: pass it with --prove <oracle> --mode <mode>"
  const routeWhy = out.prove === undefined ? undefined : proveRouteWhy(out.prove, out.mode)
  if (routeWhy !== undefined) return routeWhy
  const args: Partial<Record<KovoRunStringKey, string>> = {}
  for (const f of Object.keys(ARG_KEY) as KovoRunValueFlag[])
    if (out[f] !== undefined) args[ARG_KEY[f]] = out[f]
  return {
    ...args,
    ...(parsedArgs !== undefined ? { args: parsedArgs } : {}),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    dryRun: out['dry-run'] !== undefined,
    json: out.json !== undefined,
    parentReceiptIds,
    ...(inline !== undefined ? { inline } : {}),
  }
}

/** The proof-only flags (`KOVO_RUN_FLAG_SPEC` prove-mode, never explore) one parsed call carried, in grammar order. */
function proofOnlyFlagsOf(a: KovoRunArgs): KovoRunFlag[] {
  const given: Readonly<Record<KovoRunFlag, boolean>> = {
    prove: a.prove !== undefined,
    mode: a.mode !== undefined,
    from: a.from !== undefined,
    op: a.op !== undefined,
    path: a.path !== undefined,
    hypothesis: a.hypothesis !== undefined,
    'parent-receipt': a.parentReceiptIds.length > 0,
    args: a.args !== undefined,
    'timeout-ms': a.timeoutMs !== undefined,
    'dry-run': a.dryRun,
    json: a.json,
    premise: a.premise !== undefined,
    as: a.as !== undefined,
  }
  return KOVO_RUN_FLAGS.filter(
    f =>
      f !== 'prove' &&
      given[f] &&
      !kovoRunFlagAllowsMode(f, 'explore') &&
      kovoRunFlagAllowsMode(f, 'prove'),
  )
}

/**
 * The usage error of a flagless script run's proof-only flags against the route its script took
 * (`classifyUnifiedKovoRun`): an explore script refuses them (exit 2, as a `--oracle`-less call always did), and an
 * inline `kovo.prove(...)` proof accepts every one but `--mode` (one oracle's contract needs `--oracle <o>`).
 * `null`: no error (a `--prove` / `--oracle` / `--premise` call was already checked by the strict grammar).
 */
export function kovoRunRouteUsageError(a: KovoRunArgs, route: UnifiedKovoRunKind): string | null {
  if (a.prove !== undefined || a.premise !== undefined) return null
  const [first] = proofOnlyFlagsOf(a)
  if (first === undefined) return null
  if (route === 'explore') return usageError(strayKovoRunFlagReason(first, 'explore'))
  return a.mode === undefined
    ? null
    : usageError("--mode names one oracle's contract: pass it with --oracle <o> --mode <mode>")
}

/**
 * Every settled `--prove` verdict leads with the `<oracle>[/<mode>]` header token (`formatProveHeader`, which throws on a
 * route that does not round-trip). The argv route is checked against that same grammar here, so `--prove a/b` or an
 * oracle / mode with whitespace fails closed as a usage error instead of crashing the verdict renderer.
 */
function proveRouteWhy(oracle: string, mode: string | undefined): string | undefined {
  const route = mode === undefined ? oracle : `${oracle}/${mode}`
  const h = parseProveHeader(`CONFIRMED ${route} r1`)
  if (h !== null && h.oracle === oracle && h.mode === (mode ?? null)) return undefined
  if (oracle.includes('/') && mode === undefined) {
    const [o, m] = [oracle.slice(0, oracle.indexOf('/')), oracle.slice(oracle.indexOf('/') + 1)]
    return `--prove takes the bare oracle name (got '${oracle}'): kovo-run --prove ${o} --mode ${m}`
  }
  const why =
    "--prove <oracle> and --mode <mode> must each be one token without whitespace (the oracle without '/')"
  return `${why} (got '${route}')`
}

/** One proof's script and the `kovo.state` both its rounds read (`live`: the worker's own current state). */
interface ProveScriptSource {
  readonly script: string
  readonly state: { readonly kind: 'live' } | Exclude<ReplayState, { readonly kind: 'running' }>
}

/**
 * The `--prove` script source: the heredoc / stdin script, or the run-wide explore round `--from` names (an empty
 * script for a script-less `--dry-run`) with the `kovo.state` it proves on: that round's own, else the worker's live
 * state. A usage error (with the counter the caller records) when both, neither, an unknown or a running round is given.
 */
export function proveScriptSourceOf(
  args: KovoRunArgs,
  script: string | undefined,
  replays: ReplayView,
): ProveScriptSource | { readonly usage: string; readonly counter: string } {
  if (args.from === undefined) {
    if (script !== undefined) return { script, state: { kind: 'live' } }
    // A script-less `--dry-run` asks for the (oracle, mode) contract alone: the host lists what a script must carry.
    if (args.dryRun) return { script: '', state: { kind: 'live' } }
    const why = "provide the proof script (<<'EOF' or stdin) or --from r<N>: stdin was empty"
    const usage = proveUsageError(args.prove, why, 'empty_proof_script', EMPTY_PROOF_SCRIPT_HINT)
    return { usage, counter: 'tool.invalid_args' }
  }
  if (script !== undefined) {
    const why = 'pass either --from r<N> or a script, not both'
    return { usage: proveUsageError(args.prove, why), counter: 'tool.invalid_args' }
  }
  const round = replays.get(args.from)
  if (round?.state.kind === 'running') {
    const why = `explore round '${args.from}' is still running`
    return { usage: proveUsageError(args.prove, why), counter: 'kovo_run.from_running' }
  }
  if (round !== undefined) return { script: round.script, state: round.state }
  const known = replays.ids().join(' ') || 'none'
  const why = `unknown explore script '${args.from}' (available: ${known}); resubmit the script`
  return { usage: proveUsageError(args.prove, why), counter: 'kovo_run.from_missing' }
}

const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()

/** Every line break a target- or script-authored string can carry (CR / LF, VT / FF, NEL, Unicode LS / PS). */
// @syntactic-regex: lexer ECMA-262 §12.3 LineTerminator + VT / FF / NEL — never a semantic match.
const LINE_BREAK = /\r\n|[\n\r\v\f\u0085\u2028\u2029]/

/**
 * One untrusted multiline text under a host label: its first line follows `head` and EVERY continuation line carries
 * `indent`, so response or script text can never forge a column-0 host line (`[r<N>] ...`, `error:`, `ids:`).
 */
function indentedLines(head: string, text: string, indent: string): string[] {
  const [first = '', ...rest] = text.split(LINE_BREAK)
  return [`${head}${first}`, ...rest.map(line => `${indent}${line}`)]
}

/** `body: <container path> <content type> <N> B [truncated]` for an archived exchange (or its write failure). */
function archiveLineOf(ex: ProveExploreExchange): string | undefined {
  const a = ex.archive
  if (a) {
    const parts = [a.artifact, a.contentType || 'unknown-type', `${a.bodyBytes} B`]
    return `body: ${[...parts, a.bodyTruncated ? 'bodyTruncated' : ''].filter(Boolean).join(' ')}`
  }
  return ex.archiveError ? `body: archive failed (${ex.archiveError})` : undefined
}

/** One `[foreign-canary-hit: ...]` line per full-body hit of another persona's owned canary (past the preview clip). */
function foreignCanaryLinesOf(ex: ProveExploreExchange): string[] {
  return (ex.foreignCanaryHits ?? []).map(hit => `   ${renderForeignCanaryHit(hit)}`)
}

/** Explore round as a compact table: `[r<N>]` header, notes, one line per exchange, console, return value. */
export function renderExploreRun(scriptId: string, out: ExploreScriptOutcome): string {
  const n = out.exchanges.length
  const lines = [`[${scriptId}] explore ${out.ok ? 'ok' : 'failed'}: ${n} exchange(s)`]
  // Host notes lead the evidence: a spilled result's inline head still shows them.
  if (out.notes.length > 0) {
    const noteText = (x: (typeof out.notes)[number]) =>
      `${x.label}${x.detail ? `: ${x.detail}` : ''}`
    lines.push('notes:', ...out.notes.flatMap(x => indentedLines('  ', noteText(x), '    ')))
  }
  out.exchanges.forEach((ex, i) => {
    const snippet = oneLine(ex.preview)
    const to = ex.redirectLocationTemplate
    const location = to === undefined ? '' : ` Location: ${oneLine(to)}`
    const row = `${ex.persona} ${ex.method} ${ex.path} -> ${ex.status} (${ex.bytes} B)${location}`
    lines.push(...indentedLines(`#${i + 1} `, `${row}${snippet ? ` ${snippet}` : ''}`, '   '))
    const canary = ex.redirectCanaryOrigin
    if (canary)
      lines.push(`   [redirect_canary_origin_matched] Location -> ${canary} (host-minted)`)
    lines.push(...foreignCanaryLinesOf(ex))
    const archived = archiveLineOf(ex)
    if (archived) lines.push(...indentedLines('   ', archived, '     '))
  })
  const html = out.htmlAffordances
  if (html !== undefined) {
    const clipped =
      html.clippedPages > 0 ? ` (${html.clippedPages} clipped page(s) not indexed)` : ''
    lines.push(`html: ${html.forms} form(s), ${html.links} link(s) -> ${html.path}${clipped}`)
  }
  // Host exchange ids keyed by row number (`ids: #1=<exchangeId> ...`), so a later step can cite an exact exchange.
  const ids = out.exchanges.flatMap((ex, i) =>
    ex.exchangeId ? [`#${i + 1}=${ex.exchangeId}`] : [],
  )
  if (ids.length > 0) lines.push(`ids: ${ids.join(' ')}`)
  if (out.consoleLines.length > 0) {
    lines.push('console:', ...out.consoleLines.flatMap(l => indentedLines('  ', l, '  ')))
  }
  if (out.returnValue !== undefined) lines.push(`return: ${JSON.stringify(out.returnValue)}`)
  const e = out.error
  if (e) {
    const where = e.line !== undefined ? ` (line ${e.line})` : ''
    const codes = [e.errorClass, e.reasonCode].filter(Boolean).join('/')
    lines.push(...indentedLines('error: ', `${e.name}: ${e.message}${where} [${codes}]`, '  '))
  }
  return lines.join('\n')
}

/** HTTP status class (`2xx`, `5xx`, ...): the arithmetic bucket of the route ledger. */
export function statusBucketOf(status: number): string {
  return `${Math.floor(status / 100)}xx`
}

export interface RenderedProveRun {
  readonly text: string
  /** Kernel confirmation that carries a host receipt (a receipt-less confirmation fails closed). */
  readonly confirmed: boolean
  /** The rejection carried at least one structured diagnostic field. */
  readonly diagnostics: boolean
  /** `0` confirmed / ready `--dry-run`; `2` a preflight refusal or a `--dry-run` with no registry contract (0 requests); `1` otherwise. */
  readonly exitCode: 0 | 1 | 2
  /** The first-miss recipe card this render carried (`undefined` = none). */
  readonly recipe?: string
}

const REJECTION_DIAGNOSTIC_FIELDS = [
  'trace',
  'timeline',
  'roundDiff',
  'expectedRoles',
  'literalIdLint',
  'autoMatrixSweep',
  'console',
  'errorLine',
] as const

/** The prove request a render describes (`dryRun` = the call ran the host's static preflight only). */
export interface KovoRunProveRequest {
  readonly oracle: string
  readonly mode?: string
  readonly target?: string
  /** `--op <METHOD /path>`: the operation the verdict's disposition keys (`proveDispositionOf`). */
  readonly op?: string
  readonly dryRun: boolean
  /** The proof script as the worker wrote it (the verdict's code frame indexes it untrimmed). */
  readonly script: string
  readonly output: KovoRunProveOutput
  /** `N` of the `exchanges/p<N>.{js,out,json}` files this run is staged as. */
  readonly savedSeq: number
}

/**
 * A receipt-less confirmation can be neither audited nor cited: it renders as the `host_receipt` stage rejection it
 * is (fail closed), never as a CONFIRMED header.
 */
const receiptBoundOf = (out: ProofScriptOutcome): ProofScriptOutcome =>
  out.confirmed && !out.receiptId
    ? {
        ...out,
        confirmed: false,
        failedStage: 'host_receipt',
        reasonCode: 'confirmed_without_receipt',
      }
    : out

/**
 * The `--dry-run` registry contract (one JSON document), else the settled verdict as compact plain text (`--json`:
 * its v2 document). A rejection that is the session's first contract miss of its (oracle, mode) carries the one-line
 * registry `recipe` (`KovoRunRecipeCards`).
 */
export function renderProveRun(
  req: KovoRunProveRequest,
  raw: ProofScriptOutcome,
  cards: KovoRunRecipeCards,
): RenderedProveRun {
  const out = receiptBoundOf(raw)
  const oracle = out.oracle || req.oracle
  if (out.confirmed) {
    const text = renderProveRunText(textViewOf(req, out, null), req.output)
    return { text, confirmed: out.confirmed, diagnostics: false, exitCode: 0 }
  }
  if (req.dryRun && out.failedStage === PROVE_DRY_RUN_STAGE) {
    const ready = out.reasonCode === DRY_RUN_READY
    const view = {
      dryRun: true,
      ready,
      oracle,
      reasonCode: out.reasonCode,
      contract: out.hint?.split('\n'),
    }
    return {
      text: proveDocument(view),
      confirmed: false,
      diagnostics: false,
      exitCode: ready ? 0 : 2,
    }
  }
  const recipe = cards.firstMiss(req.oracle, req.mode, out)
  // Threshold-free identical-rejection counter: a `type_error` refusal counts like every other rejection.
  const repeats = cards.repeats.observe(
    oracle,
    out.pathTemplate ?? req.target,
    out.reasonCode ?? null,
  )
  const view = { ...textViewOf(req, out, recipe ?? null), repeatCount: repeats }
  const diagnostics = REJECTION_DIAGNOSTIC_FIELDS.some(k => out[k] !== undefined)
  const text = renderProveRunText(view, req.output)
  return {
    text,
    confirmed: false,
    diagnostics,
    exitCode: out.preflightRefused ? 2 : 1,
    recipe,
  }
}

/** The Round-2 mode a confirmed receipt recorded (`null`: none; a rejection carries no receipt). */
function receiptModeOf(out: ProofScriptOutcome): string | null {
  const mode = (out.receipt?.['round2'] as { mode?: unknown } | null | undefined)?.mode
  return typeof mode === 'string' ? mode : null
}

function textViewOf(req: KovoRunProveRequest, out: ProofScriptOutcome, recipe: string | null) {
  const oracle = out.oracle || req.oracle
  return {
    disposition: proveDispositionOf({ oracle, ...(req.op ? { opId: req.op } : {}) }, out),
    outcome: { ...out, oracle },
    mode: req.mode ?? receiptModeOf(out),
    script: req.script,
    exchanges: out.timeline ?? [],
    savedSeq: req.savedSeq,
    recipe,
    repeatCount: null,
  }
}

/**
 * The ONE serialization of every `--prove` JSON document that is not a settled verdict (`--dry-run` contract, usage
 * error): ANSI-free pretty JSON (2-space indent), so the worker reads and `| jq`s one canonical format.
 */
const proveDocument = (doc: object): string => JSON.stringify(doc, null, 2)

/** The prove host's `dryRun` outcome ready reason code (`CodingProveHost.dryRunProofScript`). */
const DRY_RUN_READY = 'dry_run_ready'
// ---------------------------------------------------------------------------------------------------------------
// Zero-LLM help, rendered straight from `ORACLE_SPEC_REGISTRY` (no host call, no round, no request).
// ---------------------------------------------------------------------------------------------------------------

/** `kovo-run --help`: usage, then every routable oracle (canonical, aliases, summary) and the kernel v8 families. */
export function renderKovoRunHelp(): string {
  const routes = ORACLE_SPEC_REGISTRY.flatMap(s =>
    s.kind === 'route'
      ? [
          `  ${s.canonicalName}${s.aliases.length > 0 ? ` [${s.aliases.join(', ')}]` : ''}: ${s.summary}`,
        ]
      : [],
  )
  const families = ORACLE_SPEC_REGISTRY.flatMap(s =>
    s.kind === 'v8_family' ? [s.canonicalName] : [],
  )
  return [
    KOVO_RUN_USAGE,
    KOVO_RUN_INLINE_USAGE,
    `oracles (canonical [aliases]: summary); roles, mints, params + example per oracle: ${KOVO_SDK_ORACLE_DOC}`,
    ...routes,
    `kernel v8 families: ${families.join(', ') || '(none)'}`,
    ...KOVO_SDK_RECIPE_LINES,
    `sdk: ${KOVO_SDK_DIR}/${KOVO_SDK_DTS_FILE} (exact kovo.* types), ${KOVO_SDK_ORACLE_DOC} and ` +
      `${KOVO_SDK_DIR}/${KOVO_SDK_EXAMPLES_INDEX} (worked proof scripts)`,
  ].join('\n')
}

/**
 * The `kovo-run` exit-code taxonomy every mode returns: `0` confirmed / ready dry-run / help; `1` a settled rejection
 * (or a failed explore round); `2` usage or preflight refusal (zero requests sent); `3` a retryable host / infra error.
 */
export const KOVO_RUN_EXIT = Object.freeze({
  ok: 0,
  rejected: 1,
  refused: 2,
  hostError: 3,
} as const)

/** The ONE generated `bash` schema line pointing at the zero-round discovery surface + the exit-code taxonomy. */
export function renderKovoRunDiscoveryLine(): string {
  const sdk = `${KOVO_SDK_DIR}/${KOVO_SDK_DTS_FILE}, ${KOVO_SDK_ORACLE_DOC}`
  const e = KOVO_RUN_EXIT
  return (
    `  discover only a contract a rejection hint or form lacks (0 requests): kovo-run --help | ${sdk}; ` +
    `exit ${e.ok} confirmed/help, ${e.rejected} settled rejection, ${e.refused} usage/preflight refusal ` +
    `(0 requests sent), ${e.hostError} retryable host error`
  )
}

/** Help-mode outcome: the rendered `kovo-run --help` (exit 0). */
export interface KovoRunHelp {
  readonly exitCode: 0
  readonly text: string
}

const isHelpFlag = (a: string): boolean => a === '--help' || a === '-h'

/**
 * `kovo-run --help` / `-h`, answered host-side from the registry before any parse, script or round; `null` when `argv`
 * asks for no help. `--help` takes precedence over every other flag (never validated): one oracle's contract is its
 * `/kovo-sdk/oracles/<oracle>.md` file, never a scoped help.
 */
export function kovoRunHelpOf(argv: readonly string[]): KovoRunHelp | null {
  return argv.some(isHelpFlag) ? { exitCode: 0, text: renderKovoRunHelp() } : null
}

/**
 * The ONE table of generated SDK docs (`kovo.d.ts`, `oracles/*` per-oracle contracts, `examples/*` proof scripts):
 * written into the run-shared plane's `kovo-sdk/` (mounted read-only at `/kovo-sdk`) by
 * the workspace, and served by the read-only fallback with no workspace container.
 */
export const KOVO_SDK_DOCS: Readonly<Record<string, () => string>> = Object.freeze({
  [KOVO_SDK_DTS_FILE]: renderKovoSdkDts,
  ...KOVO_SDK_ORACLE_DOCS,
  ...KOVO_SDK_EXAMPLE_DOCS,
})
