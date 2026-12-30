/**
 * `kovo-run` CLI grammar + compact model-facing renderers (C40 Wave 2): the ONE host builtin that runs a `kovo.*`
 * verification script; the script's shape picks the mode (`kovo-run-unified-route.ts`: a `kovo.probe(...)` call or
 * `--oracle <o>` proves, anything else explores; `--prove [<oracle>]` stays the accepted legacy alias):
 *
 *   - explore (`kovo-run`, script on a heredoc / `stdin`): one zero-custody round (`rt.kernel.runExploreScript`) that
 *     never settles. Rendered as a `[r<N>]` table of the host-recorded exchanges (persona, method, path, status,
 *     length, host-scrubbed preview, and — when the host archived it — the container path, content type, size and
 *     `bodyTruncated` flag of the full exact-scrubbed body under `/kovo-scratch/exchanges/`), an `ids:` line of host exchange ids by row (`#1=<exchangeId>`), what an
 *     armed host sensor saw before `afterEach` (`kovo-run-explore-sensors.ts`: an observation, never a verdict), buffered
 *     `console.*` lines, host notes (the host's run-wide route-ledger differentials and round facts ride
 *     here: `kovo-run-diff.ts`), and the return value;
 *   - prove (a `kovo.probe(...)` script, or `kovo-run --oracle <o> [--mode m] [--from r<N>]`): two fresh isolated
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
import { confirmingRound } from './seam-receipt-identity.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ReplayState, ReplayView } from './run-replay-store.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { PROVE_DRY_RUN_STAGE } from '../../core/ports/kovo-scan-runtime.ts'
import { renderKovoSdkDts } from '../../verify/coding-prove/kovo-sdk-dts.ts'
import { KOVO_SDK_EXAMPLE_DOCS } from '../../verify/coding-prove/kovo-sdk-examples.ts'
import {
  KOVO_SDK_ORACLE_DOCS,
  KOVO_SDK_ORACLE_DOCS_DIR,
} from '../../verify/coding-prove/kovo-sdk-oracle-docs.ts'
import { ORACLE_SPEC_REGISTRY } from '../../verify/coding-prove/oracle-spec-registry.ts'
import type { KovoRunProveOutput } from '../../verify/coding-prove/kovo-run-grammar.ts'
import {
  classifyUnifiedKovoRun,
  type UnifiedKovoRunKind,
} from '../../verify/coding-prove/kovo-run-unified-route.ts'
import { inlineScriptAt, KOVO_RUN_INLINE_FLAG, KOVO_RUN_INLINE_USAGE } from './kovo-run-inline.ts'
import type { KovoRunRecipeCards } from './kovo-run-prove-render.ts'
import { isProveHeaderToken, rejectHintOf, renderProveRunText } from './kovo-run-prove-text.ts'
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

/** The script source + round settings every script run carries, whichever path its script takes. */
interface KovoRunScriptInput {
  /** `-e <code>`: the inline script (`kovo-run-inline.ts`), the same script input as a heredoc / stdin script. */
  readonly inline: string | null
  /** `--args <json>`: one plain JSON object forwarded read-only as the round's `kovo.args`. */
  readonly args: Readonly<Record<string, unknown>> | null
  /** `--timeout-ms <ms>`: the requested round wall clock (a positive integer; clamped by {@link kovoRunTimeoutInput}). */
  readonly timeoutMs: number | null
  /** `--json`: the round / verdict / proof usage error as one JSON document (table or plain text otherwise). */
  readonly json: boolean
}

/** The proof-only flags. A flagless script run carries them too: whether they are valid depends on its script. */
interface KovoRunProofFlags {
  readonly mode: string | null
  /** Explore round id (own `r<N>`, or any worker's `w<N>:r<M>`) whose script and `kovo.state` the proof replays. */
  readonly from: string | null
  readonly op: string | null
  readonly path: string | null
  readonly hypothesis: string | null
  /** `--dry-run`: the host's static preflight + registry contract listing only (no round, no request). */
  readonly dryRun: boolean
  /** `--parent-receipt <id[,id]>`: distinct lineage receipt ids (`[]` when absent); the host validates them. */
  readonly parentReceiptIds: readonly string[]
}

/** `--premise '<METHOD> <path>'` (+ `--as`): the zero-send RBAC premise query of one operation. */
export interface KovoRunPremiseCommand {
  readonly kind: 'premise'
  readonly operation: string
  /** `--as <persona>`; `null` when missing (`premiseQueryOf` refuses it). */
  readonly persona: string | null
}

/** A run naming no `--prove` / `--oracle`: it explores, or proves when its script calls `kovo.probe(...)`. */
export interface KovoRunScriptCommand extends KovoRunScriptInput, KovoRunProofFlags {
  readonly kind: 'script'
}

/** `--oracle <o>` / `--prove [<o>]`: a proof of `oracle` (`UNIVERSAL_PROVE_ORACLE` for a bare `--prove`). */
export interface KovoRunProveCommand extends KovoRunScriptInput, KovoRunProofFlags {
  readonly kind: 'prove'
  readonly oracle: string
}

/** One parsed `kovo-run` command line. */
export type KovoRunCommand =
  | { readonly kind: 'help' }
  | KovoRunPremiseCommand
  | KovoRunScriptCommand
  | KovoRunProveCommand

/** Full `kovo-run` usage (synopsis + one help line per flag), generated from `KOVO_RUN_FLAG_SPEC`. */
export function renderKovoRunUsage(): string {
  return [
    `usage: kovo-run ${renderKovoRunArgs()} [<<'EOF' script]`,
    '       (a script calling kovo.probe(...) or naming --oracle <o> settles as a kernel verdict in two fresh',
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
function timeoutMsOf(text: string | undefined): number | null | string {
  if (text === undefined) return null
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
  a: Pick<KovoRunScriptInput, 'timeoutMs'>,
  deadlineMs: () => number | null,
  now: () => number,
  counter: (name: string) => void,
): { readonly timeoutMs?: number } {
  if (a.timeoutMs === null) return {}
  const deadline = deadlineMs()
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
 * A `--prove` CLI usage error (exit 2, never the help text): the one actionable text line, or with `--json` ONE JSON
 * document shaped like a prove rejection (`confirmed: false`, the oracle, the reason and the hint) plus the closed
 * `{ ok: false, error }` code.
 */
function proveUsageError(
  { oracle, json }: Pick<KovoRunProveCommand, 'oracle' | 'json'>,
  why: string,
  error: KovoRunProveUsageCode = 'usage_error',
  hint: string = KOVO_RUN_HELP_HINT,
): string {
  if (!json) return usageError(why)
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
 * actionable text line, or one JSON document (`proveUsageError`) on a `--prove <oracle>` line that asked for `--json`.
 * `--help` / `-h` takes precedence over every other token (never validated).
 */
export function parseKovoRunCommand(argv: readonly string[]): KovoRunCommand | string {
  const parsed = parseKovoRunCommandOrWhy(argv)
  if (typeof parsed !== 'string') return parsed
  const oracle = proveOracleOf(argv)
  if (oracle === undefined) return usageError(parsed)
  return proveUsageError({ oracle, json: argv.includes('--json') }, parsed)
}

/**
 * Zero-egress `kovo-run` argv: registry `--help`, `--prove <oracle> --dry-run` (the host's static preflight +
 * contract listing) and the `--premise` query send zero requests.
 */
export function isZeroEgressKovoRun(argv: readonly string[]): boolean {
  const parsed = parseKovoRunCommandOrWhy(argv)
  if (typeof parsed === 'string') return false
  switch (parsed.kind) {
    case 'help':
    case 'premise':
      return true
    case 'prove':
      return parsed.dryRun
    case 'script':
      return false
    default:
      return assertNever(parsed, 'KovoRunCommand')
  }
}

const isHelpFlag = (a: string): boolean => a === '--help' || a === '-h'

/** `parseKovoRunCommand` with a bare reason string (no prefix, hint or JSON) on a usage error. */
function parseKovoRunCommandOrWhy(rawArgv: readonly string[]): KovoRunCommand | string {
  if (rawArgv.some(isHelpFlag)) return { kind: 'help' }
  const argv = withOracleAlias(rawArgv)
  const out = new Map<KovoRunFlag, string>()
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
    if (out.has(name)) return `--${name} given twice`
    if (KOVO_RUN_FLAG_SPEC[name].arg === null) {
      if (eq >= 0) return `--${name} takes no value`
      out.set(name, '')
      continue
    }
    if (name === 'prove' && eq < 0 && isBareProve(argv[i + 1])) {
      out.set(name, UNIVERSAL_PROVE_ORACLE) // bare `--prove`: the universal witness-gated set settlement
      continue
    }
    const value = eq < 0 ? argv[++i] : a.slice(eq + 1)
    if (value === undefined || value.trim() === '') return `--${name} needs a value`
    if (value.startsWith('--') || value === KOVO_RUN_INLINE_FLAG)
      return flagShapedValueError(name, value)
    out.set(name, value)
  }
  const mode = kovoRunModeOf(new Set(out.keys()))
  if (inline !== undefined && mode === 'premise') return '-e is an explore / --prove script source'
  // A flagless script run explores OR settles an inline `kovo.probe(...)` (its AST routes it): its proof-only flags are
  // checked against that route by `kovoRunRouteUsageError`, never refused before the script is read.
  const deferred = (f: KovoRunFlag): boolean =>
    mode === 'explore' && kovoRunFlagAllowsMode(f, 'prove')
  const stray = [...out.keys()].find(f => !kovoRunFlagAllowsMode(f, mode) && !deferred(f))
  if (stray !== undefined) return strayKovoRunFlagReason(stray, mode)
  const premise = out.get('premise')
  if (premise !== undefined)
    return { kind: 'premise', operation: premise, persona: out.get('as') ?? null }
  const argsJson = out.get('args')
  const args = argsJson === undefined ? null : parseArgsJson(argsJson)
  if (typeof args === 'string') return args
  const parentReceiptIds = parentReceiptIdsOf(out.get('parent-receipt'))
  if (typeof parentReceiptIds === 'string') return parentReceiptIds
  const timeoutMs = timeoutMsOf(out.get('timeout-ms'))
  if (typeof timeoutMs === 'string') return timeoutMs
  const run = {
    inline: inline ?? null,
    args,
    timeoutMs,
    json: out.has('json'),
    mode: out.get('mode') ?? null,
    from: out.get('from') ?? null,
    op: out.get('op') ?? null,
    path: out.get('path') ?? null,
    hypothesis: out.get('hypothesis') ?? null,
    dryRun: out.has('dry-run'),
    parentReceiptIds,
  }
  const oracle = out.get('prove')
  if (oracle === undefined) return { kind: 'script', ...run }
  if (oracle === UNIVERSAL_PROVE_ORACLE && run.mode !== null)
    return "--mode names one oracle's contract: pass it with --prove <oracle> --mode <mode>"
  return proveRouteWhy(oracle, run.mode) ?? { kind: 'prove', oracle, ...run }
}

/** The first proof-only flag (grammar order) a flagless script run carried, `undefined` when none. */
function firstProofFlagOf(a: KovoRunProofFlags): KovoRunFlag | undefined {
  const given: Readonly<Partial<Record<KovoRunFlag, boolean>>> = {
    mode: a.mode !== null,
    from: a.from !== null,
    op: a.op !== null,
    path: a.path !== null,
    hypothesis: a.hypothesis !== null,
    'parent-receipt': a.parentReceiptIds.length > 0,
    'dry-run': a.dryRun,
  }
  return KOVO_RUN_FLAGS.find(f => given[f])
}

/** The host path one parsed run takes (`script`: its heredoc / stdin / `-e` script, `''` when none). */
export function kovoRunRouteOf(
  c: Exclude<KovoRunCommand, { readonly kind: 'help' }>,
  script: string,
): UnifiedKovoRunKind {
  switch (c.kind) {
    case 'premise':
      return classifyUnifiedKovoRun({ premise: c.operation }, script)
    case 'prove':
      return classifyUnifiedKovoRun({ prove: c.oracle }, script)
    case 'script':
      return classifyUnifiedKovoRun({}, script)
    default:
      return assertNever(c, 'KovoRunCommand')
  }
}

/**
 * The usage error of a flagless script run's proof-only flags against the route its script took (`kovoRunRouteOf`): an
 * explore script refuses them (exit 2, as a `--oracle`-less call always did), and an inline `kovo.probe(...)` proof
 * accepts every one but `--mode` (one oracle's contract needs `--oracle <o>`). `null`: no error.
 */
export function kovoRunRouteUsageError(
  c: KovoRunScriptCommand,
  route: UnifiedKovoRunKind,
): string | null {
  if (route === 'explore') {
    const first = firstProofFlagOf(c)
    return first === undefined ? null : usageError(strayKovoRunFlagReason(first, 'explore'))
  }
  return c.mode === null
    ? null
    : usageError("--mode names one oracle's contract: pass it with --oracle <o> --mode <mode>")
}

/**
 * Every settled `--prove` verdict leads with the `<oracle>[/<mode>]` header token (`formatProveHeader`, which throws on a
 * route that does not round-trip). The argv route is checked with that grammar's own token rule here, so `--prove a/b` or an
 * oracle / mode with whitespace fails closed as a usage error instead of crashing the verdict renderer.
 */
function proveRouteWhy(oracle: string, mode: string | null): string | undefined {
  const named = !oracle.includes('/') && isProveHeaderToken(oracle)
  if (named && (mode === null || isProveHeaderToken(mode))) return undefined
  if (oracle.includes('/') && mode === null) {
    const [o, m] = [oracle.slice(0, oracle.indexOf('/')), oracle.slice(oracle.indexOf('/') + 1)]
    return `--prove takes the bare oracle name (got '${oracle}'): kovo-run --prove ${o} --mode ${m}`
  }
  const why =
    "--prove <oracle> and --mode <mode> must each be one token without whitespace (the oracle without '/')"
  return `${why} (got '${mode === null ? oracle : `${oracle}/${mode}`}')`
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
  prove: KovoRunProveCommand,
  script: string | undefined,
  replays: ReplayView,
): ProveScriptSource | { readonly usage: string; readonly counter: string } {
  if (prove.from === null) {
    if (script !== undefined) return { script, state: { kind: 'live' } }
    // A script-less `--dry-run` asks for the (oracle, mode) contract alone: the host lists what a script must carry.
    if (prove.dryRun) return { script: '', state: { kind: 'live' } }
    const why = "provide the proof script (<<'EOF' or stdin) or --from r<N>: stdin was empty"
    const usage = proveUsageError(prove, why, 'empty_proof_script', EMPTY_PROOF_SCRIPT_HINT)
    return { usage, counter: 'tool.invalid_args' }
  }
  if (script !== undefined) {
    const why = 'pass either --from r<N> or a script, not both'
    return { usage: proveUsageError(prove, why), counter: 'tool.invalid_args' }
  }
  const round = replays.get(prove.from)
  if (round?.state.kind === 'running') {
    const why = `explore round '${prove.from}' is still running`
    return { usage: proveUsageError(prove, why), counter: 'kovo_run.from_running' }
  }
  if (round !== undefined) return { script: round.script, state: round.state }
  const known = replays.ids().join(' ') || 'none'
  const why = `unknown explore script '${prove.from}' (available: ${known}); resubmit the script`
  return { usage: proveUsageError(prove, why), counter: 'kovo_run.from_missing' }
}

/** HTTP status class (`2xx`, `5xx`, ...): the arithmetic bucket of the route ledger. */
export function statusBucketOf(status: number): string {
  return `${Math.floor(status / 100)}xx`
}

export interface RenderedProveRun {
  readonly text: string
  /** Kernel confirmation that carries a host receipt (a receipt-less confirmation fails closed). */
  readonly confirmed: boolean
  /** `0` confirmed / ready `--dry-run`; `2` a preflight refusal or a `--dry-run` with no registry contract (0 requests); `1` otherwise. */
  readonly exitCode: 0 | 1 | 2
  /** The first-miss recipe card this render carried (`undefined` = none). */
  readonly recipe?: string
}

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
 * registry `recipe`, and one whose typed fact has a worked script carries that `example` (`KovoRunRecipeCards`).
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
    return { text, confirmed: out.confirmed, exitCode: 0 }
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
  const exampleId = rejectHintOf(out)?.exampleId ?? null
  const example = exampleId === null ? null : cards.exampleFor(exampleId, req.savedSeq)
  const view = { ...textViewOf(req, out, recipe ?? null), example, repeatCount: repeats }
  const text = renderProveRunText(view, req.output)
  return {
    text,
    confirmed: false,
    exitCode: out.preflightRefused ? 2 : 1,
    recipe,
  }
}

/** The mode the confirming round's receipt recorded (`null`: none; a rejection carries no receipt). */
function receiptModeOf(out: ProofScriptOutcome): string | null {
  const mode = confirmingRound(out)?.['mode']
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
    example: null,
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
