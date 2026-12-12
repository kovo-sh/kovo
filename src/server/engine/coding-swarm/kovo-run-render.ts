/**
 * `kovo-run` CLI grammar + compact model-facing renderers (C40 Wave 2): the ONE host builtin that runs a `kovo.*`
 * verification script, in two modes:
 *
 *   - explore (`kovo-run`, script on a heredoc / `stdin`): one zero-custody round (`rt.kernel.runExploreScript`) that
 *     never settles. Rendered as a `[r<N>]` table of the host-recorded exchanges (persona, method, path, status,
 *     length, host-scrubbed preview, and — when the host archived it — the container path, content type, size and
 *     `bodyTruncated` flag of the full exact-scrubbed body under `/kovo-scratch/exchanges/`), an `ids:` line of host exchange ids by row (`#1=<exchangeId>`), buffered
 *     `console.*` lines, `kovo.note` labels, and the return value, plus at most one arithmetic `[diff]` footer
 *     (`renderExploreDifferentialFacts`: status-class flips, `2xx` count / length deltas, single-persona `2xx` writes);
 *   - prove (`kovo-run --prove <oracle> [--mode m] [--from r<N>]`): two fresh isolated rounds settled ONLY by the host
 *     confirmation kernel (`rt.kernel.runProofScript`). A confirmation renders as a slim JSON verdict; a rejection as
 *     the structured diagnostics the host computed (trace, roundDiff, expectedRoles, literalIdLint, console,
 *     errorLine / errorSource, hint) — never raw headers or nested receipt dumps. `--args '<json>'` forwards one JSON
 *     object as `kovo.args` (explore too); `--dry-run` runs the host's static preflight + registry contract checklist
 *     only (no round, no request); the session's first contract miss of an (oracle, mode) carries a one-line
 *     registry `recipe` (`KovoRunRecipeCards`).
 *   - help (`kovo-run --help`, `kovo-run --oracle <id> --help`): zero-LLM, zero-round text rendered straight from
 *     `ORACLE_SPEC_REGISTRY`; the same renderers feed `/kovo-sdk/recipes.md` beside `/kovo-sdk/kovo.d.ts`
 *     (`KOVO_SDK_DOCS`).
 *
 * Every preview, console line and return value arrives already bounded and secret-scrubbed by the prove host's
 * registered IO budgets (`PROVE_SCRIPT_IO_BUDGETS`): this module only lays them out, it never re-clips.
 */
import { isAbsolute } from 'node:path'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
  ProofScriptGuardAnchor,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import { PROVE_DRY_RUN_STAGE } from '../../core/ports/kovo-scan-runtime.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import { renderForeignCanaryHit } from '../../verify/coding-prove/prove-explore-foreign-canary.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { renderKovoSdkDts } from '../../verify/coding-prove/kovo-sdk-dts.ts'
import {
  ORACLE_SPEC_REGISTRY,
  type V8FamilyOracleSpec,
} from '../../verify/coding-prove/oracle-spec-registry.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/prove-oracle-routing.ts'
import {
  explicitModesOf,
  oracleModeContractsOf,
} from '../../verify/coding-prove/prove-preflight-linter.ts'
import {
  KOVO_RUN_FLAG_SPEC,
  KOVO_RUN_FLAGS,
  type KovoRunFlag,
  flagUsage,
  kovoRunFlagAllowsMode,
  renderKovoRunExploreArgs,
  renderKovoRunProveArgs,
  renderModeHelp,
  renderOracleRecipe,
} from '../../verify/coding-prove/kovo-run-grammar.ts'

/** Parsed `kovo-run` arguments. An absent `prove` selects explore mode. */
export interface KovoRunArgs {
  readonly prove?: string
  readonly mode?: string
  /** Explore script id (`r<N>`) whose script text the proof replays. */
  readonly from?: string
  readonly op?: string
  readonly path?: string
  readonly hypothesis?: string
  /** `--guard-anchor <relPath:line>`: a source role guard the host AST-verifies (validated by `proveGuardAnchorOf`). */
  readonly guardAnchor?: string
  /** `--guard-scope target|sibling` (default `target`); only valid with `--guard-anchor`. */
  readonly guardScope?: string
  /** `--args <json>`: one plain JSON object forwarded read-only as the round's `kovo.args`. */
  readonly args?: Readonly<Record<string, unknown>>
  /** `--dry-run`: the host's static preflight + registry contract checklist only (no round, no request). */
  readonly dryRun: boolean
  /** `--json`: an explore round as one JSON document instead of the `[r<N>]` table; a no-op on `--prove` (JSON). */
  readonly json: boolean
}

/** Flags whose values map directly to string fields on `KovoRunArgs`. */
type KovoRunValueFlag = Exclude<KovoRunFlag, 'args' | 'dry-run' | 'json'>
type KovoRunStringKey = Exclude<keyof KovoRunArgs, 'args' | 'dryRun' | 'json'>
const ARG_KEY: Readonly<Record<KovoRunValueFlag, KovoRunStringKey>> = {
  prove: 'prove',
  mode: 'mode',
  from: 'from',
  op: 'op',
  path: 'path',
  hypothesis: 'hypothesis',
  'guard-anchor': 'guardAnchor',
  'guard-scope': 'guardScope',
}

/** Full `kovo-run` usage (synopsis + one help line per flag), generated from `KOVO_RUN_FLAG_SPEC`. */
export function renderKovoRunUsage(): string {
  return [
    `usage: kovo-run ${renderKovoRunExploreArgs()} <<'EOF' (explore script)`,
    `     | kovo-run --prove ${renderKovoRunProveArgs()} [<<'EOF' proof script]`,
    `       ${KOVO_RUN_HELP_SYNOPSIS}`,
    ...KOVO_RUN_FLAGS.map(f => `  ${flagUsage(f)}: ${KOVO_RUN_FLAG_SPEC[f].help}`),
  ].join('\n')
}

const KOVO_RUN_HELP_SYNOPSIS =
  'kovo-run --help (flags + oracle catalog) | kovo-run --oracle <oracle> [--mode <mode>] --help (contract + recipe)'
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
  return JSON.stringify(view, null, 2)
}

const EMPTY_PROOF_SCRIPT_HINT =
  "pipe the proof script on stdin (kovo-run --prove <oracle> <<'EOF' ... EOF) or replay one with --from r<N>; " +
  KOVO_RUN_HELP_HINT

/** The oracle a well-formed `--prove <oracle>` / `--prove=<oracle>` names; `undefined` = not a prove command line. */
function proveOracleOf(rawArgv: readonly string[]): string | undefined {
  const argv = withOracleAlias(rawArgv)
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a !== '--prove' && !a.startsWith('--prove=')) continue
    const value = a === '--prove' ? argv[i + 1] : a.slice('--prove='.length)
    return value === undefined || value.trim() === '' || value.startsWith('--') ? undefined : value
  }
  return undefined
}

const ORACLE_ALIAS = '--oracle'
const isOracleAlias = (a: string | undefined): boolean =>
  a !== undefined && (a === ORACLE_ALIAS || a.startsWith(`${ORACLE_ALIAS}=`))

/**
 * `--oracle <o>` (the help synopsis' oracle flag) outside `--help` is the `--prove <o>` alias, and `--prove --oracle
 * <o>` names the oracle once; every other token is left to the strict grammar (a second oracle still fails closed).
 */
function withOracleAlias(argv: readonly string[]): readonly string[] {
  return argv.flatMap((a, i) => {
    if (a === '--prove' && isOracleAlias(argv[i + 1])) return []
    if (!isOracleAlias(a)) return [a]
    return [a === ORACLE_ALIAS ? '--prove' : `--prove=${a.slice(ORACLE_ALIAS.length + 1)}`]
  })
}

/** `--prove --hypothesis x` style misuse: a value-taking flag followed by another flag token. */
function flagShapedValueError(name: KovoRunFlag, value: string): string {
  if (name === 'prove')
    return `--prove takes the oracle name directly (got '${value}'): kovo-run --prove <oracle> [--mode <mode>]`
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
 * `kovo-run` argv an audit-mode worker may still run: registry `--help` and `--prove <oracle> --dry-run` (the host's
 * static preflight + contract checklist). Both send zero requests, so they need no target egress.
 */
export function isZeroEgressKovoRun(argv: readonly string[]): boolean {
  if (kovoRunHelpOf(argv) !== null) return true
  const parsed = parseKovoRunArgvOrWhy(argv)
  return typeof parsed !== 'string' && parsed.prove !== undefined && parsed.dryRun
}

/** `parseKovoRunArgv` with a bare reason string (no prefix, hint or JSON) on a usage error. */
function parseKovoRunArgvOrWhy(rawArgv: readonly string[]): KovoRunArgs | string {
  const argv = withOracleAlias(rawArgv)
  const out: Partial<Record<KovoRunFlag, string>> = {}
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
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
    const value = eq < 0 ? argv[++i] : a.slice(eq + 1)
    if (value === undefined || value.trim() === '') return `--${name} needs a value`
    if (value.startsWith('--')) return flagShapedValueError(name, value)
    out[name] = value
  }
  const mode = out.prove === undefined ? 'explore' : 'prove'
  const stray = (Object.keys(out) as KovoRunFlag[]).find(f => !kovoRunFlagAllowsMode(f, mode))
  if (stray !== undefined) {
    return mode === 'explore'
      ? `--${stray} is only valid with --prove <oracle>`
      : `--${stray} is only valid for explore runs (a prove verdict is already JSON)`
  }
  const parsedArgs = out.args === undefined ? undefined : parseArgsJson(out.args)
  if (typeof parsedArgs === 'string') return parsedArgs
  const args: Partial<Record<KovoRunStringKey, string>> = {}
  for (const f of Object.keys(ARG_KEY) as KovoRunValueFlag[])
    if (out[f] !== undefined) args[ARG_KEY[f]] = out[f]
  return {
    ...args,
    ...(parsedArgs !== undefined ? { args: parsedArgs } : {}),
    dryRun: out['dry-run'] !== undefined,
    json: out.json !== undefined,
  }
}

/**
 * The `--prove` script source: the heredoc / stdin script, or the remembered explore script `--from r<N>` names (an
 * empty script for a script-less `--dry-run`); a usage error (with the counter the caller records) when both,
 * neither, or an unknown / evicted id is given.
 */
export function proveScriptSourceOf(
  args: KovoRunArgs,
  script: string | undefined,
  exploreScripts: ReadonlyMap<string, string>,
): { readonly script: string } | { readonly usage: string; readonly counter: string } {
  if (args.from === undefined) {
    if (script !== undefined) return { script }
    // A script-less `--dry-run` asks for the (oracle, mode) contract alone: the host lists what a script must carry.
    if (args.dryRun) return { script: '' }
    const why = "provide the proof script (<<'EOF' or stdin) or --from r<N>: stdin was empty"
    const usage = proveUsageError(args.prove, why, 'empty_proof_script', EMPTY_PROOF_SCRIPT_HINT)
    return { usage, counter: 'tool.invalid_args' }
  }
  if (script !== undefined) {
    const why = 'pass either --from r<N> or a script, not both'
    return { usage: proveUsageError(args.prove, why), counter: 'tool.invalid_args' }
  }
  const remembered = exploreScripts.get(args.from)
  if (remembered !== undefined) return { script: remembered }
  const known = [...exploreScripts.keys()].join(' ') || 'none'
  const why = `unknown or evicted explore script '${args.from}' (available: ${known}); resubmit the script`
  return { usage: proveUsageError(args.prove, why), counter: 'kovo_run.from_missing' }
}

/**
 * The ONE guard-anchor grammar: `relPath:line[:col]` exactly as the authoritative host verifier
 * (`verifyCamGuardAnchor`) parses it — the path may contain spaces (quote the argv value), must be non-empty after
 * trim and repo-relative, and `line` must be >= 1. `kovo.bind({ guardAnchor })` defers shape to that same verifier,
 * so the CLI and the in-script spelling accept the same anchors; `tests/kovo-run-render-spaced-guard-anchors.test.ts`
 * pins the parity against the real verifier.
 */
const GUARD_ANCHOR_RE = /^(.+?):(\d+)(?::\d+)?$/
const isGuardAnchorShape = (anchor: string): boolean => {
  const m = GUARD_ANCHOR_RE.exec(anchor)
  const relPath = m?.[1]?.trim() ?? ''
  return relPath.length > 0 && Number(m?.[2]) > 0 && !isAbsolute(relPath)
}

/**
 * The validated `--guard-anchor` / `--guard-scope` pair for `ProofScriptInput.guardAnchor` (`{}` when absent), or a
 * usage error: a scope without an anchor, a scope other than `target` / `sibling`, or an anchor not `relPath:line`.
 */
export function proveGuardAnchorOf(
  args: KovoRunArgs,
): { readonly guardAnchor?: ProofScriptGuardAnchor } | string {
  const { guardAnchor: anchor, guardScope: scope } = args
  if (anchor === undefined) {
    return scope === undefined
      ? {}
      : proveUsageError(
          args.prove,
          '--guard-scope is only valid with --guard-anchor <relPath:line>',
        )
  }
  if (!isGuardAnchorShape(anchor.trim())) {
    const why = `--guard-anchor must be <relPath:line> (repo-relative; quote paths with spaces) (got '${anchor}')`
    return proveUsageError(args.prove, why)
  }
  if (scope !== undefined && scope !== 'target' && scope !== 'sibling')
    return proveUsageError(args.prove, `--guard-scope must be target or sibling (got '${scope}')`)
  return { guardAnchor: { anchor: anchor.trim(), scope: scope ?? 'target' } }
}

const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()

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

/** Explore round as a compact table: `[r<N>]` header, one line per exchange, console, notes, return value. */
export function renderExploreRun(scriptId: string, out: ExploreScriptOutcome): string {
  const n = out.exchanges.length
  const lines = [`[${scriptId}] explore ${out.ok ? 'ok' : 'failed'}: ${n} exchange(s)`]
  out.exchanges.forEach((ex, i) => {
    const snippet = oneLine(ex.preview)
    lines.push(
      `#${i + 1} ${ex.persona} ${ex.method} ${ex.path} -> ${ex.status} (${ex.bytes} B)` +
        `${snippet ? ` ${snippet}` : ''}`,
    )
    const canary = ex.redirectCanaryOrigin
    if (canary)
      lines.push(`   [redirect_canary_origin_matched] Location -> ${canary} (host-minted)`)
    lines.push(...foreignCanaryLinesOf(ex))
    const archived = archiveLineOf(ex)
    if (archived) lines.push(`   ${archived}`)
  })
  // Host exchange ids keyed by row number (`ids: #1=<exchangeId> ...`), so a later step can cite an exact exchange.
  const ids = out.exchanges.flatMap((ex, i) =>
    ex.exchangeId ? [`#${i + 1}=${ex.exchangeId}`] : [],
  )
  if (ids.length > 0) lines.push(`ids: ${ids.join(' ')}`)
  if (out.consoleLines.length > 0) lines.push('console:', ...out.consoleLines.map(l => `  ${l}`))
  if (out.notes.length > 0) {
    lines.push('notes:', ...out.notes.map(x => `  ${x.label}${x.detail ? `: ${x.detail}` : ''}`))
  }
  if (out.returnValue !== undefined) lines.push(`return: ${JSON.stringify(out.returnValue)}`)
  const e = out.error
  if (e) {
    const where = e.line !== undefined ? ` (line ${e.line})` : ''
    const codes = [e.errorClass, e.reasonCode].filter(Boolean).join('/')
    lines.push(`error: ${e.name}: ${e.message}${where} [${codes}]`)
  }
  lines.push(`prove it: kovo-run --prove <oracle> --mode <mode> --from ${scriptId}`)
  return lines.join('\n')
}

/** HTTP status class (`2xx`, `5xx`, ...): the arithmetic bucket of the diff footer and the probe-coverage plane. */
export function statusBucketOf(status: number): string {
  return `${Math.floor(status / 100)}xx`
}

/** Element count of a preview that is one complete top-level JSON array (a clipped / non-array preview has none). */
function jsonArrayCount(preview: string): number | undefined {
  const text = preview.trim()
  if (!text.startsWith('[')) return undefined
  try {
    const value: unknown = JSON.parse(text)
    return Array.isArray(value) ? value.length : undefined
  } catch {
    return undefined // clipped preview: body length stays the only arithmetic signal
  }
}

/**
 * One `[diff]` footer of pure arithmetic over one explore round's exchanges, grouped by `METHOD pathTemplate`: (a) a
 * status-class flip, (b) differing `2xx` JSON array counts (else body lengths), and (c) a `2xx` state-changing op only
 * one persona exercised while `personaCount >= 2` personas are configured. No fact = `undefined` (no line).
 */
export function renderExploreDifferentialFacts(
  exchanges: readonly ExploreScriptExchange[],
  personaCount: number,
): string | undefined {
  const groups = new Map<string, ExploreScriptExchange[]>()
  for (const ex of exchanges) {
    const op = `${canonicalMethod(ex.method)} ${normalizePathTemplate(ex.path)}`
    const rows = groups.get(op)
    if (rows) rows.push(ex)
    else groups.set(op, [ex])
  }
  const facts: string[] = []
  const singlePersonaWrites: string[] = []
  for (const [op, rows] of groups) {
    const parts: string[] = []
    const byClass = new Map<string, ExploreScriptExchange>()
    for (const r of rows)
      if (!byClass.has(statusBucketOf(r.status))) byClass.set(statusBucketOf(r.status), r)
    if (byClass.size > 1)
      parts.push([...byClass.values()].map(r => `${r.status}(${r.bytes}B)`).join(' vs '))
    const ok = rows.filter(r => statusBucketOf(r.status) === '2xx')
    const counts = ok.map(r => jsonArrayCount(r.preview))
    const metrics = counts.every(c => c !== undefined)
      ? counts.map(c => `[${c}]`)
      : ok.map(r => `${r.bytes}B`)
    const distinct = [...new Set(metrics)]
    if (distinct.length > 1) parts.push(`2xx ${distinct.join(' vs ')}`)
    if (parts.length > 0) facts.push(`${op}: ${parts.join(', ')}`)
    const personas = new Set(rows.map(r => r.persona))
    if (
      personaCount >= 2 &&
      ok.length > 0 &&
      personas.size === 1 &&
      isStateChangingMethod(rows[0]!.method)
    ) {
      singlePersonaWrites.push(`${op} (${rows[0]!.persona} only)`)
    }
  }
  if (singlePersonaWrites.length > 0)
    facts.push(`single-persona 2xx write: ${singlePersonaWrites.join(', ')}`)
  return facts.length > 0 ? `[diff] ${facts.join('; ')}` : undefined
}

export interface RenderedProveRun {
  readonly text: string
  /** Kernel confirmation that carries a host receipt (a receipt-less confirmation fails closed). */
  readonly confirmed: boolean
  /** The rejection carried at least one structured diagnostic field. */
  readonly diagnostics: boolean
  /** `0` confirmed / ready `--dry-run`; `2` a preflight refusal or `--dry-run` contract gaps (0 requests); `1` otherwise. */
  readonly exitCode: 0 | 1 | 2
  /** The first-miss recipe card this render carried (`undefined` = none). */
  readonly recipe?: string
}

const REJECTION_DIAGNOSTIC_FIELDS = [
  'trace',
  'roundDiff',
  'expectedRoles',
  'literalIdLint',
  'console',
  'errorLine',
  'errorSource',
] as const

/** The prove request a render describes (`dryRun` = the call ran the host's static preflight only). */
export interface KovoRunProveRequest {
  readonly oracle: string
  readonly mode?: string
  readonly target?: string
  readonly dryRun: boolean
}

/**
 * Slim confirmed verdict, the `--dry-run` contract checklist, or the host's structured rejection diagnostics (no
 * receipt / header dumps). A rejection that is the session's first contract miss of its (oracle, mode) also carries
 * the one-line registry `recipe` (`KovoRunRecipeCards`), so the fix needs no extra `--help` turn.
 */
export function renderProveRun(
  req: KovoRunProveRequest,
  out: ProofScriptOutcome,
  cards: KovoRunRecipeCards,
): RenderedProveRun {
  if (out.confirmed && out.receiptId) {
    const receiptMode = (out.receipt?.['round2'] as { mode?: unknown } | null | undefined)?.mode
    // Relay the kernel's settled verdict unchanged; never mint a confirmation literal outside the kernel.
    const verdict = {
      confirmed: out.confirmed,
      receiptId: out.receiptId,
      oracle: out.oracle || req.oracle,
      mode: req.mode ?? (typeof receiptMode === 'string' ? receiptMode : undefined),
      target: out.pathTemplate ?? req.target,
      // Host facts on a confirmed verdict (e.g. `duplicate_of_confirmed`) reach the worker verbatim.
      hint: out.hint,
    }
    const text = JSON.stringify(verdict, null, 2)
    return { text, confirmed: out.confirmed, diagnostics: false, exitCode: 0 }
  }
  const recipe = cards.firstMiss(req.oracle, req.mode, out)
  if (req.dryRun && out.failedStage === PROVE_DRY_RUN_STAGE) {
    const ready = out.reasonCode === DRY_RUN_READY
    const view = {
      dryRun: true,
      ready,
      oracle: out.oracle || req.oracle,
      reasonCode: out.reasonCode,
      checklist: out.hint?.split('\n'),
      expectedRoles: out.expectedRoles,
      recipe,
    }
    const text = JSON.stringify(view, null, 2)
    return { text, confirmed: false, diagnostics: false, exitCode: ready ? 0 : 2, recipe }
  }
  const receiptless = out.confirmed && !out.receiptId
  const rejection = {
    confirmed: false,
    oracle: out.oracle || req.oracle,
    round: out.round,
    failedStage: receiptless ? 'host_receipt' : out.failedStage,
    reasonCode: receiptless ? 'confirmed_without_receipt' : out.reasonCode,
    errorClass: out.errorClass,
    recipe,
    trace: out.trace,
    roundDiff: out.roundDiff,
    expectedRoles: out.expectedRoles,
    literalIdLint: out.literalIdLint,
    console: out.console,
    errorLine: out.errorLine,
    errorSource: out.errorSource,
    hint: out.hint,
  }
  const diagnostics = REJECTION_DIAGNOSTIC_FIELDS.some(k => out[k] !== undefined)
  const text = JSON.stringify(rejection, null, 2)
  return { text, confirmed: false, diagnostics, exitCode: out.preflightRefused ? 2 : 1, recipe }
}

/** The prove host's `dryRun` outcome ready / gaps reason codes (`CodingProveHost.dryRunProofScript`). */
const DRY_RUN_READY = 'dry_run_ready'
const DRY_RUN_GAPS = 'dry_run_contract_gaps'

// ---------------------------------------------------------------------------------------------------------------
// Zero-LLM help + recipes, rendered straight from `ORACLE_SPEC_REGISTRY` (no host call, no round, no request).
// ---------------------------------------------------------------------------------------------------------------

const V8_FAMILY_SPECS = ORACLE_SPEC_REGISTRY.filter(
  (s): s is V8FamilyOracleSpec => s.kind === 'v8_family',
)

/**
 * `kovo-run --oracle <id> [--mode <m>] --help`: the oracle's registry contract + recipe per mode (only mode `m` when
 * scoped; the caller has validated it); `null` = unknown oracle.
 */
export function renderOracleHelp(name: string, scopeMode: string | null = null): string | null {
  const route = resolveOracleRoute(name)
  if (route !== null) {
    const { spec } = route
    const modes = scopeMode === null ? spec.modes : oracleModeContractsOf(name, scopeMode)
    const flags = [
      `settlement ${spec.settlement}`,
      ...(spec.defaultMode !== undefined ? [`default mode ${spec.defaultMode}`] : []),
      'exclusive per-origin quiesce lease',
    ]
    const aliasText = spec.aliases.length > 0 ? ` (aliases: ${spec.aliases.join(', ')})` : ''
    return [
      `oracle ${spec.canonicalName}${aliasText}: ${flags.join(', ')}`,
      spec.summary,
      ...(spec.note !== undefined ? [`note: ${spec.note}`] : []),
      ...modes.flatMap(m => renderModeHelp(spec.canonicalName, m)),
      `check a proof without sending: kovo-run --prove ${spec.canonicalName} --dry-run <<'EOF' ... EOF`,
    ].join('\n')
  }
  const key = name.trim().toLowerCase()
  const v8 = V8_FAMILY_SPECS.find(s => s.canonicalName === key)
  if (v8 === undefined) return null
  return [
    `oracle ${v8.canonicalName}: kernel v8 family (no script-mode role contract)`,
    v8.summary,
    `recipe: kovo-run --prove ${v8.canonicalName} <<'EOF' ... EOF`,
  ].join('\n')
}

/** Where the generated SDK types + recipes are readable inside every workspace (and via the read-only fallback). */
export const KOVO_SDK_DIR = '/kovo-sdk'

/** `kovo-run --help`: usage, then every routable oracle (canonical, aliases, summary) and the kernel v8 families. */
export function renderKovoRunHelp(): string {
  const routes = ORACLE_SPEC_REGISTRY.flatMap(s =>
    s.kind === 'route'
      ? [
          `  ${s.canonicalName}${s.aliases.length > 0 ? ` [${s.aliases.join(', ')}]` : ''}: ${s.summary}`,
        ]
      : [],
  )
  return [
    KOVO_RUN_USAGE,
    'oracles (canonical [aliases]: summary); kovo-run --oracle <oracle> --help prints roles, mints, params + recipe:',
    ...routes,
    `kernel v8 families: ${V8_FAMILY_SPECS.map(s => s.canonicalName).join(', ') || '(none)'}`,
    `sdk: ${KOVO_SDK_DIR}/${KOVO_SDK_DTS_FILE} (exact kovo.* types) and ${KOVO_SDK_DIR}/${KOVO_SDK_RECIPES_FILE}`,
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
  const sdk = `${KOVO_SDK_DIR}/${KOVO_SDK_DTS_FILE}, ${KOVO_SDK_DIR}/${KOVO_SDK_RECIPES_FILE}`
  const e = KOVO_RUN_EXIT
  return (
    `  discover (0 requests): kovo-run --help | kovo-run --oracle <o> --help | kovo-run --prove <o> --dry-run | ${sdk}; ` +
    `exit ${e.ok} confirmed/dry-run ready/help, ${e.rejected} settled rejection, ${e.refused} usage/preflight refusal ` +
    `(0 requests sent), ${e.hostError} retryable host error`
  )
}

/** Help-mode outcome: the rendered help (exit 0) or a help usage error (exit 2). */
export interface KovoRunHelp {
  readonly exitCode: 0 | 2
  readonly text: string
}

const isHelpFlag = (a: string): boolean => a === '--help' || a === '-h'

/** Help-scoping flags: `--oracle` / `--prove` name the oracle, `--mode` narrows its help to one mode. */
const HELP_SCOPE_FLAGS: ReadonlySet<string> = new Set(['--oracle', '--prove', '--mode'])

/**
 * `kovo-run --help` / `kovo-run --oracle <id> [--mode <m>] --help` (`--prove <id>` names the oracle too), answered
 * host-side from the registry before any parse, script or round; `null` when `argv` asks for no help. `--help` takes
 * precedence over every other flag (their values are skipped, never validated); an unknown `--mode` lists the valid
 * modes of the oracle.
 */
export function kovoRunHelpOf(argv: readonly string[]): KovoRunHelp | null {
  if (!argv.some(isHelpFlag)) return null
  const usage = (why: string): KovoRunHelp => ({
    exitCode: 2,
    text: `kovo-run: ${why}\n${KOVO_RUN_HELP_SYNOPSIS}`,
  })
  const scope = new Map<string, string>()
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (isHelpFlag(a) || !a.startsWith('--')) continue
    const eq = a.indexOf('=')
    const name = eq < 0 ? a : a.slice(0, eq)
    const takesValue =
      HELP_SCOPE_FLAGS.has(name) ||
      (isKovoRunFlag(name.slice(2)) &&
        KOVO_RUN_FLAG_SPEC[name.slice(2) as KovoRunFlag].arg !== null)
    const value = !takesValue ? undefined : eq < 0 ? argv[++i] : a.slice(eq + 1)
    if (!HELP_SCOPE_FLAGS.has(name)) continue
    const key = name === '--mode' ? 'mode' : 'oracle'
    if (value === undefined || value.trim() === '' || value.startsWith('--'))
      return usage(`${name} needs ${key === 'mode' ? 'a mode' : 'an oracle name'}`)
    if (scope.has(key)) return usage(`name one ${key} per --help`)
    scope.set(key, value.trim())
  }
  const oracle = scope.get('oracle')
  const mode = scope.get('mode')
  if (oracle === undefined) {
    if (mode !== undefined) return usage('--mode needs --oracle <oracle> to scope --help')
    return { exitCode: 0, text: renderKovoRunHelp() }
  }
  const route = resolveOracleRoute(oracle)
  if (mode !== undefined && route !== null && oracleModeContractsOf(oracle, mode).length === 0) {
    const valid = explicitModesOf(oracle).join('|')
    return usage(`unknown mode '${mode}' for ${route.canonical}; valid modes: ${valid}`)
  }
  const text = renderOracleHelp(oracle, route === null ? null : (mode ?? null))
  if (text === null) return usage(`unknown oracle '${oracle}'; kovo-run --help lists every oracle`)
  return { exitCode: 0, text }
}

/**
 * Session-scoped first-miss tracker: the FIRST rejection of an (oracle, mode) that the host diagnosed as a contract
 * miss (missing settlement roles in `expectedRoles`, or a `--dry-run` with contract gaps) carries the one-line
 * registry recipe; later misses of the same contract do not repeat it. Bounded by the registry's mode count.
 */
export class KovoRunRecipeCards {
  private readonly carded = new Set<string>()

  firstMiss(oracle: string, mode: string | undefined, out: ProofScriptOutcome): string | undefined {
    const missed = (out.expectedRoles?.missing.length ?? 0) > 0 || out.reasonCode === DRY_RUN_GAPS
    if (!missed) return undefined
    const route = resolveOracleRoute(oracle)
    const modes = oracleModeContractsOf(oracle, mode)
    if (route === null || modes.length === 0) return undefined
    const required = out.expectedRoles?.required.join(' ')
    const m = modes.find(x => x.requiredRoles.join(' ') === required) ?? modes[0]!
    const key = `${route.canonical} ${m.mode}`
    if (this.carded.has(key)) return undefined
    this.carded.add(key)
    return renderOracleRecipe(route.canonical, m)
  }
}

/** File names of the generated SDK docs under `KOVO_SDK_DIR`. */
export const KOVO_SDK_DTS_FILE = 'kovo.d.ts'
export const KOVO_SDK_RECIPES_FILE = 'recipes.md'

/** `recipes.md`: the `kovo-run --help` catalog plus every oracle's `--oracle <id> --help` contract. */
export function renderKovoSdkRecipes(): string {
  const oracles = ORACLE_SPEC_REGISTRY.map(s => renderOracleHelp(s.canonicalName)!)
  return [
    '# kovo-run oracle recipes (generated from ORACLE_SPEC_REGISTRY)',
    '',
    '```text',
    renderKovoRunHelp(),
    '```',
    ...oracles.flatMap(text => ['', '```text', text, '```']),
    '',
  ].join('\n')
}

/**
 * The ONE table of generated SDK docs: written into the run-shared plane's `kovo-sdk/` (mounted read-only at
 * `/kovo-sdk`) by the workspace, and served by the read-only fallback when no workspace container exists.
 */
export const KOVO_SDK_DOCS: Readonly<Record<string, () => string>> = Object.freeze({
  [KOVO_SDK_DTS_FILE]: renderKovoSdkDts,
  [KOVO_SDK_RECIPES_FILE]: renderKovoSdkRecipes,
})
