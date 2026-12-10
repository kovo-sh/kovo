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
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
  ProofScriptGuardAnchor,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { renderKovoSdkDts } from '../../verify/coding-prove/kovo-sdk-dts.ts'
import {
  ORACLE_SPEC_REGISTRY,
  type OracleModeSpec,
  type V8FamilyOracleSpec,
} from '../../verify/coding-prove/oracle-spec-registry.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { oracleModeContractsOf } from '../../verify/coding-prove/prove-preflight-linter.ts'

/** Parsed `kovo-run` arguments. `prove` absent = explore mode (only `--args` is accepted there). */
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
  /** `--json` (explore only): the round as one JSON document instead of the `[r<N>]` table. */
  readonly json: boolean
}

const KOVO_RUN_FLAGS = [
  'prove',
  'mode',
  'from',
  'op',
  'path',
  'hypothesis',
  'guard-anchor',
  'guard-scope',
  'args',
  'dry-run',
  'json',
] as const
type KovoRunFlag = (typeof KOVO_RUN_FLAGS)[number]
/** Flags that take a string value (`args` / `dry-run` / `json` are parsed into their own typed fields). */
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
/** Flags explore mode (no `--prove`) accepts. */
const EXPLORE_FLAGS: ReadonlySet<KovoRunFlag> = new Set(['args', 'json'])
/** Flags only explore mode accepts (a prove verdict is already JSON). */
const EXPLORE_ONLY_FLAGS: ReadonlySet<KovoRunFlag> = new Set(['json'])

/**
 * The ONE source of `kovo-run` flag documentation: every flag the parser accepts (`KOVO_RUN_FLAGS`) must have an entry
 * (compile-time exhaustive), and every usage / schema / tombstone text is rendered from it. `arg: null` = a switch.
 */
export const KOVO_RUN_FLAG_SPEC: Readonly<
  Record<KovoRunFlag, { arg: string | null; help: string }>
> = {
  prove: { arg: '<oracle>', help: 'prove mode: settle the script with this oracle via the kernel' },
  mode: { arg: '<mode>', help: 'oracle mode' },
  from: { arg: 'r<N>', help: 'replay explore script r<N> as the proof script' },
  op: { arg: '<opId>', help: 'operation id the proof targets' },
  path: { arg: '<targetPath>', help: 'target path the proof targets' },
  hypothesis: { arg: '<text>', help: 'claimed impact recorded with the verdict' },
  'guard-anchor': {
    arg: '<relPath:line>',
    help: 'intra_tenant_rbac: source role guard (decorator / middleware / role check) the host AST-verifies',
  },
  'guard-scope': {
    arg: '<target|sibling>',
    help: 'the anchored guard protects the probed route (target) or a non-self sibling resource router (sibling)',
  },
  args: {
    arg: "'<json>'",
    help: 'one JSON object read in the script as kovo.args.<key> (oracle params; explore too)',
  },
  'dry-run': {
    arg: null,
    help: 'preflight + oracle contract checklist only: no round runs, no request is sent',
  },
  json: { arg: null, help: 'explore only: print the round as one JSON document (pipe to jq)' },
}

const flagUsage = (f: KovoRunFlag): string => {
  const { arg } = KOVO_RUN_FLAG_SPEC[f]
  return arg === null ? `--${f}` : `--${f} ${arg}`
}

/**
 * What follows `kovo-run --prove` (`<oracle> [--mode <mode>] ...`), every optional flag included. Callers keep the
 * literal `kovo-run --prove` text so `check-seam-reachability.ts` statically sees the documented verdict mode.
 */
export function renderKovoRunProveArgs(): string {
  const optional = KOVO_RUN_FLAGS.filter(f => f !== 'prove' && !EXPLORE_ONLY_FLAGS.has(f)).map(
    f => `[${flagUsage(f)}]`,
  )
  return [KOVO_RUN_FLAG_SPEC.prove.arg, ...optional].join(' ')
}

/** Explore-mode (no `--prove`) optional flags (`[--args '<json>'] [--json]`), rendered from `KOVO_RUN_FLAG_SPEC`. */
export function renderKovoRunExploreArgs(): string {
  return KOVO_RUN_FLAGS.filter(f => EXPLORE_FLAGS.has(f))
    .map(f => `[${flagUsage(f)}]`)
    .join(' ')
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
  'kovo-run --help (flags + oracle catalog) | kovo-run --oracle <oracle> --help (contract + recipe)'
const KOVO_RUN_USAGE = renderKovoRunUsage()
const isKovoRunFlag = (name: string): name is KovoRunFlag =>
  (KOVO_RUN_FLAGS as readonly string[]).includes(name)

/** `--args` text as one plain JSON object, or a usage error. */
function parseArgsJson(text: string): Readonly<Record<string, unknown>> | string {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch (err) {
    return `kovo-run: --args is not valid JSON (${err instanceof Error ? err.message : String(err)})`
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    const got = Array.isArray(value) ? 'an array' : value === null ? 'null' : typeof value
    return `kovo-run: --args must be one JSON object like '{"key":"value"}' (got ${got})`
  }
  return Object.freeze(value as Record<string, unknown>)
}

/** Strict `--flag value` / `--flag=value` grammar; unknown flags, positionals and repeats fail closed (a string). */
export function parseKovoRunArgv(argv: readonly string[]): KovoRunArgs | string {
  const out: Partial<Record<KovoRunFlag, string>> = {}
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (!a.startsWith('--')) return `kovo-run: unexpected argument '${a}'\n${KOVO_RUN_USAGE}`
    const eq = a.indexOf('=')
    const name = eq < 0 ? a.slice(2) : a.slice(2, eq)
    if (!isKovoRunFlag(name)) return `kovo-run: unknown flag '--${name}'\n${KOVO_RUN_USAGE}`
    if (out[name] !== undefined) return `kovo-run: --${name} given twice\n${KOVO_RUN_USAGE}`
    if (KOVO_RUN_FLAG_SPEC[name].arg === null) {
      if (eq >= 0) return `kovo-run: --${name} takes no value\n${KOVO_RUN_USAGE}`
      out[name] = ''
      continue
    }
    const value = eq < 0 ? argv[++i] : a.slice(eq + 1)
    if (value === undefined || value.trim() === '') {
      return `kovo-run: --${name} needs a value\n${KOVO_RUN_USAGE}`
    }
    out[name] = value
  }
  if (out.prove === undefined) {
    const stray = (Object.keys(out) as KovoRunFlag[]).filter(f => !EXPLORE_FLAGS.has(f))
    if (stray.length > 0) {
      return `kovo-run: --${stray[0]} is only valid with --prove <oracle>\n${KOVO_RUN_USAGE}`
    }
  } else {
    const stray = (Object.keys(out) as KovoRunFlag[]).filter(f => EXPLORE_ONLY_FLAGS.has(f))
    if (stray.length > 0) {
      return `kovo-run: --${stray[0]} is only valid for explore runs (a prove verdict is already JSON)\n${KOVO_RUN_USAGE}`
    }
  }
  const parsedArgs = out.args === undefined ? undefined : parseArgsJson(out.args)
  if (typeof parsedArgs === 'string') return `${parsedArgs}\n${KOVO_RUN_USAGE}`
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
 * The `--prove` script source: the heredoc / stdin script, or the remembered explore script `--from r<N>` names; a
 * usage error (with the counter the caller records) when both, neither, or an unknown / evicted id is given.
 */
export function proveScriptSourceOf(
  args: KovoRunArgs,
  script: string | undefined,
  exploreScripts: ReadonlyMap<string, string>,
): { readonly script: string } | { readonly usage: string; readonly counter: string } {
  if (args.from === undefined) {
    if (script !== undefined) return { script }
    const usage = "kovo-run --prove: provide the proof script (<<'EOF' or stdin) or --from r<N>"
    return { usage, counter: 'tool.invalid_args' }
  }
  if (script !== undefined) {
    const usage = 'kovo-run: pass either --from r<N> or a script, not both'
    return { usage, counter: 'tool.invalid_args' }
  }
  const remembered = exploreScripts.get(args.from)
  if (remembered !== undefined) return { script: remembered }
  const known = [...exploreScripts.keys()].join(' ') || 'none'
  return {
    usage: `kovo-run: unknown or evicted explore script '${args.from}' (available: ${known}); resubmit the script`,
    counter: 'kovo_run.from_missing',
  }
}

const GUARD_ANCHOR_RE = /^[^\s:][^\s]*:[1-9]\d*$/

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
      : `kovo-run: --guard-scope is only valid with --guard-anchor <relPath:line>\n${KOVO_RUN_USAGE}`
  }
  if (!GUARD_ANCHOR_RE.test(anchor.trim()))
    return `kovo-run: --guard-anchor must be <relPath:line> (got '${anchor}')\n${KOVO_RUN_USAGE}`
  if (scope !== undefined && scope !== 'target' && scope !== 'sibling')
    return `kovo-run: --guard-scope must be target or sibling (got '${scope}')\n${KOVO_RUN_USAGE}`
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
    }
    const text = JSON.stringify(verdict, null, 2)
    return { text, confirmed: out.confirmed, diagnostics: false, exitCode: 0 }
  }
  const recipe = cards.firstMiss(req.oracle, req.mode, out)
  if (req.dryRun && out.failedStage === DRY_RUN_STAGE) {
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

/** The prove host's `dryRun` outcome stage and its ready / gaps reason codes (`CodingProveHost.dryRunProofScript`). */
const DRY_RUN_STAGE = 'dry_run'
const DRY_RUN_READY = 'dry_run_ready'
const DRY_RUN_GAPS = 'dry_run_contract_gaps'

// ---------------------------------------------------------------------------------------------------------------
// Zero-LLM help + recipes, rendered straight from `ORACLE_SPEC_REGISTRY` (no host call, no round, no request).
// ---------------------------------------------------------------------------------------------------------------

const V8_FAMILY_SPECS = ORACLE_SPEC_REGISTRY.filter(
  (s): s is V8FamilyOracleSpec => s.kind === 'v8_family',
)

/** The one-line recipe of one registry mode contract: flags, mints, role chronology, anon control, params. */
export function renderOracleRecipe(canonical: string, m: OracleModeSpec): string {
  const roles = m.chronologyGroups.map(g => g.join(' ')).join(' > ')
  const optional = m.optionalRoles.length > 0 ? ` ? ${m.optionalRoles.join(' ')}` : ''
  const parts = [
    `kovo-run --prove ${canonical} --mode ${m.mode}`,
    `mint ${m.requiredMints.length > 0 ? m.requiredMints.join(' ') : '(none)'}`,
    `roles ${roles}${optional}`,
    ...(m.requiresAnonControl ? ['+anon denied control'] : []),
    ...(m.requiredParams.length > 0
      ? [
          `--args '${JSON.stringify(Object.fromEntries(m.requiredParams.map(x => [x.name, `<${x.type}>`])))}'`,
        ]
      : []),
  ]
  return parts.join(' | ')
}

const syntaxLine = (m: OracleModeSpec): string | undefined => {
  const { syntax } = m
  if (syntax.kind === 'delimiters')
    return `syntax: delimiters ${syntax.openDelim} ${syntax.closeDelim}`
  if (syntax.kind === 'boolean_style') return `syntax: boolean style ${syntax.booleanStyle}`
  return undefined
}

function renderModeHelp(canonical: string, m: OracleModeSpec): string[] {
  const aliases = Object.entries(m.roleAliases).map(([r, syn]) => `${r} <- ${syn.join(', ')}`)
  const lines = [
    `mode ${m.mode} (${m.dialectId}):`,
    `  recipe: ${renderOracleRecipe(canonical, m)}`,
    ...(aliases.length > 0 ? [`  role synonyms: ${aliases.join('; ')}`] : []),
    ...m.requiredParams.map(x => `  param ${x.name} (${x.type}): ${x.summary}`),
    ...[syntaxLine(m)].flatMap(l => (l ? [`  ${l}`] : [])),
    '  example:',
    ...m.exampleScript.split('\n').map(l => `    ${l}`),
  ]
  return lines
}

/** `kovo-run --oracle <id> --help`: the oracle's full registry contract + recipe per mode; `null` = unknown oracle. */
export function renderOracleHelp(name: string): string | null {
  const route = resolveOracleRoute(name)
  if (route !== null) {
    const { spec } = route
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
      ...spec.modes.flatMap(m => renderModeHelp(spec.canonicalName, m)),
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

/**
 * `kovo-run --help` / `kovo-run --oracle <id> --help` (`--prove <id> --help` is the same oracle help), answered
 * host-side from the registry before any parse, script or round; `null` when `argv` asks for no help.
 */
export function kovoRunHelpOf(argv: readonly string[]): KovoRunHelp | null {
  if (!argv.some(isHelpFlag)) return null
  const usage = (why: string): KovoRunHelp => ({
    exitCode: 2,
    text: `kovo-run: ${why}\n${KOVO_RUN_HELP_SYNOPSIS}`,
  })
  let oracle: string | undefined
  let helps = 0
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (isHelpFlag(a)) {
      helps += 1
      continue
    }
    const eq = a.indexOf('=')
    const name = eq < 0 ? a : a.slice(0, eq)
    if (name !== '--oracle' && name !== '--prove') return usage(`'${a}' is not valid with --help`)
    if (oracle !== undefined) return usage('name one oracle per --help')
    const value = eq < 0 ? argv[++i] : a.slice(eq + 1)
    if (value === undefined || value.trim() === '') return usage(`${name} needs an oracle name`)
    oracle = value.trim()
  }
  if (helps > 1) return usage('--help given twice')
  if (oracle === undefined) return { exitCode: 0, text: renderKovoRunHelp() }
  const text = renderOracleHelp(oracle)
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
