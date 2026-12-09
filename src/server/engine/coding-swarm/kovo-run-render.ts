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
 *     errorLine / errorSource, hint) — never raw headers or nested receipt dumps.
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

/** Parsed `kovo-run` arguments. `prove` absent = explore mode (no other flag is accepted there). */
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
] as const
type KovoRunFlag = (typeof KOVO_RUN_FLAGS)[number]
const ARG_KEY: Readonly<Record<KovoRunFlag, keyof KovoRunArgs>> = {
  prove: 'prove',
  mode: 'mode',
  from: 'from',
  op: 'op',
  path: 'path',
  hypothesis: 'hypothesis',
  'guard-anchor': 'guardAnchor',
  'guard-scope': 'guardScope',
}

/**
 * The ONE source of `kovo-run` flag documentation: every flag the parser accepts (`KOVO_RUN_FLAGS`) must have an entry
 * (compile-time exhaustive), and every usage / schema / tombstone text is rendered from it. Every flag takes a value.
 */
export const KOVO_RUN_FLAG_SPEC: Readonly<Record<KovoRunFlag, { arg: string; help: string }>> = {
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
}

/**
 * What follows `kovo-run --prove` (`<oracle> [--mode <mode>] ...`), every optional flag included. Callers keep the
 * literal `kovo-run --prove` text so `check-seam-reachability.ts` statically sees the documented verdict mode.
 */
export function renderKovoRunProveArgs(): string {
  const optional = KOVO_RUN_FLAGS.filter(f => f !== 'prove').map(
    f => `[--${f} ${KOVO_RUN_FLAG_SPEC[f].arg}]`,
  )
  return [KOVO_RUN_FLAG_SPEC.prove.arg, ...optional].join(' ')
}

/** Full `kovo-run` usage (synopsis + one help line per flag), generated from `KOVO_RUN_FLAG_SPEC`. */
export function renderKovoRunUsage(): string {
  return [
    `usage: kovo-run <<'EOF' (explore script) | kovo-run --prove ${renderKovoRunProveArgs()} [<<'EOF' proof script]`,
    ...KOVO_RUN_FLAGS.map(
      f => `  --${f} ${KOVO_RUN_FLAG_SPEC[f].arg}: ${KOVO_RUN_FLAG_SPEC[f].help}`,
    ),
  ].join('\n')
}

const KOVO_RUN_USAGE = renderKovoRunUsage()
const isKovoRunFlag = (name: string): name is KovoRunFlag =>
  (KOVO_RUN_FLAGS as readonly string[]).includes(name)

/** Strict `--flag value` / `--flag=value` grammar; unknown flags, positionals and repeats fail closed (a string). */
export function parseKovoRunArgv(argv: readonly string[]): KovoRunArgs | string {
  const out: Partial<Record<KovoRunFlag, string>> = {}
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (!a.startsWith('--')) return `kovo-run: unexpected argument '${a}'\n${KOVO_RUN_USAGE}`
    const eq = a.indexOf('=')
    const name = eq < 0 ? a.slice(2) : a.slice(2, eq)
    if (!isKovoRunFlag(name)) return `kovo-run: unknown flag '--${name}'\n${KOVO_RUN_USAGE}`
    const value = eq < 0 ? argv[++i] : a.slice(eq + 1)
    if (value === undefined || value.trim() === '') {
      return `kovo-run: --${name} needs a value\n${KOVO_RUN_USAGE}`
    }
    if (out[name] !== undefined) return `kovo-run: --${name} given twice\n${KOVO_RUN_USAGE}`
    out[name] = value
  }
  if (out.prove === undefined) {
    const stray = Object.keys(out)
    if (stray.length > 0) {
      return `kovo-run: --${stray[0]} is only valid with --prove <oracle>\n${KOVO_RUN_USAGE}`
    }
  }
  const args: Partial<Record<keyof KovoRunArgs, string>> = {}
  for (const f of KOVO_RUN_FLAGS) if (out[f] !== undefined) args[ARG_KEY[f]] = out[f]
  return args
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

/** Slim confirmed verdict, or the host's structured rejection diagnostics (no receipt / header dumps). */
export function renderProveRun(
  req: { readonly oracle: string; readonly mode?: string; readonly target?: string },
  out: ProofScriptOutcome,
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
    return { text: JSON.stringify(verdict, null, 2), confirmed: out.confirmed, diagnostics: false }
  }
  const receiptless = out.confirmed && !out.receiptId
  const rejection = {
    confirmed: false,
    oracle: out.oracle || req.oracle,
    round: out.round,
    failedStage: receiptless ? 'host_receipt' : out.failedStage,
    reasonCode: receiptless ? 'confirmed_without_receipt' : out.reasonCode,
    errorClass: out.errorClass,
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
  return { text: JSON.stringify(rejection, null, 2), confirmed: false, diagnostics }
}
