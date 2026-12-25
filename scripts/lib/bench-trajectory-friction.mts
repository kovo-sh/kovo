/**
 * `sdkFriction` summary of `scripts/bench-trajectory-digest.mts` (`$0`, deterministic): where the agent's SDK / host
 * builtin usage rubbed, aggregated from durable-transcript tool results into counts + reason classes + sample turn
 * ids. Never a raw body, script, path, header or value: every reason is built from sanitized code-shaped tokens.
 *
 *   - `builtinRefused`: the host parser's `exit=2` usage errors (`parseCodingSwarmCommand` `kind: 'error'`: a malformed
 *     builtin heredoc / quote, heredoc + `stdin`), keyed by the builtin head and the command's shell shape (operators
 *     outside quotes / heredoc bodies) when it has one, else the parser message stem (`unbalanced_quotes`, ...);
 *   - `scriptError`: proof / explore `script_error` results keyed by the JS exception (`Name:message_slug`);
 *   - `sandboxApiMisuse` / `invalidArgs`: `sandbox_api_misuse` keyed by the `kovo.*` API + `kovo-run` command shape;
 *     `invalid_args`, `kovo-run` usage errors and the `bash` tool's `invalid_args` keyed by command shape;
 *   - `proveResult`: `--prove` results the digest could not read as a verdict (`prove_result_unparsed`, filtered,
 *     refused, host error, missing; a staged `exchanges/p<N>.json` outside the v1 shape is `prove_result_unparsed`
 *     too), `--dry-run` outcomes (`dry_run_ready` vs `dry_run_contract_gaps`) and the guard rule a rejection's host
 *     hint names (`<reasonCode> auto_guard_anchor_unresolved=<reason>`, `guard_anchor_fallthrough`) and the
 *     missing-premise veto facts. A rejection's witness / cause / citation facts are never scraped from hint prose:
 *     they live on `p<N>.json` and reach the digest as `proveTransitions` (`bench-trajectory-prove-runs.mts`);
 *   - `transport`: the host's closed broker refusal codes (`SEAM_BROKER_REFUSAL_CODES`) with the refusal's sub-code
 *     (`BROKER_DENIED:<reasonCode>`, `:no_reason_code` when the refusal carried none) and `http_<status>` of every
 *     4xx / 5xx exchange row the host rendered (explore table rows, `--prove` trace rows).
 * The digest adds `failedRuns` (the `v9.option7.failed` stop reason per run) to the overview aggregate.
 */
import { SEAM_BROKER_REFUSAL_CODES } from '../../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  CODING_SWARM_HOST_BUILTINS,
  type ParsedCodingSwarmCommand,
} from '../../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { ProveSandboxApiMisuseError } from '../../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  KOVO_RUN_USAGE_RE,
  type KovoRunCallClass,
  type KovoRunResult,
  stripPipefailNote,
} from './bench-trajectory-classify.mts'
import type { ProveRunsRead } from './bench-trajectory-prove-runs.mts'

type Row = Record<string, unknown>
type Code = (v: unknown) => string | null

/** Sample turn ids kept per reason class (a digest-readability bound; `count` is always the full tally). */
export const FRICTION_SAMPLE_TURNS = 3

export interface FrictionClass {
  readonly reason: string
  readonly count: number
  readonly sampleTurns: readonly string[]
}
export interface FrictionBucket {
  readonly total: number
  readonly byReason: readonly FrictionClass[]
}
export const FRICTION_BUCKETS = [
  'builtinRefused',
  'scriptError',
  'sandboxApiMisuse',
  'invalidArgs',
  'proveResult',
  'transport',
] as const
export type FrictionBucketKey = (typeof FRICTION_BUCKETS)[number]
export type SdkFrictionSummary = Readonly<Record<FrictionBucketKey, FrictionBucket>>

// ---------------------------------------------------------------------------------------------
// Tally
// ---------------------------------------------------------------------------------------------

type MutableBucket = Map<string, { count: number; sampleTurns: string[] }>

function bump(b: MutableBucket, reason: string, turnId: string, by = 1): void {
  const cell = b.get(reason) ?? { count: 0, sampleTurns: [] }
  cell.count += by
  if (cell.sampleTurns.length < FRICTION_SAMPLE_TURNS && !cell.sampleTurns.includes(turnId))
    cell.sampleTurns.push(turnId)
  b.set(reason, cell)
}

function freeze(b: MutableBucket): FrictionBucket {
  const byReason = [...b.entries()]
    .map(([reason, v]) => ({ reason, count: v.count, sampleTurns: [...v.sampleTurns] }))
    .sort((x, y) => y.count - x.count || (x.reason < y.reason ? -1 : 1))
  return { total: byReason.reduce((n, r) => n + r.count, 0), byReason }
}

const emptyBuckets = (): Record<FrictionBucketKey, MutableBucket> =>
  Object.fromEntries(FRICTION_BUCKETS.map(k => [k, new Map()])) as Record<
    FrictionBucketKey,
    MutableBucket
  >

/** Merge per-run summaries; sample turn ids are prefixed with the run (`<runDir>@<actor>#<turn>`). */
export function mergeSdkFriction(
  runs: readonly { readonly runDir: string; readonly sdkFriction: SdkFrictionSummary | null }[],
): SdkFrictionSummary {
  const out = emptyBuckets()
  for (const r of runs)
    if (r.sdkFriction)
      for (const k of FRICTION_BUCKETS)
        for (const c of r.sdkFriction[k].byReason) {
          const cell = out[k].get(c.reason) ?? { count: 0, sampleTurns: [] }
          cell.count += c.count
          for (const t of c.sampleTurns)
            if (cell.sampleTurns.length < FRICTION_SAMPLE_TURNS)
              cell.sampleTurns.push(`${r.runDir}@${t}`)
          out[k].set(c.reason, cell)
        }
  return Object.fromEntries(FRICTION_BUCKETS.map(k => [k, freeze(out[k])])) as SdkFrictionSummary
}

/** One bucket of `{reason: count}` with sample ids (the overview's `failedRuns` stop-reason tally). */
export function bucketOf(entries: readonly { reason: string; sample: string }[]): FrictionBucket {
  const b: MutableBucket = new Map()
  for (const e of entries) bump(b, e.reason, e.sample)
  return freeze(b)
}

// ---------------------------------------------------------------------------------------------
// Reason classes (code-shaped tokens only)
// ---------------------------------------------------------------------------------------------

const IDENT_RE = /^[A-Za-z_$][\w$]*$/
const WORD_RE = /[A-Za-z0-9_]+/g
/** Words of a reason slug (keeps reasons short and code-shaped). */
const SLUG_WORDS = 8
/** The digest's `sanitizeCode` ceiling (`scripts/lib/sqlite-funnel-reader.mjs` `CODE_RE`): longer reasons redact. */
const REASON_CODE_CHARS = 64
/** `kovo.<member>[(...)]: ` throw-site prefix of an SDK exception message (`kovo.adopt: <problem>`). */
const SDK_THROW_SITE_RE = /^(kovo(?:\.[A-Za-z_][\w]*)+)(?:\([^)]*\))?: /
/** Run-specific words (exchange ids, minted handles): any digit-bearing word but a short number or an `Nxx` class. */
const isVolatileWord = (w: string): boolean => /\d/.test(w) && !/^(?:\d{1,4}|\dxx)$/i.test(w)

const slugOf = (text: string): string => (text.match(WORD_RE) ?? []).slice(0, SLUG_WORDS).join('_')

/** Leading stable words of `text` joined by `_`, whole words only, within `budget` chars (never cut mid-word). */
function slugWithin(text: string, budget: number): string {
  let out = ''
  let words = 0
  for (const w of text.match(WORD_RE) ?? []) {
    if (words === SLUG_WORDS) break
    if (isVolatileWord(w)) continue
    const next = out ? `${out}_${w}` : w
    if (next.length > budget) break
    out = next
    words++
  }
  return out
}

/**
 * `Name:message_slug` of a JS exception line (the host's `hint` / explore `error:` rendering). An SDK throw site
 * (`kovo.adopt: ...`) keys as `Name:kovo.adopt:problem_slug`, so the discriminating problem text after the site (not
 * the class name + site prefix + exchange id) fills the reason budget.
 */
function exceptionOf(text: string, code: Code): string {
  const exception = text.replace(/^adopt_unusable_response: /, '')
  const at = exception.indexOf(': ')
  const name = at > 0 ? exception.slice(0, at) : ''
  if (!IDENT_RE.test(name)) return 'unknown_exception'
  const message = exception.slice(at + 2).replace(/ \((?:at script )?line \d+\)[\s\S]*$/, '')
  const site = SDK_THROW_SITE_RE.exec(message)
  const head = site ? `${name}:${site[1]}` : name
  const slug = slugWithin(
    site ? message.slice(site[0].length) : message,
    REASON_CODE_CHARS - head.length - 1,
  )
  return code(slug ? `${head}:${slug}` : head) ?? 'unknown_exception'
}

/** The `kovo.*` SDK member a `sandbox_api_misuse` message names first (`kovo.mint("x"): ...` => `kovo.mint`). */
function sdkApiOf(text: string, code: Code): string {
  const m = /^(kovo(?:\.[A-Za-z_$][\w$]*)+)/.exec(text.replace(/^\w+Error: /, ''))
  return (m && code(m[1])) ?? 'unknown_api'
}

/** `kovo-run` command shape: flag names in order (values dropped), `<arg>` positionals and heredoc. */
function commandShapeOf(parsed: ParsedCodingSwarmCommand, code: Code): string {
  if (parsed.kind === 'relay')
    return `relay: ${parsed.steps.map(s => code(s.builtin) ?? 'redacted').join(' ')}`
  if (parsed.kind !== 'builtin') return parsed.kind
  const words = [code(parsed.builtin) ?? 'redacted']
  let expectValue = false
  for (const a of parsed.argv) {
    if (a.startsWith('--')) {
      words.push(code(a.split('=')[0]) ?? 'redacted')
      expectValue = !a.includes('=')
    } else {
      if (!expectValue) words.push('<arg>')
      expectValue = false
    }
  }
  if (parsed.stdin !== undefined) words.push('<<EOF')
  return words.join(' ')
}

/**
 * Shell operators of `command` outside quotes and heredoc bodies (sorted, de-duplicated) plus its first word: the
 * shape a parser refusal is grouped by. Operators are fixed tokens; words are only reported via `code`.
 */
export function shellShapeOf(command: string): { head: string | null; ops: readonly string[] } {
  const ops = new Set<string>()
  const words: string[] = []
  let word = ''
  let quote: '"' | "'" | null = null
  const heredocs: string[] = []
  const flush = (): void => {
    if (word) words.push(word)
    word = ''
  }
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!
    if (quote) {
      if (ch === quote) quote = null
      else word += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '\n') {
      flush()
      if (heredocs.length > 0) {
        // Skip heredoc bodies up to each delimiter line.
        let at = i + 1
        for (const delim of heredocs.splice(0)) {
          const re = new RegExp(`^\\t*${delim.replace(/[^\w]/g, '\\$&')}$`, 'm')
          const m = re.exec(command.slice(at))
          at = m ? at + m.index + m[0].length : command.length
        }
        i = at - 1
      } else ops.add('newline')
      continue
    }
    const two = command.slice(i, i + 2)
    if (two === '<<') {
      flush()
      const m = /^<<-?\s*['"]?([\w.-]+)['"]?/.exec(command.slice(i))
      if (m) {
        heredocs.push(m[1]!)
        i += m[0].length - 1
        continue
      }
    }
    const op =
      ['2>&1', '2>', '&&', '||', '>>', '$('].find(o => command.startsWith(o, i)) ??
      (';|&<>`()'.includes(ch) ? ch : null)
    if (op && !(op === '2>' && word)) {
      flush()
      ops.add(op)
      i += op.length - 1
      continue
    }
    if (ch === ' ' || ch === '\t') flush()
    else word += ch
  }
  flush()
  const head = words.find(w => CODING_SWARM_HOST_BUILTINS.has(w)) ?? words[0] ?? null
  return { head, ops: [...ops].sort() }
}

function refusalReason(command: string, message: string, code: Code): string {
  const { head, ops } = shellShapeOf(command)
  const h = code(head) ?? 'none'
  if (ops.length > 0) return `${h} ops:${ops.join(' ')}`
  return `${h} parser:${code(slugOf(message.replace(/^bash: /, '').split(/[:(;.,]/)[0]!)) ?? 'redacted'}`
}

// ---------------------------------------------------------------------------------------------
// Result readers (host-rendered result framing)
// ---------------------------------------------------------------------------------------------

/** Explore error line (`renderExploreRun`): `error: <Name>: <message> (line N) [<errorClass>/<reasonCode>]`. */
const EXPLORE_ERROR_RE = /^error: (.+?) \[([\w-]*)(?:\/([\w-]*))?\]$/m
/** A rendered exchange row: explore table `#1 <persona> <METHOD> <path> -> 422 (12 B)`, prove trace `-> 422 json`. */
const EXCHANGE_STATUS_RE = /^\s*"?#\d+ [^\n]*? -> (\d{3})\b/gm
const BASH_INVALID_ARGS = 'bash: invalid_args:'
const PROVE_RESULT_UNPARSED = 'prove_result_unparsed'
const UNREAD_PROVE_CODES: ReadonlySet<unknown> = new Set([
  PROVE_RESULT_UNPARSED,
  'prove_result_filtered',
  'prove_refused',
  'prove_host_error',
  'prove_result_missing',
  'dry_run_ready',
  'dry_run_contract_gaps',
])
/** A broker refusal as the bridge renders it (`SeamBrokerRefusal`): `<CODE> (<reasonCode>): <origin>`, sub-code optional. */
const BROKER_REFUSAL_RES = SEAM_BROKER_REFUSAL_CODES.map(
  c => [c, new RegExp(`\\b${c}\\b(?: \\(([^()\\s]{1,64})\\))?`, 'g')] as const,
)
/** Sub-code of a broker refusal rendered without one (the refusal itself carried no `reasonCode`). */
const NO_REASON_CODE = 'no_reason_code'
/**
 * Rbac settlement hint suffixes (`prove-rbac-settlement.ts`): the guard rule that fired, plus the missing-premise veto's
 * host facts (`unresolved=<live premise check>`, `denialWitnessCount=<n>`), which name the next move to make.
 */
const GUARD_ANCHOR_NOTE_RE =
  /\b(auto_guard_anchor_unresolved|guard_anchor_fallthrough|unresolved|denialWitnessCount)=([\w.:-]+)/g

/** `<CODE>:<sub-code>` of every broker refusal in a body (distinct: one per body, like every other reason). */
function brokerRefusalReasons(body: string, code: Code): ReadonlySet<string> {
  const out = new Set<string>()
  for (const [refusal, re] of BROKER_REFUSAL_RES)
    for (const m of body.matchAll(re))
      out.add(`${refusal}:${m[1] === undefined ? NO_REASON_CODE : (code(m[1]) ?? 'redacted')}`)
  return out
}

/** `[<reasonCode> ]<note>=<reason>` of every guard-anchor hint suffix in a body (the reject code when one is known). */
function guardAnchorReasons(body: string, reasonCode: unknown, code: Code): ReadonlySet<string> {
  const prefix =
    reasonCode === null || reasonCode === undefined ? '' : `${code(reasonCode) ?? 'redacted'} `
  const out = new Set<string>()
  for (const m of body.matchAll(GUARD_ANCHOR_NOTE_RE))
    out.add(`${prefix}${m[1]}=${code(m[2]) ?? 'redacted'}`)
  return out
}

function parseObject(raw: string): Row | null {
  try {
    const v: unknown = JSON.parse(raw)
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Row) : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

export interface FrictionCall {
  readonly turnId: string
  readonly command: string
  readonly parsed: ParsedCodingSwarmCommand
  /** `kovo-run` classification (`null` for any other command). */
  readonly kovoRun: KovoRunCallClass | null
  readonly result: KovoRunResult | null
}

/** Per-run collector: `observe` every `bash` call of the fold, then `summary()`. */
export function createSdkFrictionCollector(code: Code): {
  observe(call: FrictionCall): void
  observeProveRuns(read: ProveRunsRead): void
  summary(): SdkFrictionSummary
} {
  const b = emptyBuckets()
  /** A `script_error` exception: the host's own sandbox misuse class still lands in `sandboxApiMisuse`. */
  const scriptError = (text: string, shape: () => string, turnId: string): void => {
    if (text.startsWith(`${ProveSandboxApiMisuseError.name}: `))
      bump(b.sandboxApiMisuse, `${sdkApiOf(text, code)} @ ${shape()}`, turnId)
    else bump(b.scriptError, exceptionOf(text, code), turnId)
  }
  const observe = (c: FrictionCall): void => {
    if (c.parsed.kind === 'error') {
      bump(b.builtinRefused, refusalReason(c.command, c.parsed.message, code), c.turnId)
      return
    }
    if (c.kovoRun?.kind === 'prove' && UNREAD_PROVE_CODES.has(c.kovoRun.reasonCode))
      bump(b.proveResult, String(c.kovoRun.reasonCode), c.turnId)
    if (c.result === null) return
    const body = stripPipefailNote(c.result.body).trim()
    if (body.startsWith(BASH_INVALID_ARGS)) bump(b.invalidArgs, 'bash invalid_args', c.turnId)
    const shape = (): string => commandShapeOf(c.parsed, code)
    const json = body.startsWith('{') ? parseObject(body) : null
    if (json) {
      const hint = typeof json.hint === 'string' ? json.hint : ''
      if (typeof json.usageError === 'string') bump(b.invalidArgs, shape(), c.turnId)
      else if (json.reasonCode === 'sandbox_api_misuse')
        bump(b.sandboxApiMisuse, `${sdkApiOf(hint, code)} @ ${shape()}`, c.turnId)
      else if (json.reasonCode === 'invalid_args') bump(b.invalidArgs, shape(), c.turnId)
      else if (json.errorClass === 'script_error') scriptError(hint, shape, c.turnId)
    } else if (
      (c.kovoRun?.kind === 'explore' || c.kovoRun?.kind === 'prove') &&
      KOVO_RUN_USAGE_RE.test(body)
    ) {
      bump(b.invalidArgs, shape(), c.turnId)
    } else {
      const e = EXPLORE_ERROR_RE.exec(body)
      if (e) {
        const [, text, errorClass, reasonCode] = e
        if (reasonCode === 'sandbox_api_misuse')
          bump(b.sandboxApiMisuse, `${sdkApiOf(text!, code)} @ ${shape()}`, c.turnId)
        else if (reasonCode === 'invalid_args') bump(b.invalidArgs, shape(), c.turnId)
        else if (errorClass === 'script_error') scriptError(text!, shape, c.turnId)
      }
    }
    const rejectCode = json
      ? json.reasonCode
      : c.kovoRun?.kind === 'prove'
        ? c.kovoRun.reasonCode
        : null
    for (const reason of guardAnchorReasons(body, rejectCode, code))
      bump(b.proveResult, reason, c.turnId)
    for (const reason of brokerRefusalReasons(body, code)) bump(b.transport, reason, c.turnId)
    for (const m of body.matchAll(EXCHANGE_STATUS_RE))
      if (Number(m[1]) >= 400) bump(b.transport, `http_${m[1]}`, c.turnId)
  }
  /** A staged `p<N>.json` outside the v1 shape is an unread prove result (its sample is `<worker>/p<N>`). */
  const observeProveRuns = (read: ProveRunsRead): void => {
    if (read.status === 'missing') return
    for (const f of read.files)
      if (f.kind === 'unparsed')
        bump(b.proveResult, PROVE_RESULT_UNPARSED, `${code(f.actor) ?? 'unknown'}/${f.id}`)
  }
  return {
    observe,
    observeProveRuns,
    summary: () =>
      Object.fromEntries(FRICTION_BUCKETS.map(k => [k, freeze(b[k])])) as SdkFrictionSummary,
  }
}

// ---------------------------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------------------------

const classLine = (c: FrictionClass): string =>
  `${c.reason}: ${c.count}${c.sampleTurns.length ? ` [${c.sampleTurns.join(', ')}]` : ''}`

/** `### SDK friction` lines: one bullet per non-empty bucket, its reasons ordered by count. */
export function renderSdkFriction(
  s: SdkFrictionSummary | null,
  extra: Readonly<Record<string, FrictionBucket>> = {},
): string[] {
  if (!s) return ['### SDK friction', '', '- unknown (no readable transcript)', '']
  const buckets: [string, FrictionBucket][] = [
    ...FRICTION_BUCKETS.map(k => [k, s[k]] as [string, FrictionBucket]),
    ...Object.entries(extra),
  ]
  const lines = buckets
    .filter(([, v]) => v.total > 0)
    .map(([k, v]) => `- ${k} (${v.total}): ${v.byReason.map(classLine).join('; ')}`)
  return ['### SDK friction', '', ...(lines.length ? lines : ['- none']), '']
}
