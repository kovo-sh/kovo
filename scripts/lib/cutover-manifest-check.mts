/**
 * cutover-manifest-check.mts — the pre-authored `## Deliverable Check` manifest gate (CUTOVER-CLOSEOUT-GATES c).
 *
 * A worker brief may carry one fenced ```json block under a `## Deliverable Check` heading:
 *
 *   { "must_exist":     [{ "kind": "file", "path": "..." }, { "kind": "export", "file": "...", "name": "..." },
 *                        { "kind": "member", "file": "...", "container": "SandboxUser", "name": "WebSocket" },
 *                        { "kind": "production_caller", "file": "...", "export": "x", "callerGlob": "src/**\/*.ts" },
 *                        { "kind": "member_caller", "file": "...", "container": "Port", "name": "m", "callerGlob": "..." }],
 *     "must_not_exist": [{ "kind": "file", "path": "..." }, { "kind": "member", ... },
 *                        { "kind": "call_signature", "file": "...", "container": "KovoMint" },
 *                        { "kind": "call_pattern", "glob": "src/**\/*.ts", "callee": "kovo.mint" }] }
 *
 * `parseDeliverableCheck` is pure and synchronous (the brief lint calls it at dispatch time); `evaluateDeliverableCheck`
 * reads the repo and checks every rule on the TypeScript AST (comments and string literals never match).
 * `production_caller` (brief manifests only, never DAG `requires`): `file` exports `export` AND >= 1 non-test file
 * matching `callerGlob` (default `src/**\/*.ts`) imports it and references it (scripts/lib/deliverable-production-caller.mts).
 * `member_caller` (brief manifests only): `container` in `file` declares `name` AND >= 1 non-test `callerGlob` file reads
 * the member through an AST property access (`x.name`, `x?.name`, `x['name']`, `{ name } = x`) whose receiver is bound
 * to `container` imported from `file` (unresolvable receivers fail closed).
 * Fail closed: a `member` / `call_signature` rule whose anchor (file + container) is gone, or a `call_pattern` glob that
 * matches zero source files, fails as DELIVERABLE_ANCHOR_MISSING — assert a whole-file deletion with `kind: "file"`.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, globSync, readFileSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { basename, isAbsolute, join, normalize, sep } from 'node:path'
import type ts from 'typescript-v6'
import {
  exportedNames,
  findContainer,
  findProductionCallers,
} from './deliverable-production-caller.mts'
import { exitCommandExecutable, exitCommandOutputReport } from './exit-command-report.mts'
import { liveLlmEvalWhy } from './live-llm-eval-fence.mts'
import { PRE_ENQUEUE_REMOTE_TIMEOUT_MS } from './pre-enqueue-remote-budget.mts'
import { assertNever } from './merge-infra-verdict.mts'

export const DELIVERABLE_CHECK_HEADING = '## Deliverable Check'

export type DeliverableFailureCode =
  | 'DELIVERABLE_SCHEMA_INVALID'
  | 'DELIVERABLE_MISSING'
  | 'DELIVERABLE_NOT_DELETED'
  | 'DELIVERABLE_ANCHOR_MISSING'
  | 'DELIVERABLE_EXIT_COMMAND_FAILED'

export type FileRule = { readonly kind: 'file'; readonly path: string }
export type ExportRule = { readonly kind: 'export'; readonly file: string; readonly name: string }
export type MemberRule = {
  readonly kind: 'member'
  readonly file: string
  readonly container: string
  readonly name: string
}
export type CallSignatureRule = {
  readonly kind: 'call_signature'
  readonly file: string
  readonly container: string
}
export type CallPatternRule = {
  readonly kind: 'call_pattern'
  readonly glob: string
  readonly callee: string
}

/** `callerGlob` is optional in the brief JSON; `parseDeliverableCheck` fills `DEFAULT_PRODUCTION_CALLER_GLOB`. */
export type ProductionCallerRule = {
  readonly kind: 'production_caller'
  readonly file: string
  readonly export: string
  readonly callerGlob: string
}
/** `callerGlob` is optional in the brief JSON (default `DEFAULT_PRODUCTION_CALLER_GLOB`). */
export type MemberCallerRule = {
  readonly kind: 'member_caller'
  readonly file: string
  readonly container: string
  readonly name: string
  readonly callerGlob: string
}
export const DEFAULT_PRODUCTION_CALLER_GLOB = 'src/**/*.ts'

/** `must_exist` shapes shared with DAG `requires` (snapshot-evaluable: no repo-wide glob). */
export type MustExistRule = FileRule | ExportRule | MemberRule
/** Caller-search `must_exist` shapes (repo-wide `callerGlob` scan: working tree only). */
export type CallerRule = ProductionCallerRule | MemberCallerRule
/** `must_exist` shapes a brief's `## Deliverable Check` manifest accepts (working-tree evaluation). */
export type ManifestMustExistRule = MustExistRule | CallerRule
export type MustNotExistRule = FileRule | MemberRule | CallSignatureRule | CallPatternRule

/** What an `exit_commands` rule asserts about the command's stdout (exhaustive: `assertNever`). */
export type StdoutAssertion =
  | { readonly kind: 'any' }
  | { readonly kind: 'match'; readonly pattern: string }
  | { readonly kind: 'not_match'; readonly pattern: string }
  | { readonly kind: 'both'; readonly match: string; readonly notMatch: string }

/**
 * One `exit_commands` rule: an argv (never a shell string) run in `cwd` (repo-relative) that must exit
 * `expectExit` and satisfy `stdout`. Wire keys: `id`, `cmd`, optional `expect_exit` (default 0),
 * `must_match_stdout`, `must_not_match_stdout`, `cwd` (default `.`).
 */
export interface ExitCommandRule {
  readonly id: string
  readonly cmd: readonly [string, ...string[]]
  readonly expectExit: number
  readonly stdout: StdoutAssertion
  readonly cwd: string
}

export interface DeliverableManifest {
  readonly must_exist: readonly ManifestMustExistRule[]
  readonly must_not_exist: readonly MustNotExistRule[]
  readonly exit_commands: readonly ExitCommandRule[]
}

export type DeliverableParse =
  | { readonly kind: 'absent' }
  | { readonly kind: 'invalid'; readonly line: number; readonly errors: readonly string[] }
  | { readonly kind: 'present'; readonly line: number; readonly manifest: DeliverableManifest }

export interface DeliverableFailure {
  readonly code: DeliverableFailureCode
  readonly rule: string
  readonly detail: string
}

/** Rule keys per kind (exact key sets: unknown or missing keys are schema errors). */
const RULE_KEYS = {
  file: ['path'],
  export: ['file', 'name'],
  member: ['file', 'container', 'name'],
  call_signature: ['file', 'container'],
  call_pattern: ['glob', 'callee'],
  production_caller: ['file', 'export'],
  member_caller: ['file', 'container', 'name'],
} as const
/** Optional rule keys per kind (absent = no optional keys). */
const OPTIONAL_RULE_KEYS: Partial<Record<RuleKind, readonly string[]>> = {
  production_caller: ['callerGlob'],
  member_caller: ['callerGlob'],
}
type RuleKind = keyof typeof RULE_KEYS
const MUST_EXIST_KINDS: readonly RuleKind[] = ['file', 'export', 'member']
const MANIFEST_MUST_EXIST_KINDS: readonly RuleKind[] = [
  ...MUST_EXIST_KINDS,
  'production_caller',
  'member_caller',
]
const MUST_NOT_EXIST_KINDS: readonly RuleKind[] = [
  'file',
  'member',
  'call_signature',
  'call_pattern',
]
const PATH_KEYS = new Set(['path', 'file', 'glob', 'callerGlob'])
const IDENT = /^[A-Za-z_$][\w$]*$/
const CALLEE = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/

/** Cutover-shaped stream slugs (`*-cutover*`, `*-delete-*`, `*-retire-*`) must carry a Deliverable Check block. */
export function isCutoverStream(stream: string): boolean {
  return /(?:^|-)(?:cutover|delete|retire)(?:-|$)/.test(stream)
}

/** A backticked Design-Jam authority token: `` `DESIGN-JAM-<ID>: <option>` `` (capture group 1). */
const JAM_TOKEN = /`(DESIGN-JAM-[A-Z0-9][A-Z0-9-]*:\s*[^`\s]+)`/
/** A markdown heading citing the token (fenced or not, as before). */
const JAM_HEADING = new RegExp(`^#{1,6}\\s.*${JAM_TOKEN.source}`)
/** An unfenced line LEADING with an authority label (`**Authority:**`, `**Authority**:`, `Authority:`; list/quote ok). */
const JAM_AUTHORITY_LINE = new RegExp(
  `^\\s*(?:[-*+>]\\s+)?(?:\\*\\*Authority:\\*\\*|\\*\\*Authority\\*\\*:|Authority:)\\s*.*?${JAM_TOKEN.source}`,
)
const FENCE_MARKER = /^\s*(?:`{3,}|~{3,})/

/**
 * The Design-Jam authority token a brief cites (e.g. `DESIGN-JAM-META-V2: b`), or null: a heading carrying it, or an
 * unfenced prose line leading with an `Authority:` label (`**Authority:** \`DESIGN-JAM-FOO: a\``).
 */
export function designJamAuthority(brief: string): string | null {
  let fenced = false
  for (const line of String(brief).split(/\r?\n/)) {
    const m = JAM_HEADING.exec(line) ?? (fenced ? null : JAM_AUTHORITY_LINE.exec(line))
    if (m) return m[1]!
    if (FENCE_MARKER.test(line)) fenced = !fenced
  }
  return null
}

export type DeliverableRequirement =
  | { readonly kind: 'required'; readonly why: string }
  | { readonly kind: 'optional' }

/**
 * Whether a dispatched brief MUST carry a `## Deliverable Check` block: a cutover-shaped stream slug, or a brief
 * whose heading cites a Design-Jam authority (every jam-originated stream). Legacy ad-hoc briefs stay optional.
 */
export function deliverableCheckRequirement(o: {
  readonly stream: string
  readonly brief: string
}): DeliverableRequirement {
  if (isCutoverStream(o.stream))
    return { kind: 'required', why: `cutover-shaped stream "${o.stream}"` }
  const jam = designJamAuthority(o.brief)
  return jam === null
    ? { kind: 'optional' }
    : { kind: 'required', why: `Design-Jam stream (\`${jam}\`)` }
}

function repoRelativeProblem(p: string): string | null {
  if (isAbsolute(p) || p.startsWith('~') || p.startsWith('$')) return 'must be repo-relative'
  if (normalize(p).split(sep).includes('..') || p.split('/').includes('..'))
    return 'must not contain ".."'
  return null
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function validateRule(
  raw: unknown,
  where: string,
  kinds: readonly RuleKind[],
  errors: string[],
): void {
  if (!isRecord(raw)) return void errors.push(`${where}: rule must be an object`)
  const kind = raw.kind
  if (typeof kind !== 'string' || !(kinds as readonly string[]).includes(kind)) {
    return void errors.push(`${where}: kind ${JSON.stringify(kind)} not one of ${kinds.join('|')}`)
  }
  const want: readonly string[] = RULE_KEYS[kind as RuleKind]
  const optional: readonly string[] = OPTIONAL_RULE_KEYS[kind as RuleKind] ?? []
  for (const key of Object.keys(raw)) {
    if (key !== 'kind' && !want.includes(key) && !optional.includes(key))
      errors.push(`${where}: unknown key "${key}" for kind ${kind}`)
  }
  for (const key of [...want, ...optional.filter(k => k in raw)]) {
    const v = raw[key]
    if (typeof v !== 'string' || !v.trim()) {
      errors.push(`${where}: "${key}" must be a non-empty string`)
      continue
    }
    const pathProblem = PATH_KEYS.has(key) ? repoRelativeProblem(v) : null
    if (pathProblem) errors.push(`${where}: "${key}" ${pathProblem}`)
    if ((key === 'container' || key === 'name') && kind !== 'export' && !IDENT.test(v))
      errors.push(`${where}: "${key}" must be an identifier`)
    if (key === 'name' && kind === 'export' && v !== 'default' && !IDENT.test(v))
      errors.push(`${where}: "name" must be an identifier`)
    if (key === 'export' && v !== 'default' && !IDENT.test(v))
      errors.push(`${where}: "export" must be an identifier`)
    if (key === 'callee' && !CALLEE.test(v))
      errors.push(`${where}: "callee" must be a dotted identifier path`)
  }
}

/** Validate a `must_exist`-shaped rule list (`file` / `export` / `member`); errors are prefixed `<label>[i]`. */
export function validateMustExistRules(list: readonly unknown[], label: string): string[] {
  const errors: string[] = []
  list.forEach((rule, i) => validateRule(rule, `${label}[${i}]`, MUST_EXIST_KINDS, errors))
  return errors
}

/** Validate a parsed JSON value against the manifest schema; returns the error list (empty = valid). */
export function validateDeliverableManifest(value: unknown): string[] {
  const errors: string[] = []
  if (!isRecord(value)) return ['manifest must be a JSON object']
  for (const key of Object.keys(value)) {
    if (key !== 'must_exist' && key !== 'must_not_exist' && key !== 'exit_commands')
      errors.push(`unknown top-level key "${key}"`)
  }
  let total = 0
  const commands = value.exit_commands
  if (commands !== undefined) {
    if (!Array.isArray(commands)) errors.push('"exit_commands" must be an array')
    else {
      total += commands.length
      validateExitCommands(commands, errors)
    }
  }
  for (const [key, kinds] of [
    ['must_exist', MANIFEST_MUST_EXIST_KINDS],
    ['must_not_exist', MUST_NOT_EXIST_KINDS],
  ] as const) {
    const list = value[key]
    if (list === undefined) continue
    if (!Array.isArray(list)) {
      errors.push(`"${key}" must be an array`)
      continue
    }
    total += list.length
    list.forEach((rule, i) => validateRule(rule, `${key}[${i}]`, kinds, errors))
  }
  if (total === 0 && errors.length === 0)
    errors.push('manifest declares no must_exist / must_not_exist / exit_commands rules')
  return errors
}

/** Locate and strictly parse the brief's `## Deliverable Check` fenced JSON block (pure, synchronous). */
export function parseDeliverableCheck(text: string): DeliverableParse {
  const lines = String(text).split(/\r?\n/)
  const heads = lines.flatMap((l, i) => (l.trim() === DELIVERABLE_CHECK_HEADING ? [i] : []))
  if (heads.length === 0) return { kind: 'absent' }
  const line = heads[0] + 1
  if (heads.length > 1) {
    return {
      kind: 'invalid',
      line,
      errors: [`${heads.length} "${DELIVERABLE_CHECK_HEADING}" sections (want 1)`],
    }
  }
  const body: string[] = []
  for (const l of lines.slice(heads[0] + 1)) {
    if (/^#{1,2}\s/.test(l)) break
    body.push(l)
  }
  const fences = body.flatMap((l, i) => (/^\s*```/.test(l) ? [i] : []))
  const opens = fences.filter((_, k) => k % 2 === 0)
  if (fences.length !== 2 || !/^\s*```json\s*$/.test(body[fences[0]])) {
    const why =
      opens.length === 0
        ? 'no fenced ```json block'
        : fences.length % 2
          ? 'unterminated fence'
          : 'want exactly one'
    return {
      kind: 'invalid',
      line,
      errors: [`section needs exactly one fenced \`\`\`json block (${why})`],
    }
  }
  let value: unknown
  try {
    value = JSON.parse(body.slice(fences[0] + 1, fences[1]).join('\n'))
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return { kind: 'invalid', line, errors: [`malformed JSON: ${err.message}`] }
  }
  return manifestFromValue(value, line)
}

/** A caller rule as the brief JSON carries it (`callerGlob` optional; distributes over the union). */
type WireCallerRule<R> = R extends CallerRule
  ? Omit<R, 'callerGlob'> & { callerGlob?: string }
  : never

/** Validate + normalize a parsed manifest JSON value (`line` = the brief line it came from; 0 for --manifest-b64). */
export function manifestFromValue(value: unknown, line: number): DeliverableParse {
  const errors = validateDeliverableManifest(value)
  if (errors.length) return { kind: 'invalid', line, errors }
  const v = value as {
    must_exist?: (MustExistRule | WireCallerRule<CallerRule>)[]
    must_not_exist?: MustNotExistRule[]
    exit_commands?: Record<string, unknown>[]
  }
  const mustExist = (v.must_exist ?? []).map((r): ManifestMustExistRule =>
    r.kind === 'production_caller' || r.kind === 'member_caller'
      ? { ...r, callerGlob: r.callerGlob ?? DEFAULT_PRODUCTION_CALLER_GLOB }
      : r,
  )
  return {
    kind: 'present',
    line,
    manifest: {
      must_exist: mustExist,
      must_not_exist: v.must_not_exist ?? [],
      exit_commands: (v.exit_commands ?? []).map(normalizeExitCommand),
    },
  }
}

/** The wire JSON of a normalized manifest (`manifestFromValue` round-trips it): the host's `--manifest-b64` body. */
export function manifestToWire(m: DeliverableManifest): Record<string, unknown> {
  return {
    must_exist: m.must_exist,
    must_not_exist: m.must_not_exist,
    exit_commands: m.exit_commands.map(r => ({
      id: r.id,
      cmd: r.cmd,
      expect_exit: r.expectExit,
      cwd: r.cwd,
      ...stdoutWire(r.stdout),
    })),
  }
}

function stdoutWire(a: StdoutAssertion): Record<string, string> {
  switch (a.kind) {
    case 'any':
      return {}
    case 'match':
      return { must_match_stdout: a.pattern }
    case 'not_match':
      return { must_not_match_stdout: a.pattern }
    case 'both':
      return { must_match_stdout: a.match, must_not_match_stdout: a.notMatch }
    default:
      return assertNever(a)
  }
}

// ---------------------------------------------------------------------------------------------
// exit_commands (argv-only runtime checks)
// ---------------------------------------------------------------------------------------------

const EXIT_COMMAND_KEYS = new Set([
  'id',
  'cmd',
  'expect_exit',
  'must_match_stdout',
  'must_not_match_stdout',
  'cwd',
])
const EXIT_COMMAND_ID = /^[a-z0-9][a-z0-9._-]*$/
/** Shell interpreters whose `-c`-style flag would evaluate a string (argv-only rules never reach a shell). */
const SHELL_BASENAMES = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ksh',
  'fish',
  'cmd',
  'powershell',
  'pwsh',
])
const SHORT_FLAG_CLUSTER = /^-[A-Za-z]+$/

/** True when `cmd` hands a string to a shell for evaluation (`bash -c`, `sh -lc`, `cmd /c`, `pwsh -Command`). */
function isShellEval(cmd: readonly string[]): boolean {
  const exe = basename(cmd[0] ?? '')
    .replace(/\.exe$/i, '')
    .toLowerCase()
  if (!SHELL_BASENAMES.has(exe)) return false
  return cmd.slice(1).some(a => {
    const lower = a.toLowerCase()
    if (lower === '/c' || lower === '--command' || lower === '-command') return true
    return SHORT_FLAG_CLUSTER.test(a) && a.includes('c')
  })
}

function regexProblem(pattern: string): string | null {
  try {
    new RegExp(pattern)
    return null
  } catch (err) {
    if (err instanceof SyntaxError) return err.message
    throw err
  }
}

function validateExitCommands(list: readonly unknown[], errors: string[]): void {
  const ids = new Set<string>()
  list.forEach((raw, i) => {
    const where = `exit_commands[${i}]`
    if (!isRecord(raw)) return void errors.push(`${where}: rule must be an object`)
    for (const key of Object.keys(raw))
      if (!EXIT_COMMAND_KEYS.has(key)) errors.push(`${where}: unknown key "${key}"`)
    const id = raw.id
    if (typeof id !== 'string' || !EXIT_COMMAND_ID.test(id))
      errors.push(`${where}: "id" must match ${EXIT_COMMAND_ID.source}`)
    else if (id === 'brief') errors.push(`${where}: "id" "brief" is reserved`)
    else if (ids.has(id)) errors.push(`${where}: duplicate id "${id}"`)
    else ids.add(id)
    const cmd = raw.cmd
    if (!Array.isArray(cmd) || cmd.length === 0)
      errors.push(`${where}: "cmd" must be a non-empty argv array`)
    else if (cmd.some(a => typeof a !== 'string' || a === ''))
      errors.push(`${where}: "cmd" elements must be non-empty strings`)
    else if (isShellEval(cmd as string[]))
      errors.push(
        `${where}: "cmd" must not evaluate a shell string (${cmd[0]} ${cmd.slice(1).join(' ')})`,
      )
    const exit = raw.expect_exit
    if (
      exit !== undefined &&
      !(Number.isInteger(exit) && (exit as number) >= 0 && (exit as number) <= 255)
    )
      errors.push(`${where}: "expect_exit" must be an integer 0..255`)
    for (const key of ['must_match_stdout', 'must_not_match_stdout'] as const) {
      const v = raw[key]
      if (v === undefined) continue
      if (typeof v !== 'string' || v === '') {
        errors.push(`${where}: "${key}" must be a non-empty string`)
        continue
      }
      const bad = regexProblem(v)
      if (bad !== null) errors.push(`${where}: "${key}" is not a valid RegExp (${bad})`)
    }
    const cwd = raw.cwd
    if (cwd !== undefined) {
      if (typeof cwd !== 'string' || !cwd.trim())
        errors.push(`${where}: "cwd" must be a non-empty string`)
      else {
        const p = repoRelativeProblem(cwd)
        if (p) errors.push(`${where}: "cwd" ${p}`)
      }
    }
  })
}

/** Wire item -> ADT (input already passed `validateExitCommands`). */
function normalizeExitCommand(raw: Record<string, unknown>): ExitCommandRule {
  const match = raw.must_match_stdout as string | undefined
  const notMatch = raw.must_not_match_stdout as string | undefined
  const stdout: StdoutAssertion =
    match !== undefined && notMatch !== undefined
      ? { kind: 'both', match, notMatch }
      : match !== undefined
        ? { kind: 'match', pattern: match }
        : notMatch !== undefined
          ? { kind: 'not_match', pattern: notMatch }
          : { kind: 'any' }
  return {
    id: raw.id as string,
    cmd: raw.cmd as [string, ...string[]],
    expectExit: (raw.expect_exit as number | undefined) ?? 0,
    stdout,
    cwd: (raw.cwd as string | undefined) ?? '.',
  }
}

/** The stdout assertion's verdict: null when it holds, else why it failed. */
function stdoutProblem(a: StdoutAssertion, stdout: string): string | null {
  switch (a.kind) {
    case 'any':
      return null
    case 'match':
      return new RegExp(a.pattern).test(stdout) ? null : `stdout does not match /${a.pattern}/`
    case 'not_match':
      return new RegExp(a.pattern).test(stdout) ? `stdout matches /${a.pattern}/` : null
    case 'both':
      return (
        stdoutProblem({ kind: 'match', pattern: a.match }, stdout) ??
        stdoutProblem({ kind: 'not_match', pattern: a.notMatch }, stdout)
      )
    default:
      return assertNever(a)
  }
}

/** Physical stdout/stderr capture ceiling of one exit command (spawnSync `maxBuffer`; overflow fails closed). */
const EXIT_CMD_MAX_BUFFER_BYTES = 64 << 20

/** Test-only override of DELIVERABLE_TIMEOUT_MS (a positive integer ms); production never sets it. */
export const DELIVERABLE_TIMEOUT_ENV = 'KOVO_DELIVERABLE_TIMEOUT_MS'

/**
 * Liveness bound of one deliverable child (an exit command, and the host gate's checker run around it): the registered
 * pre-enqueue remote budget the offloaded checker already runs under, so a never-exiting exit command is a failed
 * check instead of a job-done that never returns (and a frozen dispatcher event loop). No new cap.
 */
export function deliverableTimeoutMs(env: Readonly<Record<string, string | undefined>>): number {
  const v = Number(env[DELIVERABLE_TIMEOUT_ENV])
  return Number.isSafeInteger(v) && v > 0 ? v : PRE_ENQUEUE_REMOTE_TIMEOUT_MS
}

/**
 * Leads the `detail` of an exit command that did not run to an exit of its own (missing cwd, spawn failure, timeout,
 * signal kill, also as a wrapper's 126+ exit). It still fails its rule; a caller that needs an observed failure (no-commits-outcome.mts) must not read
 * it as one.
 */
export const EXIT_COMMAND_NOT_RULED = 'EXIT_COMMAND_NOT_RULED'

/** POSIX shell / wrapper exits from here up are "cannot execute" (126), "not found" (127) and 128+signal. */
const POSIX_NOT_RUN_EXIT = 126

/** Runs one exit command in `repo` and returns its failure (null = the rule holds). */
export type ExitCommandRunner = (rule: ExitCommandRule, repo: string) => DeliverableFailure | null

function describeExitCommand(rule: ExitCommandRule): string {
  return `exit_command ${rule.id} (${rule.cmd.join(' ')})`
}

/**
 * The default runner: `spawnSync` without a shell in `<repo>/<cwd>` (a bare `node` is this process's own node binary),
 * bounded by `deliverableTimeoutMs` (a timeout is SIGKILL + a failed rule naming it); fails closed on any doubt.
 */
export const localCommandRunner: ExitCommandRunner = (rule, repo) => {
  const fail = (code: DeliverableFailureCode, detail: string): DeliverableFailure => ({
    code,
    rule: describeExitCommand(rule),
    detail,
  })
  const notRuled = (code: DeliverableFailureCode, why: string) =>
    fail(code, `${EXIT_COMMAND_NOT_RULED} ${why}`)
  const cwd = join(repo, rule.cwd)
  if (!existsSync(cwd) || !statSync(cwd).isDirectory())
    return notRuled('DELIVERABLE_ANCHOR_MISSING', `cwd ${rule.cwd} is not a directory`)
  const timeoutMs = deliverableTimeoutMs(process.env)
  const r = spawnSync(exitCommandExecutable(rule.cmd[0]), rule.cmd.slice(1), {
    cwd,
    shell: false,
    encoding: 'utf8',
    env: process.env,
    maxBuffer: EXIT_CMD_MAX_BUFFER_BYTES,
    timeout: timeoutMs,
    killSignal: 'SIGKILL',
  })
  if ((r.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT')
    return notRuled('DELIVERABLE_EXIT_COMMAND_FAILED', `timed out after ${timeoutMs}ms (killed)`)
  if (r.error)
    return notRuled('DELIVERABLE_EXIT_COMMAND_FAILED', `spawn failed: ${r.error.message}`)
  if (r.signal) return notRuled('DELIVERABLE_EXIT_COMMAND_FAILED', `killed by ${r.signal}`)
  if (r.status !== rule.expectExit) {
    const ruled = r.status !== null && r.status < POSIX_NOT_RUN_EXIT
    return (ruled ? fail : notRuled)(
      'DELIVERABLE_EXIT_COMMAND_FAILED',
      `exit ${r.status} (want ${rule.expectExit}); stderr: ${exitCommandOutputReport(r.stderr)}; ` +
        `stdout: ${exitCommandOutputReport(r.stdout)}`,
    )
  }
  const bad = stdoutProblem(rule.stdout, r.stdout ?? '')
  return bad === null ? null : fail('DELIVERABLE_EXIT_COMMAND_FAILED', bad)
}

/** Brief-lint verdict: rules re-running a whole-repo gate the pre-enqueue check already runs once. */
export interface DuplicateGateExitCommand {
  readonly id: string
  readonly why: string
}

const TEST_FILE_ARG = /\.test\.[cm]?[jt]sx?$/

/** `exit_commands` rules duplicating worker-gate.sh, `tsc --noEmit`, an untargeted test run, or a live-LLM eval. */
export function findDuplicateGateExitCommands(
  rules: readonly ExitCommandRule[],
): DuplicateGateExitCommand[] {
  const out: DuplicateGateExitCommand[] = []
  for (const rule of rules) {
    const names = rule.cmd.map(a => basename(a))
    const targeted = rule.cmd.some(a => TEST_FILE_ARG.test(a))
    const why = names.includes('worker-gate.sh')
      ? 'runs scripts/worker-gate.sh'
      : names.some(n => n === 'tsc' || n === 'tsc.js') && rule.cmd.includes('--noEmit')
        ? 'runs tsc --noEmit'
        : names.includes('run-fast-tests.sh') && !targeted
          ? 'runs scripts/run-fast-tests.sh without targeted test files'
          : names.includes('npm') && rule.cmd.includes('test') && !targeted
            ? 'runs whole-repo npm test'
            : liveLlmEvalWhy(rule.cmd)
    if (why !== null) out.push({ id: rule.id, why })
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// Evaluation (TypeScript AST)
// ---------------------------------------------------------------------------------------------

const SOURCE_EXT = /\.(?:[cm]?[jt]sx?)$/

type TsApi = typeof ts
type Anchor =
  | { readonly kind: 'ok'; readonly sf: ts.SourceFile }
  | { readonly kind: 'missing'; readonly why: string }

/**
 * The repo snapshot rules read: the working tree (`workingTreeSnapshot`) or one git commit
 * (`dispatch-requires-preflight.mts`, the DAG `requires` preflight against a node's resolved `baseSha`).
 */
export interface SourceSnapshot {
  /** True when `path` is a regular file in the snapshot. */
  readonly hasFile: (path: string) => boolean
  /** UTF-8 text of the regular file at `path`, or null when it is absent / not a file. */
  readonly readFile: (path: string) => string | null
}

function workingTreeSnapshot(repo: string): SourceSnapshot {
  return {
    hasFile: path => isFile(join(repo, path)),
    readFile: path => (isFile(join(repo, path)) ? readFileSync(join(repo, path), 'utf8') : null),
  }
}

export function describeDeliverableRule(rule: ManifestMustExistRule | MustNotExistRule): string {
  switch (rule.kind) {
    case 'file':
      return `file ${rule.path}`
    case 'export':
      return `export ${rule.name} in ${rule.file}`
    case 'member':
      return `member ${rule.container}.${rule.name} in ${rule.file}`
    case 'call_signature':
      return `call_signature on ${rule.container} in ${rule.file}`
    case 'call_pattern':
      return `call ${rule.callee}(...) in ${rule.glob}`
    case 'production_caller':
      return `production_caller of ${rule.export} (${rule.file}) in ${rule.callerGlob}`
    case 'member_caller':
      return `member_caller of ${rule.container}.${rule.name} (${rule.file}) in ${rule.callerGlob}`
  }
}

function isFile(path: string): boolean {
  return existsSync(path) && statSync(path).isFile()
}

function parseSource(api: TsApi, abs: string, rel: string): ts.SourceFile {
  return api.createSourceFile(rel, readFileSync(abs, 'utf8'), api.ScriptTarget.Latest, true)
}

function loadAnchor(api: TsApi, snapshot: SourceSnapshot, file: string): Anchor {
  const text = snapshot.readFile(file)
  return text === null
    ? { kind: 'missing', why: `${file} not found` }
    : { kind: 'ok', sf: api.createSourceFile(file, text, api.ScriptTarget.Latest, true) }
}

/** The shared wrapper peel (`scripts/lib/ts-unwrap-expression.mts`), loaded lazily together with `typescript-v6`. */
type Unwrap = (e: ts.Expression) => ts.Expression
let tsContext: { readonly api: TsApi; readonly unwrap: Unwrap } | null = null

/** `typescript-v6` + the wrapper peel, loaded once on first use and synchronously (`lintDispatchJobs` is sync). */
function loadTs(): { readonly api: TsApi; readonly unwrap: Unwrap } {
  if (tsContext === null) {
    const require = createRequire(import.meta.url)
    const peel =
      require('./ts-unwrap-expression.mts') as typeof import('./ts-unwrap-expression.mts')
    tsContext = { api: require('typescript-v6') as TsApi, unwrap: peel.unwrapExpression }
  }
  return tsContext
}

/** Dotted callee path (`a.b.c`, `a?.b`, `a['b']`), or null for computed / non-path callees. */
function calleePath(api: TsApi, unwrap: Unwrap, e: ts.Expression): string | null {
  const cur = unwrap(e)
  if (api.isIdentifier(cur)) return cur.text
  if (cur.kind === api.SyntaxKind.ThisKeyword) return 'this'
  if (api.isPropertyAccessExpression(cur)) {
    const head = calleePath(api, unwrap, cur.expression)
    return head === null ? null : `${head}.${cur.name.text}`
  }
  if (api.isElementAccessExpression(cur) && api.isStringLiteralLike(cur.argumentExpression)) {
    const head = calleePath(api, unwrap, cur.expression)
    return head === null ? null : `${head}.${cur.argumentExpression.text}`
  }
  return null
}

function callSites(api: TsApi, unwrap: Unwrap, sf: ts.SourceFile, callee: string): number[] {
  const lines: number[] = []
  const visit = (node: ts.Node): void => {
    if (
      (api.isCallExpression(node) || api.isNewExpression(node)) &&
      calleePath(api, unwrap, node.expression) === callee
    )
      lines.push(sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1)
    api.forEachChild(node, visit)
  }
  visit(sf)
  return lines
}

type CallSite = { readonly file: string; readonly line: number }

/** `callee(...)` / `new callee(...)` sites in the source files `rule.glob` matches; null when it matches none. */
function callPatternSites(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  rule: CallPatternRule,
): CallSite[] | null {
  const files = globSync(rule.glob, {
    cwd: repo,
    exclude: (p: string) => /(?:^|[/\\])(?:node_modules|\.git)$/.test(String(p)),
  }).filter(f => SOURCE_EXT.test(f) && isFile(join(repo, f)))
  if (files.length === 0) return null
  return files.sort().flatMap(f => {
    const sf = parseSource(api, join(repo, f), f)
    const file = f.split(sep).join('/')
    return callSites(api, unwrap, sf, rule.callee).map(line => ({ file, line }))
  })
}

/** `callPatternSites` for the brief lint's caller-gap advisory. */
export function findCallPatternSites(
  rule: CallPatternRule,
  repo: string,
): readonly CallSite[] | null {
  const { api, unwrap } = loadTs()
  return callPatternSites(api, unwrap, repo, rule)
}

function evalCallPattern(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  rule: CallPatternRule,
): DeliverableFailure | null {
  const hits = callPatternSites(api, unwrap, repo, rule)
  if (hits === null)
    return {
      code: 'DELIVERABLE_ANCHOR_MISSING',
      rule: describeDeliverableRule(rule),
      detail: 'glob matched 0 source files',
    }
  return hits.length
    ? {
        code: 'DELIVERABLE_NOT_DELETED',
        rule: describeDeliverableRule(rule),
        detail: `call sites: ${hits.map(h => `${h.file}:${h.line}`).join(', ')}`,
      }
    : null
}

function isCallerRule(rule: ManifestMustExistRule): rule is CallerRule {
  return rule.kind === 'production_caller' || rule.kind === 'member_caller'
}

/** Why a caller rule's declaration (`file` exports `export` / `container` declares `name`) is absent, or null. */
function callerDeclarationProblem(
  api: TsApi,
  unwrap: Unwrap,
  sf: ts.SourceFile,
  rule: CallerRule,
): string | null {
  if (rule.kind === 'production_caller')
    return exportedNames(api, sf).has(rule.export)
      ? null
      : `${rule.file} does not export ${rule.export}`
  const c = findContainer(api, unwrap, sf, rule.container)
  if (!c) return `container ${rule.container} not found in ${rule.file}`
  return c.names.has(rule.name)
    ? null
    : `${rule.container}.${rule.name} not declared in ${rule.file}`
}

/** The rule's declaration holds and >= 1 non-test `callerGlob` file references it; else DELIVERABLE_MISSING. */
function evalCallerRule(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  snapshot: SourceSnapshot,
  rule: CallerRule,
): DeliverableFailure | null {
  const missing = (detail: string) => failure('DELIVERABLE_MISSING', rule, detail)
  const anchor = loadAnchor(api, snapshot, rule.file)
  if (anchor.kind === 'missing') return missing(anchor.why)
  const undeclared = callerDeclarationProblem(api, unwrap, anchor.sf, rule)
  if (undeclared !== null) return missing(undeclared)
  const found = findProductionCallers(api, unwrap, repo, rule, anchor.sf)
  if (found.kind === 'no-files')
    return missing(`callerGlob ${rule.callerGlob} matched 0 non-test source files`)
  if (found.callers.length > 0) return null
  const tests = found.testOnlyCallers.length
    ? `; only test callers: ${found.testOnlyCallers.join(', ')}`
    : ''
  const what =
    rule.kind === 'production_caller'
      ? `import and reference ${rule.export} from ${rule.file}`
      : `read member ${rule.container}.${rule.name} (${rule.file}) through a property access`
  return missing(
    `no production caller: 0 of ${found.scanned} non-test ${rule.callerGlob} files ${what}${tests} — ` +
      'wire a live caller in production code',
  )
}

function failure(
  code: DeliverableFailureCode,
  rule: ManifestMustExistRule | MustNotExistRule,
  detail: string,
): DeliverableFailure {
  return { code, rule: describeDeliverableRule(rule), detail }
}

/** `must_exist` failures (`DELIVERABLE_MISSING`) of `rules` read from `snapshot` (TypeScript AST). */
function mustExistFailures(
  api: TsApi,
  unwrap: Unwrap,
  rules: readonly MustExistRule[],
  snapshot: SourceSnapshot,
): DeliverableFailure[] {
  const failures: DeliverableFailure[] = []
  const fail = (rule: MustExistRule, detail: string) =>
    void failures.push(failure('DELIVERABLE_MISSING', rule, detail))
  for (const rule of rules) {
    if (rule.kind === 'file') {
      if (!snapshot.hasFile(rule.path)) fail(rule, 'file not found')
      continue
    }
    const anchor = loadAnchor(api, snapshot, rule.file)
    if (anchor.kind === 'missing') {
      fail(rule, anchor.why)
      continue
    }
    if (rule.kind === 'export') {
      if (!exportedNames(api, anchor.sf).has(rule.name)) fail(rule, 'no such export')
      continue
    }
    const c = findContainer(api, unwrap, anchor.sf, rule.container)
    if (!c) fail(rule, `container ${rule.container} not found`)
    else if (!c.names.has(rule.name)) fail(rule, 'member not declared')
  }
  return failures
}

/** One `must_not_exist` rule's failure on the working tree `repo`, or null when the rule holds. */
function mustNotExistFailure(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  snapshot: SourceSnapshot,
  rule: MustNotExistRule,
): DeliverableFailure | null {
  if (rule.kind === 'file')
    return existsSync(join(repo, rule.path))
      ? failure('DELIVERABLE_NOT_DELETED', rule, 'path still exists')
      : null
  if (rule.kind === 'call_pattern') return evalCallPattern(api, unwrap, repo, rule)
  const anchor = loadAnchor(api, snapshot, rule.file)
  if (anchor.kind === 'missing')
    return failure(
      'DELIVERABLE_ANCHOR_MISSING',
      rule,
      `${anchor.why} (assert whole-file deletion with kind "file")`,
    )
  const c = findContainer(api, unwrap, anchor.sf, rule.container)
  if (!c)
    return failure('DELIVERABLE_ANCHOR_MISSING', rule, `container ${rule.container} not found`)
  if (rule.kind === 'member' && c.names.has(rule.name))
    return failure('DELIVERABLE_NOT_DELETED', rule, 'member declared')
  if (rule.kind === 'call_signature' && c.callSignatures > 0)
    return failure(
      'DELIVERABLE_NOT_DELETED',
      rule,
      `${c.callSignatures} call signature(s) declared`,
    )
  return null
}

/**
 * Every `must_exist` / `must_not_exist` failure on the working tree `repo`, lazily and cheapest first: snapshot rules,
 * caller-search rules (repo-wide glob scans), then `must_not_exist` rules. `exit_commands` are never run here.
 */
function* staticRuleFailures(
  api: TsApi,
  unwrap: Unwrap,
  manifest: DeliverableManifest,
  repo: string,
): Generator<DeliverableFailure> {
  const snapshot = workingTreeSnapshot(repo)
  for (const rule of manifest.must_exist)
    if (!isCallerRule(rule)) yield* mustExistFailures(api, unwrap, [rule], snapshot)
  for (const rule of manifest.must_exist) {
    const f = isCallerRule(rule) ? evalCallerRule(api, unwrap, repo, snapshot, rule) : null
    if (f) yield f
  }
  for (const rule of manifest.must_not_exist) {
    const f = mustNotExistFailure(api, unwrap, repo, snapshot, rule)
    if (f) yield f
  }
}

/** Evaluate `must_exist`-shaped rules against any snapshot (e.g. a git commit); empty = every rule holds. */
export function evaluateMustExist(
  rules: readonly MustExistRule[],
  snapshot: SourceSnapshot,
): DeliverableFailure[] {
  const { api, unwrap } = loadTs()
  return mustExistFailures(api, unwrap, rules, snapshot)
}

/**
 * True when every `must_exist` / `must_not_exist` rule of `manifest` already holds on the checkout `repo`
 * (synchronous; stops at the first failing rule; `exit_commands` are not run). The dispatch-time brief lint's
 * `DELIVERABLE_VACUOUS_ON_BASE` check (scripts/lib/design-jam-brief-gates.mts).
 */
export function staticRulesHoldOn(manifest: DeliverableManifest, repo: string): boolean {
  const { api, unwrap } = loadTs()
  return staticRuleFailures(api, unwrap, manifest, repo).next().done === true
}

/** Evaluate every rule against `repo`; returns the failures (empty = deliverables met). */
export async function evaluateDeliverableCheck(
  manifest: DeliverableManifest,
  repo: string,
  runCommand: ExitCommandRunner = localCommandRunner,
): Promise<DeliverableFailure[]> {
  const { api, unwrap } = loadTs()
  const failures = [...staticRuleFailures(api, unwrap, manifest, repo)]
  for (const rule of manifest.exit_commands) {
    const f = runCommand(rule, repo)
    if (f) failures.push(f)
  }
  return failures
}

/** One structured line per failure: `<CODE> <rule> — <detail>`. */
export function formatDeliverableFailure(f: DeliverableFailure): string {
  return `${f.code} ${f.rule} — ${f.detail}`
}
