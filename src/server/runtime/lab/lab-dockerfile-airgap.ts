/**
 * Dockerfile host-fetch boundary for `LabBuildExecutor` (see `lab-build-executor.ts`): the fail-closed static scan
 * of an untrusted Dockerfile before an air-gapped (`--network none`) lab image build.
 */
import { classifyHostLiteral } from '../../boundary/egress/gateway-address.ts'

/**
 * Explicit registry host of an image reference, or null for the default registry. Mirrors the reference grammar:
 * the first `/`-component names a registry only when it holds a `.` or `:` or is `localhost`.
 */
export function registryHostOf(imageRef: string): string | null {
  const slash = imageRef.indexOf('/')
  if (slash === -1) return null
  const first = imageRef.slice(0, slash)
  if (!first.includes('.') && !first.includes(':') && first.toLowerCase() !== 'localhost') {
    return null
  }
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(first)
  if (bracketed) return bracketed[1] ?? ''
  return first.replace(/:\d+$/, '').toLowerCase()
}

// ---------------------------------------------------------------------------
// Dockerfile host-fetch boundary
// ---------------------------------------------------------------------------

export type LabDockerfileRule =
  | 'syntax_directive'
  | 'escape_directive'
  | 'remote_add_source'
  | 'variable_add_source'
  | 'non_local_from_ref'
  | 'credential_mount'
  | 'non_isolated_run_network'
  | 'non_public_registry'
  | 'unparseable_heredoc'

export interface LabDockerfileViolation {
  /** 1-based physical line where the offending directive / instruction starts. */
  readonly line: number
  readonly rule: LabDockerfileRule
}

export interface BuildStages {
  count: number
  readonly aliases: Set<string>
  /** `ARG NAME=default` declared before the first `FROM` (no build args are ever passed to lab builds). */
  readonly globalArgs: Map<string, string>
}

/** Trailing `\` (plus optional blanks) continues an instruction onto the next physical line. */
const LINE_CONTINUATION = /\\[ \t]*$/
/** Lenient parser-directive shape (`# key = value`); stricter than the daemon is fail-closed here. */
const PARSER_DIRECTIVE = /^#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.*?)\s*$/
/** Any URL scheme (`http`, `https`, `ftp`, `git`, `ssh`, ...): the daemon fetches it on the host network. */
const URL_SCHEME_SOURCE = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//
/** scp-like git remote (`git@host:repo`, `user@host:path`). */
const SCP_LIKE_SOURCE = /^[^/]*@[^/]*:/
const GIT_REPO_SOURCE = /\.git(?:#.*)?$/i
const GITHUB_SHORTHAND_SOURCE = /^github\.com\//i
const STAGE_INDEX = /^\d+$/
/** BuildKit parses `<<NAME` heredoc words only on these instructions (`ONBUILD`-wrapped included). */
function opensHeredocs(keyword: string): boolean {
  switch (keyword) {
    case 'RUN':
    case 'COPY':
    case 'ADD':
      return true
    default:
      return false
  }
}
/** The only admitted heredoc word: optional fd, optional `-` (tab-chomp), a plain name bare or wholly quoted. */
const HEREDOC_WORD = /^\d*<<(-?)(?:([\w][\w.-]*)|'([\w][\w.-]*)'|"([\w][\w.-]*)")$/

/**
 * Fail-closed pre-build boundary for an untrusted Dockerfile: every directive or instruction that makes the daemon
 * fetch on the HOST network (circumventing the build's `--network none`) or mounts host credentials is a violation.
 * Continuation-joined logical instructions are checked (a split `ADD \` + URL cannot hide), as are `ONBUILD` instruction bodies.
 * `FROM` bases stay allowed (pulled anonymously) only from public registries: an explicit registry host that is
 * `localhost` / a non-public IP literal, or that a variable could choose, is `non_public_registry` (DNS-named hosts
 * are resolved by {@link assertPublicLabBaseImageRegistries}); every `--from` must name an earlier-declared stage.
 */
export function validateLabDockerfileForAirgappedBuild(text: string): LabDockerfileViolation[] {
  const found: LabDockerfileViolation[] = []
  for (const bodies of HEREDOC_BODY_VIEWS) {
    forEachLogicalInstruction(text, bodies, {
      onInstruction: (line, instruction, stages) =>
        checkInstruction(line, instruction, stages, found),
      onDirective: (comment, line) => checkParserDirective(comment, line, found),
      onUnparseable: line => found.push({ line, rule: 'unparseable_heredoc' }),
    })
  }
  const unique = new Map(found.map(v => [`${v.line}:${v.rule}`, v]))
  return [...unique.values()].sort((a, b) => a.line - b.line)
}

/**
 * Both readings of heredoc text, unioned by every caller: `payload` skips bodies like BuildKit (body lines declare
 * no stage alias), `instructions` scans them like a heredoc-blind parser. A heredoc lexer mismatch with the daemon
 * (or a heredoc-blind builder) can then only over-reject, never hide a real instruction behind a skipped body.
 */
type HeredocBodyView = 'payload' | 'instructions'
const HEREDOC_BODY_VIEWS: readonly HeredocBodyView[] = ['payload', 'instructions']

interface LogicalInstructionHooks {
  readonly onInstruction: (line: number, instruction: string, stages: BuildStages) => void
  readonly onDirective: (comment: string, line: number) => void
  /** A heredoc the scan cannot delimit exactly like BuildKit: nothing after it is trusted, so the scan stops. */
  readonly onUnparseable: (line: number) => void
}

/**
 * Every `FROM` ref (global `ARG` defaults expanded) with the stages declared before it, under both heredoc body
 * views (callers dedupe); ambiguous heredocs throw.
 */
export function forEachFromRef(
  text: string,
  onRef: (ref: string, stages: BuildStages) => void,
): void {
  for (const bodies of HEREDOC_BODY_VIEWS) {
    forEachLogicalInstruction(text, bodies, {
      onInstruction: (_line, instruction, stages) => {
        const ref = fromImageRef(instruction, stages)
        if (ref !== null) onRef(ref, stages)
      },
      onDirective: () => undefined,
      onUnparseable: line => {
        throw new Error(`Lab Dockerfile heredoc at line ${line} cannot be parsed unambiguously.`)
      },
    })
  }
}

/**
 * Logical-instruction scan shared by the boundary and the registry walk (stages track declared `FROM`s). Under the
 * `payload` view heredoc bodies are skipped (a `FROM x AS y` body line declares no stage alias); under
 * `instructions` every line is scanned. Callers always run both ({@link HEREDOC_BODY_VIEWS}).
 */
function forEachLogicalInstruction(
  text: string,
  bodies: HeredocBodyView,
  hooks: LogicalInstructionHooks,
): void {
  const stages: BuildStages = { count: 0, aliases: new Set(), globalArgs: new Map() }
  let pending: { line: number; text: string } | null = null
  let seenInstruction = false
  const lines = text.replace(/^\uFEFF/, '').split('\n')
  let index = 0
  /** Dispatches one logical instruction, then skips its heredoc bodies; false = unparseable, stop scanning. */
  const finish = (line: number, instruction: string): boolean => {
    hooks.onInstruction(line, instruction, stages)
    trackStages(instruction, stages)
    if (bodies === 'instructions') return true
    for (const heredoc of heredocsOf(instruction) ?? [null]) {
      const end = heredoc === null ? null : heredocEnd(lines, index + 1, heredoc)
      if (end === null) {
        hooks.onUnparseable(line)
        return false
      }
      index = end
    }
    return true
  }
  for (; index < lines.length; index += 1) {
    const rawLine = lines[index] ?? ''
    const raw = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
    const trimmed = raw.trim()
    // Blank and comment lines never terminate (nor join into) a continued instruction.
    if (trimmed === '') continue
    if (trimmed.startsWith('#')) {
      if (!seenInstruction) hooks.onDirective(trimmed, index + 1)
      continue
    }
    seenInstruction = true
    pending ??= { line: index + 1, text: '' }
    if (LINE_CONTINUATION.test(raw)) {
      pending.text += raw.replace(LINE_CONTINUATION, '')
      continue
    }
    const start = pending
    pending = null
    if (!finish(start.line, start.text + raw)) return
  }
  if (pending !== null) finish(pending.line, pending.text)
}

interface Heredoc {
  readonly name: string
  readonly chomp: boolean
}

/**
 * Heredocs a logical instruction opens, in body order, or null when the `<<` text is ambiguous. BuildKit splits the
 * line into shell words (quotes and escapes kept raw) and opens a heredoc per word shaped `[fd]<<[-]NAME`. Every
 * word holding `<<` must be a plain heredoc word: quoting, escapes, expansions, or a fused `<<` (`$X<<EOF`,
 * `"a <<EOF"`, `<<<`, `<<EOF;`) could lex differently than BuildKit, so they fail closed.
 */
function heredocsOf(text: string): Heredoc[] | null {
  if (!text.includes('<<')) return []
  const parsed = splitInstruction(text)
  const inner = parsed?.keyword === 'ONBUILD' ? splitInstruction(parsed.rest) : parsed
  if (inner == null || !opensHeredocs(inner.keyword)) return []
  if (parseJsonStringArray(lexInstructionWords(inner.rest).argsText) !== null) return []
  const quoteAware = rawShellWords(text)
  if (quoteAware === null) return null
  const heredocs: Heredoc[] = []
  for (const word of quoteAware.filter(w => w.includes('<<'))) {
    const match = HEREDOC_WORD.exec(word)
    if (!match) return null
    heredocs.push({ name: match[2] ?? match[3] ?? match[4] ?? '', chomp: match[1] === '-' })
  }
  return heredocs
}

/** Shell words with quotes and escapes kept raw (BuildKit's heredoc split); null on an unterminated quote. */
function rawShellWords(text: string): string[] | null {
  const words: string[] = []
  let word: string | null = null
  let quote: string | null = null
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charAt(i)
    if (quote === null && /\s/.test(ch)) {
      if (word !== null) words.push(word)
      word = null
      continue
    }
    word = (word ?? '') + ch
    if (ch === '\\' && quote !== "'") {
      i += 1
      word += text.charAt(i)
    } else if (quote === null && (ch === '"' || ch === "'")) quote = ch
    else if (ch === quote) quote = null
  }
  if (quote !== null) return null
  if (word !== null) words.push(word)
  return words
}

/**
 * Index of the line closing `doc` (exactly its name; leading tabs stripped for `<<-`), or null when it never
 * closes or a near-terminator (the name plus blanks) leaves the body end ambiguous.
 */
function heredocEnd(lines: readonly string[], from: number, doc: Heredoc): number | null {
  for (let i = from; i < lines.length; i += 1) {
    const line = (lines[i] ?? '').replace(/\r+$/, '')
    if ((doc.chomp ? line.replace(/^\t+/, '') : line) === doc.name) return i
    if (line.trim() === doc.name) return null
  }
  return null
}

function splitInstruction(text: string): { keyword: string; rest: string } | null {
  const match = /^\s*([A-Za-z]+)(?:\s+([\s\S]*))?$/.exec(text)
  return match ? { keyword: (match[1] ?? '').toUpperCase(), rest: match[2] ?? '' } : null
}

/** Declares `FROM` stages / aliases and records global `ARG` defaults (the only values a `FROM` can expand). */
function trackStages(text: string, stages: BuildStages): void {
  const parsed = splitInstruction(text)
  if (parsed === null) return
  const { args } = lexInstructionWords(parsed.rest)
  if (parsed.keyword === 'ARG' && stages.count === 0) {
    for (const arg of args) {
      const eq = arg.indexOf('=')
      if (eq > 0) stages.globalArgs.set(arg.slice(0, eq), arg.slice(eq + 1))
    }
  }
  if (parsed.keyword !== 'FROM') return
  stages.count += 1
  const alias = args[1]?.toLowerCase() === 'as' ? args[2] : undefined
  if (alias !== undefined) stages.aliases.add(alias.toLowerCase())
}

/** The `FROM` image reference with global `ARG` defaults expanded (null when not a `FROM`). */
function fromImageRef(text: string, stages: BuildStages): string | null {
  const parsed = splitInstruction(text)
  if (parsed === null || parsed.keyword !== 'FROM') return null
  const ref = lexInstructionWords(parsed.rest).args[0]
  if (ref === undefined) return null
  return ref.replace(
    /\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
    (whole, braced, bare) => {
      const value = stages.globalArgs.get(String(braced ?? bare))
      return value ?? whole
    },
  )
}

/** A `FROM` whose registry is local/private, or still variable after expanding global `ARG` defaults. */
function isNonPublicRegistryRef(ref: string, stages: BuildStages): boolean {
  if (stages.aliases.has(ref.toLowerCase())) return false
  const registryPart = ref.includes('/') ? ref.slice(0, ref.indexOf('/')) : ref
  if (registryPart.includes('$')) return true
  const host = registryHostOf(ref)
  if (host === null) return false
  const literal = classifyHostLiteral(host)
  return literal !== null && literal !== 'public'
}

function checkParserDirective(
  comment: string,
  line: number,
  violations: LabDockerfileViolation[],
): void {
  const match = PARSER_DIRECTIVE.exec(comment)
  if (!match) return
  const key = (match[1] ?? '').toLowerCase()
  // `# syntax=` makes the daemon pull a frontend image; a non-`\` escape would desync continuation parsing.
  if (key === 'syntax') violations.push({ line, rule: 'syntax_directive' })
  else if (key === 'escape' && match[2] !== '\\')
    violations.push({ line, rule: 'escape_directive' })
}

function checkInstruction(
  line: number,
  text: string,
  stages: BuildStages,
  violations: LabDockerfileViolation[],
): void {
  const parsed = splitInstruction(text)
  if (parsed === null) return
  const { keyword, rest } = parsed
  if (keyword === 'ONBUILD') {
    // The trigger runs in a child build; it is checked too but never declares a stage of THIS build.
    const snapshot = {
      count: stages.count,
      aliases: new Set(stages.aliases),
      globalArgs: new Map(stages.globalArgs),
    }
    checkInstruction(line, rest, snapshot, violations)
    return
  }
  if (keyword === 'FROM') {
    const ref = fromImageRef(text, stages)
    if (ref !== null && isNonPublicRegistryRef(ref, stages)) {
      violations.push({ line, rule: 'non_public_registry' })
    }
    return
  }
  // Union of the quote-aware lex and a naive whitespace split: a lexer divergence can only over-reject.
  for (const words of [lexInstructionWords(rest), naiveInstructionWords(rest)]) {
    checkFetchingWords(keyword, words, line, stages, violations)
  }
}

interface InstructionWords {
  readonly flags: ReadonlyArray<{ readonly name: string; readonly value: string }>
  readonly args: readonly string[]
  /** Raw text from the first non-flag word (exec-form JSON detection). */
  readonly argsText: string
}

function checkFetchingWords(
  keyword: string,
  words: InstructionWords,
  line: number,
  stages: BuildStages,
  violations: LabDockerfileViolation[],
): void {
  const push = (rule: LabDockerfileRule) => {
    if (!violations.some(v => v.line === line && v.rule === rule)) violations.push({ line, rule })
  }
  if (keyword === 'COPY' || keyword === 'ADD') {
    for (const flag of words.flags) {
      if (flag.name === 'from' && !isLocalStageRef(flag.value, stages)) push('non_local_from_ref')
    }
  }
  if (keyword === 'ADD') {
    const sources = parseJsonStringArray(words.argsText) ?? words.args
    for (const source of sources) {
      if (source.includes('$')) push('variable_add_source')
      else if (isRemoteAddSource(source)) push('remote_add_source')
    }
  }
  if (keyword === 'RUN') {
    for (const flag of words.flags) {
      if (flag.name === 'mount') {
        for (const rule of runMountViolations(flag.value, stages)) push(rule)
      }
      const network = flag.value.toLowerCase()
      if (flag.name === 'network' && network !== 'none' && network !== 'default')
        push('non_isolated_run_network')
    }
  }
}

/**
 * Quote-aware word lex (quotes removed, `\` escapes the next char, like the daemon's word lexer: `h"ttps"://` is
 * `https://`, `--mount="id=x, type=secret"` is ONE flag word).
 */
function lexInstructionWords(rest: string): InstructionWords {
  const words: Array<{ word: string; start: number }> = []
  let current: { word: string; start: number } | null = null
  let quote: string | null = null
  for (let i = 0; i < rest.length; i += 1) {
    const ch = rest.charAt(i)
    if (quote === null && /\s/.test(ch)) {
      if (current !== null) words.push(current)
      current = null
      continue
    }
    current ??= { word: '', start: i }
    if (ch === '\\') {
      i += 1
      current.word += rest.charAt(i)
    } else if (quote === null && (ch === '"' || ch === "'")) quote = ch
    else if (ch === quote) quote = null
    else current.word += ch
  }
  if (current !== null) words.push(current)
  return toInstructionWords(rest, words)
}

/** Plain whitespace split with every quote / backslash dropped. */
function naiveInstructionWords(rest: string): InstructionWords {
  const words: Array<{ word: string; start: number }> = []
  for (const match of rest.matchAll(/\S+/g)) {
    words.push({ word: match[0].replace(/["'\\]/g, ''), start: match.index })
  }
  return toInstructionWords(rest, words)
}

/** Leading `--name[=value]` words become flags (lower-cased names); the rest are args. */
function toInstructionWords(
  rest: string,
  words: ReadonlyArray<{ word: string; start: number }>,
): InstructionWords {
  const flags: Array<{ name: string; value: string }> = []
  let index = 0
  for (; index < words.length; index += 1) {
    const word = words[index]?.word ?? ''
    if (!word.startsWith('--')) break
    const eq = word.indexOf('=')
    flags.push({
      name: (eq === -1 ? word.slice(2) : word.slice(2, eq)).toLowerCase(),
      value: eq === -1 ? '' : word.slice(eq + 1),
    })
  }
  const firstArg = words[index]
  return {
    flags,
    args: words.slice(index).map(w => w.word),
    argsText: firstArg === undefined ? '' : rest.slice(firstArg.start).trim(),
  }
}

/** Exec-form words decoded like the daemon (`\u003a` escapes included); invalid JSON is shell form to it too. */
function parseJsonStringArray(argsText: string): string[] | null {
  if (!argsText.startsWith('[')) return null
  try {
    const parsed: unknown = JSON.parse(argsText)
    if (Array.isArray(parsed) && parsed.every(item => typeof item === 'string')) return parsed
    return null
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return null
  }
}

function isRemoteAddSource(source: string): boolean {
  return (
    URL_SCHEME_SOURCE.test(source) ||
    SCP_LIKE_SOURCE.test(source) ||
    GIT_REPO_SOURCE.test(source) ||
    GITHUB_SHORTHAND_SOURCE.test(source)
  )
}

/** A `--from` / mount `from=` ref is local only when it names an already-declared stage alias or stage index. */
function isLocalStageRef(rawRef: string, stages: BuildStages): boolean {
  const ref = rawRef.toLowerCase()
  if (ref === '') return false
  if (STAGE_INDEX.test(ref)) return Number(ref) < stages.count
  return stages.aliases.has(ref)
}

function runMountViolations(spec: string, stages: BuildStages): LabDockerfileRule[] {
  const rules: LabDockerfileRule[] = []
  for (const field of spec.split(',')) {
    const eq = field.indexOf('=')
    const key = (eq === -1 ? field : field.slice(0, eq)).trim().toLowerCase()
    const value = eq === -1 ? '' : field.slice(eq + 1).trim()
    // ssh / secret mounts hand host credentials to the build; `from=` on bind/cache mounts pulls like `--from`.
    if (key === 'type' && (value.toLowerCase() === 'ssh' || value.toLowerCase() === 'secret')) {
      rules.push('credential_mount')
    }
    if (key === 'from' && !isLocalStageRef(value, stages)) rules.push('non_local_from_ref')
  }
  return rules
}
