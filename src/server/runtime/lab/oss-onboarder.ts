/**
 * Local-lab target primitives shared by `LabRunner`: the air-gapped (`--network none`) image build argv (behind a
 * fail-closed Dockerfile host-fetch boundary and an anonymous Docker CLI config), the per-run
 * out-of-root FS sentinels (256-bit read secret + writable dir, never under `/app`), and the image-agnostic HTTP
 * endpoint discovery that replaces the fixed `:8080` + `/health` assumption.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { LAB_CACHE_LABEL } from '../sandbox/container-supervisor-contract.ts'
import { toMountArg } from '../sandbox/mount-manifest.ts'
import {
  prepareSessionScratchDir,
  resolveDoodScratchConfig,
} from '../sandbox/worker-backend-docker.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import { validateLabRunId } from './lab-proxy-relay.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { LabFsSentinelHostView, LabFsSentinelMount } from './lab-runner-types.ts'

/** Fallback container port: the synthetic `PORT` env every lab container receives. */
export const LAB_PORT_ENV_DEFAULT = 8080
/** Health paths probed when none is configured (any non-5xx answer is healthy). */
export const LAB_HEALTH_PATH_CANDIDATES: readonly string[] = ['/health', '/']
/** Physical bound on one endpoint probe slice inside the overall health deadline. */
const PROBE_SLICE_MS = 1_000
const SAFE_CONTAINER_PATH = /^\/[A-Za-z0-9._/-]{1,200}$/
const HEX_256 = /^[0-9a-f]{64}$/
/** Container app root every lab target is served from (FS sentinels must live outside it). */
const LAB_APP_ROOT = '/app'

export interface LabHttpEndpoint {
  readonly port: number
  readonly healthPath: string
  readonly attempts: number
}

// ---------------------------------------------------------------------------
// Image build argv
// ---------------------------------------------------------------------------

/**
 * Image build argv: the ONE build argv builder. Builds are air-gapped (`--network none`), run under an anonymous Docker
 * CLI config (`--config`), and the Dockerfile must first pass {@link validateLabDockerfileForAirgappedBuild}:
 * `--network none` only isolates `RUN` steps, while frontend images, remote `ADD` sources, and `--from` / `FROM`
 * images are fetched daemon-side on the host network with whatever registry credentials the CLI config holds.
 *
 * The image is stamped with the owning run's `dev.kovo.run` label at build time, so crash recovery can discover an
 * image built before the supervisor recorded it (a mid-boot crash has no `builtImages` yet). `dev.kovo.cache` is
 * pinned to `0`: CLI labels override Dockerfile/base-image `LABEL`s, so a target Dockerfile cannot mark its own
 * ephemeral image as a spared cache image.
 */
export function buildLabImageBuildArgs(input: {
  dockerfile: string
  imageName: string
  contextDir: string
  runId: string
}): string[] {
  const runId = validateLabRunId(input.runId)
  const violations = validateLabDockerfileForAirgappedBuild(readFileSync(input.dockerfile, 'utf8'))
  if (violations.length > 0) {
    const detail = violations.map(v => `line ${v.line}: ${v.rule}`).join('; ')
    throw new Error(
      `Lab Dockerfile rejected: it would fetch on the host network during build (${detail}).`,
    )
  }
  return [
    '--config',
    anonymousBuildDockerConfigDir(),
    'build',
    '--pull=false',
    '--network',
    'none',
    '--label',
    `${LAB_LABELS.lab}=1`,
    '--label',
    `${LAB_LABELS.run}=${runId}`,
    '--label',
    `${LAB_CACHE_LABEL}=0`,
    '-f',
    input.dockerfile,
    '-t',
    input.imageName,
    '--',
    input.contextDir,
  ]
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

export interface LabDockerfileViolation {
  /** 1-based physical line where the offending directive / instruction starts. */
  readonly line: number
  readonly rule: LabDockerfileRule
}

interface BuildStages {
  count: number
  readonly aliases: Set<string>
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

/**
 * Fail-closed pre-build boundary for an untrusted Dockerfile: every directive or instruction that makes the daemon
 * fetch on the HOST network (bypassing the build's `--network none`) or mounts host credentials is a violation.
 * Continuation-joined logical instructions are checked (a split `ADD \` + URL cannot hide), as are `ONBUILD` payloads.
 * `FROM` bases stay allowed (pulled anonymously); every `--from` must name an earlier-declared local stage.
 */
export function validateLabDockerfileForAirgappedBuild(text: string): LabDockerfileViolation[] {
  const violations: LabDockerfileViolation[] = []
  const stages: BuildStages = { count: 0, aliases: new Set() }
  let pending: { line: number; text: string } | null = null
  let seenInstruction = false
  const lines = text.replace(/^\uFEFF/, '').split('\n')
  for (const [index, rawLine] of lines.entries()) {
    const raw = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
    const trimmed = raw.trim()
    // Blank and comment lines never terminate (nor join into) a continued instruction.
    if (trimmed === '') continue
    if (trimmed.startsWith('#')) {
      if (!seenInstruction) checkParserDirective(trimmed, index + 1, violations)
      continue
    }
    seenInstruction = true
    pending ??= { line: index + 1, text: '' }
    if (LINE_CONTINUATION.test(raw)) {
      pending.text += raw.replace(LINE_CONTINUATION, '')
      continue
    }
    checkInstruction(pending.line, pending.text + raw, stages, violations)
    pending = null
  }
  if (pending !== null) checkInstruction(pending.line, pending.text, stages, violations)
  return violations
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
  const match = /^\s*([A-Za-z]+)(?:\s+([\s\S]*))?$/.exec(text)
  if (!match) return
  const keyword = (match[1] ?? '').toUpperCase()
  const rest = match[2] ?? ''
  if (keyword === 'ONBUILD') {
    // The trigger runs in a child build; it is checked too but never declares a stage of THIS build.
    checkInstruction(
      line,
      rest,
      { count: stages.count, aliases: new Set(stages.aliases) },
      violations,
    )
    return
  }
  if (keyword === 'FROM') {
    const { args } = lexInstructionWords(rest)
    stages.count += 1
    const alias = args[1]?.toLowerCase() === 'as' ? args[2] : undefined
    if (alias !== undefined) stages.aliases.add(alias.toLowerCase())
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
    const sources = words.argsText.startsWith('[')
      ? jsonFormWords(words.argsText, words.args)
      : words.args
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
function jsonFormWords(argsText: string, shellWords: readonly string[]): readonly string[] {
  try {
    const parsed: unknown = JSON.parse(argsText)
    if (Array.isArray(parsed) && parsed.every(item => typeof item === 'string')) return parsed
    return shellWords
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return shellWords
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

// ---------------------------------------------------------------------------
// Anonymous Docker CLI config
// ---------------------------------------------------------------------------

const ANONYMOUS_DOCKER_CONFIG_JSON = `${JSON.stringify({ auths: {} })}\n`

export interface AnonymousDockerConfig {
  /** Mode-0700 `DOCKER_CONFIG` directory whose `config.json` is exactly `{"auths":{}}`. */
  readonly dir: string
  readonly dispose: () => void
}

/**
 * Ephemeral, credential-free Docker CLI config dir: untrusted builds never see the operator's `~/.docker/config.json`
 * (registry auths, credential helpers), so daemon-side pulls they trigger are anonymous.
 */
export function createAnonymousDockerConfig(): AnonymousDockerConfig {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-anon-docker-config-'))
  chmodSync(dir, 0o700)
  writeFileSync(join(dir, 'config.json'), ANONYMOUS_DOCKER_CONFIG_JSON, { mode: 0o600 })
  return { dir, dispose: () => rmSync(dir, { recursive: true, force: true }) }
}

let buildDockerConfig: AnonymousDockerConfig | undefined

/**
 * The anonymous config every lab build runs under. One process-scoped dir (the `DockerRunner` port takes argv only,
 * so a per-build `finally` cannot wrap the spawn here); it is re-verified pristine before each build, re-minted when
 * anything (a `docker login`, a swapped symlink) changed it, and removed on process exit.
 */
function anonymousBuildDockerConfigDir(): string {
  if (buildDockerConfig !== undefined && isPristineAnonymousDockerConfig(buildDockerConfig.dir)) {
    return buildDockerConfig.dir
  }
  if (buildDockerConfig === undefined) process.once('exit', () => buildDockerConfig?.dispose())
  buildDockerConfig?.dispose()
  buildDockerConfig = createAnonymousDockerConfig()
  return buildDockerConfig.dir
}

function isPristineAnonymousDockerConfig(dir: string): boolean {
  const configPath = join(dir, 'config.json')
  if (!existsSync(dir) || !existsSync(configPath)) return false
  const dirStat = lstatSync(dir)
  const fileStat = lstatSync(configPath)
  return (
    dirStat.isDirectory() &&
    (dirStat.mode & 0o777) === 0o700 &&
    fileStat.isFile() &&
    readFileSync(configPath, 'utf8') === ANONYMOUS_DOCKER_CONFIG_JSON
  )
}

// ---------------------------------------------------------------------------
// FS sentinels
// ---------------------------------------------------------------------------

/**
 * Mint per-run out-of-root FS sentinels: `<hostDir>/read` (0444, 256-bit hex) + `<hostDir>/write/` (0777). Under DooD
 * the host dir is a session dir of the sibling-visible scratch root (`baseDir` is invisible to the daemon there).
 */
export function mintLabFsSentinel(input: {
  baseDir: string
  random?: (bytes: number) => Buffer
}): LabFsSentinelMount {
  const random = input.random ?? randomBytes
  const readSecret = random(32).toString('hex')
  const tag = random(4).toString('hex')
  const env = runtimeConfigEnv()
  const hostDir = resolveDoodScratchConfig(env)
    ? prepareSessionScratchDir(`kovo-lab-sentinel-${randomUUID()}`, undefined, env)
    : mkdtempSync(join(input.baseDir, 'kovo-lab-sentinel-'))
  chmodSync(hostDir, 0o700)
  writeFileSync(join(hostDir, 'read'), `${readSecret}\n`, { mode: 0o444 })
  // `mode` above is masked by the process umask (077 under root -> 0400): pin 0444 so any container uid can read it.
  chmodSync(join(hostDir, 'read'), 0o444)
  mkdirSync(join(hostDir, 'write'))
  chmodSync(join(hostDir, 'write'), 0o777)
  return {
    readPath: `/var/lib/kovo-sentinel-${tag}/secret`,
    readSecret,
    writeDir: `/var/tmp/kovo-sentinel-${tag}`,
    hostDir,
  }
}

function assertOutOfRootPath(path: string, label: string): void {
  const normalized = posix.normalize(path)
  if (
    !SAFE_CONTAINER_PATH.test(path) ||
    normalized !== path ||
    path === '/' ||
    path.split('/').includes('..')
  ) {
    throw new Error(`Unsafe FS sentinel ${label} "${path}" rejected.`)
  }
  if (normalized === '/app' || normalized.startsWith('/app/')) {
    throw new Error(`FS sentinel ${label} must live outside the app root (/app).`)
  }
}

/**
 * Validate a sentinel spec: out-of-root `readPath`, 256-bit `readSecret`, `<hostDir>/read` file and, unless the spec is
 * read-only (sentinel planted into a pre-started container, no host-visible write dir), out-of-root `writeDir` plus
 * `<hostDir>/write/`. Returns the host paths backing the sentinels.
 */
export function validateLabFsSentinelSpec(spec: LabFsSentinelMount): {
  readHost: string
  writeHost: string
} {
  assertOutOfRootPath(spec.readPath, 'readPath')
  if (!HEX_256.test(spec.readSecret))
    throw new Error('FS sentinel readSecret must be 256-bit lowercase hex.')
  const readHost = join(spec.hostDir, 'read')
  const writeHost = join(spec.hostDir, 'write')
  if (!existsSync(readHost) || !statSync(readHost).isFile())
    throw new Error('FS sentinel host directory is incomplete (expected read file).')
  if (spec.readOnly === true) return { readHost, writeHost }
  assertOutOfRootPath(spec.writeDir, 'writeDir')
  if (!existsSync(writeHost) || !statSync(writeHost).isDirectory())
    throw new Error('FS sentinel host directory is incomplete (expected read file + write dir).')
  return { readHost, writeHost }
}

/** Validated bind-mount argv for the sentinels (read file readonly, write dir writable); read-only specs refused. */
export function buildLabFsSentinelMountArgs(spec: LabFsSentinelMount): string[] {
  if (spec.readOnly === true)
    throw new Error(
      'Read-only FS sentinels are planted into a running container, never bind-mounted.',
    )
  const { readHost, writeHost } = validateLabFsSentinelSpec(spec)
  for (const value of [readHost, writeHost]) {
    if (value.includes(',')) throw new Error('FS sentinel host path must not contain commas.')
  }
  // The ONE mount producer: DooD-translated (fails closed when the sentinel sits outside the sibling-visible scratch).
  const env = runtimeConfigEnv()
  return [
    ...toMountArg({ target: spec.readPath, readonly: true }, readHost, env),
    ...toMountArg({ target: spec.writeDir, readonly: false }, writeHost, env),
  ]
}

/** Host view of minted sentinels for `ctx.prove.fileBoundary` (write-dir listing as name + content sha256). */
export function labFsSentinelHostView(spec: LabFsSentinelMount): LabFsSentinelHostView {
  const writeHost = join(spec.hostDir, 'write')
  return {
    readSecret: spec.readSecret,
    readPath: spec.readPath,
    writeDir: spec.writeDir,
    ...(spec.readOnly === true ? { readOnly: true } : {}),
    webRoot: LAB_APP_ROOT,
    snapshotWriteDir: () =>
      existsSync(writeHost)
        ? readdirSync(writeHost)
            .sort()
            .flatMap(name => {
              const full = join(writeHost, name)
              if (!statSync(full).isFile()) return [{ name, contentSha256: '' }]
              const contentSha256 = createHash('sha256').update(readFileSync(full)).digest('hex')
              return [{ name, contentSha256 }]
            })
        : [],
  }
}

export function removeLabFsSentinel(spec: LabFsSentinelMount): void {
  if (!spec.hostDir.includes('kovo-lab-sentinel-')) return
  rmSync(spec.hostDir, { recursive: true, force: true })
}

// ---------------------------------------------------------------------------
// Endpoint discovery
// ---------------------------------------------------------------------------

/** TCP ports an image declares via `EXPOSE` (empty when the image declares none or inspect fails). */
export async function readImageExposedTcpPorts(
  docker: DockerRunner,
  image: string,
  signal?: AbortSignal,
): Promise<{ ports: number[]; inspectFailed: boolean }> {
  const raw = await docker(
    ['image', 'inspect', '-f', '{{json .Config.ExposedPorts}}', '--', image],
    signal,
  )
    .then(out => ({ out, failed: false }))
    .catch((err: unknown) => ({
      out: '',
      failed: true,
      error: err instanceof Error ? err.name : 'unknown',
    }))
  const text = raw.out.trim()
  if (!text || text === 'null') return { ports: [], inspectFailed: raw.failed }
  const parsed: unknown = JSON.parse(text)
  const ports =
    parsed && typeof parsed === 'object'
      ? Object.keys(parsed).flatMap(key => {
          const match = /^(\d{1,5})\/tcp$/.exec(key)
          return match ? [Number(match[1])] : []
        })
      : []
  return {
    ports: ports.filter(p => p >= 1 && p <= 65_535).sort((a, b) => a - b),
    inspectFailed: raw.failed,
  }
}

/**
 * Image-agnostic endpoint discovery through the lab proxy: retarget the proxy at each candidate port and probe each
 * candidate path until one answers below 5xx or the deadline expires (throws with the attempt count).
 */
export async function discoverLabHttpEndpoint(input: {
  ports: readonly number[]
  paths: readonly string[]
  retarget: (port: number) => void
  /** `startedAtMs` is discovery's first-probe time, so a sliced probe can measure the whole cold boot. */
  probe: (path: string, timeoutMs: number, startedAtMs: number) => Promise<void>
  timeoutMs: number
  signal?: AbortSignal
}): Promise<LabHttpEndpoint> {
  const startedAtMs = Date.now()
  const deadline = startedAtMs + input.timeoutMs
  let attempts = 0
  let lastError = 'no probe ran'
  while (Date.now() < deadline) {
    for (const port of input.ports) {
      input.retarget(port)
      for (const healthPath of input.paths) {
        input.signal?.throwIfAborted()
        const remaining = deadline - Date.now()
        if (remaining <= 0) break
        attempts += 1
        const single = input.ports.length === 1 && input.paths.length === 1
        try {
          await input.probe(
            healthPath,
            single ? remaining : Math.min(PROBE_SLICE_MS, remaining),
            startedAtMs,
          )
          return { port, healthPath, attempts }
        } catch (err) {
          if (input.signal?.aborted) throw err
          lastError = err instanceof Error ? err.message : String(err)
        }
      }
    }
  }
  throw new Error(
    `Lab HTTP endpoint discovery exhausted ${attempts} probe(s) over ${input.ports.length} port(s) x ` +
      `${input.paths.length} path(s) (${lastError}).`,
  )
}
