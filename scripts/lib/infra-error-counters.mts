/**
 * Fail-closed infra error counters for `scripts/run-babysitter.mjs` (and any smoke diagnostic over a run log):
 * deterministic, $0 LLM counts of tool-level infra failure classes that otherwise pass a smoke check silently or
 * burn a long benchmark:
 *   browserLaunchUnavailable  `BrowserLaunchUnavailableError`, Playwright's `Executable doesn't exist at
 *                             .../ms-playwright/...` / `chromium_headless_shell`
 *   sharedMountEacces         `EACCES` / `Permission denied` on a `/kovo-shared` path
 *   scratchSpillEacces        `EACCES` / `Permission denied` on a `/kovo-scratch` path
 *   missingCoreBinary         a core container binary (kovo-run, rg, jq, curl, node, python3) that is
 *                             `<bin>: command not found` / `<bin>: not found` / `executable file not found` /
 *                             `spawn <bin> ENOENT`, or a line naming it with an exit-127 status
 *   workerSandboxUnavailable  a worker sandbox that never started: a `WorkerSandboxStartupError` code
 *                             (`WORKER_SANDBOX_STARTUP_CODES`, e.g. `ROOTLESS_DOCKER_MOUNT_IDENTITY`) or the run's
 *                             `sandbox_unavailable` settlement (`run_failure.sandbox_unavailable`)
 *   sandboxDeadShell          worker shells that died during the run (`INFRA-GUARD: a`): the `DEAD_SHELL_REASONS`
 *                             settlement tokens (`sandbox_dead_shell_mid_run`, `infra_dead_shell`); never GREEN
 *   dbPlantSkipped            a lab that expected DB planting skipped it or planted zero rows: the
 *                             `DB_PLANT_SKIPPED_TOKEN` (`infra_db_plant_skipped`) of
 *                             `kovo-db-plant --auto --plant --expect-plant` stderr; never GREEN
 *   personaAuthFailed         a run whose persona login failed and paused it: the `persona.auth_failed` run event
 *                             kind (`PERSONA_AUTH_FAILED_EVENT`) in a run log or scorecard artifact
 * Only class counts leave this module (never the matched line), so reports cannot leak raw bodies.
 * Each line counts at most once per class; a line may hit several classes.
 */
import { closeSync, lstatSync, openSync, readdirSync, readSync } from 'node:fs'
import { join } from 'node:path'
import { StringDecoder } from 'node:string_decoder'
import { DEAD_SHELL_REASONS } from '../../src/server/engine/coding-swarm/shell-health.ts'
import { DB_PLANT_SKIPPED_TOKEN } from '../../src/server/runtime/lab/lab-db-plant-startup.ts'
import { WORKER_SANDBOX_STARTUP_CODES } from '../../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'

const INFRA_ERROR_CLASSES = Object.freeze([
  'browserLaunchUnavailable',
  'sharedMountEacces',
  'scratchSpillEacces',
  'missingCoreBinary',
  'workerSandboxUnavailable',
  'sandboxDeadShell',
  'dbPlantSkipped',
  'personaAuthFailed',
] as const)
export type InfraErrorClass = (typeof INFRA_ERROR_CLASSES)[number]

export interface InfraErrorCounts {
  total: number
  counts: Record<InfraErrorClass, number>
  /** Classes in first-occurrence order. */
  firstSeenClasses: InfraErrorClass[]
}

export interface InfraArtifactScan extends InfraErrorCounts {
  /** Files actually read (directories are walked for text-like artifacts). */
  scannedPaths: string[]
  /** Paths that could not be read, with their errno code (never silently dropped). */
  unreadablePaths: { path: string; code: string }[]
}

/** Babysitter report: captured child stdout/stderr plus artifacts mentioned in it, merged into one total. */
export interface InfraErrorReport extends InfraErrorCounts {
  stream: InfraErrorCounts
  artifacts: InfraArtifactScan
}

const BROWSER_RE =
  /BrowserLaunchUnavailableError|Executable doesn't exist\b.*(?:ms-playwright|chromium_headless_shell)/
const DENIED_RE = /\bEACCES\b|\bpermission denied\b/i
const SHARED_RE = /\/kovo-shared(?![\w.-])/
const SCRATCH_RE = /\/kovo-scratch(?![\w.-])/
const CORE_BINARY_RE = /(?:^|[^\w.-])(?:kovo-run|rg|jq|curl|node|python3)(?![\w.-])/
/** bash `rg: command not found`, dash `sh: 1: rg: not found`, docker `exec: "rg": executable file not found`. */
const BIN_NOT_FOUND_RE =
  /(?:^|[^\w.-])(?:kovo-run|rg|jq|curl|node|python3)"?:\s*(?:command not found|not found|executable file not found)\b/
/** zsh `command not found: rg`. */
const ZSH_NOT_FOUND_RE =
  /command not found:\s*(?:\S*\/)?(?:kovo-run|rg|jq|curl|node|python3)(?![\w.-])/
/** `spawn` ENOENT only counts when it names the binary (`spawn rg ENOENT`). */
const SPAWN_ENOENT_RE = /\bspawn\s+(?:\S*\/)?(?:kovo-run|rg|jq|curl|node|python3)\s+ENOENT\b/
/** Exit-127 wording (`exit 127`, `exit=127`, `exited with code 127`, `exitCode: 127`); needs a core binary too. */
const EXIT_127_RE = /\bexit(?:ed)?(?:\s+with)?(?:\s*(?:code|status))?[\s=:]+127\b/i
/** The producer's typed startup codes plus the `sandbox_unavailable` settlement token, matched as whole tokens. */
const SANDBOX_UNAVAILABLE_TOKENS: ReadonlySet<string> = new Set([
  ...WORKER_SANDBOX_STARTUP_CODES,
  'sandbox_unavailable',
])
const DEAD_SHELL_TOKENS: ReadonlySet<string> = new Set(DEAD_SHELL_REASONS)
const TOKEN_SPLIT_RE = /[^A-Za-z0-9_]+/
/** The run event a failed persona login emits as it pauses the run (`execution-lanes.ts`). */
export const PERSONA_AUTH_FAILED_EVENT = 'persona.auth_failed'
/** `persona.auth_failed` as a whole dotted token (never `persona.auth_failed_x` / `my.persona.auth_failed`). */
const PERSONA_AUTH_FAILED_RE = /(?<![\w.])persona\.auth_failed(?!\w)/
/** Absolute scorecard / artifact paths a run prints (`report: /x/score.json`, `log=/x/run.log`). */
const ARTIFACT_PATH_RE =
  /(?:^|[\s"'`=(,])(\/[^\s"'`(),;]+\.(?:json|jsonl|ndjson|log|txt))(?=$|[\s"'`),;:])/g
/** Text-like artifact files picked up when a directory is scanned (binary stores such as `kovo.sqlite` skipped). */
const DIR_ARTIFACT_RE = /\.(?:json|jsonl|ndjson|log|txt|out|err)$/
const READ_CHUNK_BYTES = 1 << 20

/** Infra failure classes one line hits (empty for a clean line). */
export function classifyInfraLine(line: string): InfraErrorClass[] {
  const hits: InfraErrorClass[] = []
  if (BROWSER_RE.test(line)) hits.push('browserLaunchUnavailable')
  if (DENIED_RE.test(line)) {
    if (SHARED_RE.test(line)) hits.push('sharedMountEacces')
    if (SCRATCH_RE.test(line)) hits.push('scratchSpillEacces')
  }
  if (
    BIN_NOT_FOUND_RE.test(line) ||
    ZSH_NOT_FOUND_RE.test(line) ||
    SPAWN_ENOENT_RE.test(line) ||
    (EXIT_127_RE.test(line) && CORE_BINARY_RE.test(line))
  )
    hits.push('missingCoreBinary')
  const tokens = line.split(TOKEN_SPLIT_RE)
  if (tokens.some(token => SANDBOX_UNAVAILABLE_TOKENS.has(token)))
    hits.push('workerSandboxUnavailable')
  if (tokens.some(token => DEAD_SHELL_TOKENS.has(token))) hits.push('sandboxDeadShell')
  if (tokens.includes(DB_PLANT_SKIPPED_TOKEN)) hits.push('dbPlantSkipped')
  if (PERSONA_AUTH_FAILED_RE.test(line)) hits.push('personaAuthFailed')
  return hits
}

function emptyCounts(): InfraErrorCounts {
  return {
    total: 0,
    counts: {
      browserLaunchUnavailable: 0,
      sharedMountEacces: 0,
      scratchSpillEacces: 0,
      missingCoreBinary: 0,
      workerSandboxUnavailable: 0,
      sandboxDeadShell: 0,
      dbPlantSkipped: 0,
      personaAuthFailed: 0,
    },
    firstSeenClasses: [],
  }
}

function mergeCounts(...parts: InfraErrorCounts[]): InfraErrorCounts {
  const out = emptyCounts()
  for (const part of parts) {
    for (const cls of part.firstSeenClasses)
      if (!out.firstSeenClasses.includes(cls)) out.firstSeenClasses.push(cls)
    for (const cls of INFRA_ERROR_CLASSES) out.counts[cls] += part.counts[cls]
    out.total += part.total
  }
  return out
}

/** Count infra failure classes over a text blob or pre-split lines (accumulating into `into` when given). */
export function scanInfraErrors(
  textOrLines: string | readonly string[],
  into: InfraErrorCounts = emptyCounts(),
): InfraErrorCounts {
  const lines = typeof textOrLines === 'string' ? textOrLines.split('\n') : textOrLines
  for (const line of lines) {
    for (const cls of classifyInfraLine(line)) {
      if (into.counts[cls] === 0) into.firstSeenClasses.push(cls)
      into.counts[cls] += 1
      into.total += 1
    }
  }
  return into
}

/** Absolute `.json/.jsonl/.ndjson/.log/.txt` paths mentioned in one output line. */
export function extractArtifactPaths(line: string): string[] {
  return [...line.matchAll(ARTIFACT_PATH_RE)].map(m => m[1] ?? '').filter(Boolean)
}

/** Stream a file's lines in fixed-size chunks (run logs can exceed the max string length). */
function forEachFileLines(path: string, onLines: (lines: string[]) => void): void {
  const fd = openSync(path, 'r')
  try {
    const buf = Buffer.alloc(READ_CHUNK_BYTES)
    const decoder = new StringDecoder('utf8')
    let rest = ''
    for (
      let n = readSync(fd, buf, 0, buf.length, null);
      n > 0;
      n = readSync(fd, buf, 0, buf.length, null)
    ) {
      const parts = (rest + decoder.write(buf.subarray(0, n))).split('\n')
      rest = parts.pop() ?? ''
      onLines(parts)
    }
    rest += decoder.end()
    if (rest) onLines([rest])
  } finally {
    closeSync(fd)
  }
}

const errnoCode = (err: unknown): string | null => {
  const code = err instanceof Error ? (err as NodeJS.ErrnoException).code : undefined
  return typeof code === 'string' ? code : null
}

/**
 * Count infra failure classes over a run directory (walked recursively for text-like artifacts; symlinks are not
 * followed) and/or explicit log / scorecard paths (read whatever their extension). Unreadable paths are reported
 * in `unreadablePaths` with their errno code; non-filesystem errors propagate.
 */
export function scanRunDirInfraErrors(
  runDirOrLogPaths: string | readonly string[],
): InfraArtifactScan {
  const roots = typeof runDirOrLogPaths === 'string' ? [runDirOrLogPaths] : runDirOrLogPaths
  const counts = emptyCounts()
  const scanned = new Set<string>()
  const unreadablePaths: { path: string; code: string }[] = []
  const attempt = (path: string, fn: () => void): void => {
    try {
      fn()
    } catch (err) {
      const code = errnoCode(err)
      if (!code) throw err
      unreadablePaths.push({ path, code })
    }
  }
  const scanFile = (path: string): void => {
    if (scanned.has(path)) return
    attempt(path, () => {
      forEachFileLines(path, lines => scanInfraErrors(lines, counts))
      scanned.add(path)
    })
  }
  const walk = (dir: string): void =>
    attempt(dir, () => {
      for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name),
      )) {
        const abs = join(dir, ent.name)
        if (ent.isDirectory()) walk(abs)
        else if (ent.isFile() && DIR_ARTIFACT_RE.test(ent.name)) scanFile(abs)
      }
    })
  for (const root of roots) {
    attempt(root, () => {
      if (lstatSync(root).isDirectory()) walk(root)
      else scanFile(root)
    })
  }
  return { ...counts, scannedPaths: [...scanned], unreadablePaths }
}

/** Streaming tracker: feed every captured output line, then `finish` scans the artifacts mentioned + `extraPaths`. */
export function createInfraErrorTracker(): {
  line: (line: string) => void
  finish: (extraPaths: readonly string[]) => InfraErrorReport
} {
  const stream = emptyCounts()
  const mentioned = new Set<string>()
  return {
    line(line) {
      scanInfraErrors([line], stream)
      for (const p of extractArtifactPaths(line)) mentioned.add(p)
    },
    finish(extraPaths) {
      const artifacts = scanRunDirInfraErrors([...mentioned, ...extraPaths])
      return { ...mergeCounts(stream, artifacts), stream, artifacts }
    },
  }
}

/** Compact summary token: `infraErrors=0` or `infraErrors=N(classes=a,b)`. */
export function formatInfraErrors(r: InfraErrorCounts): string {
  return r.total === 0
    ? 'infraErrors=0'
    : `infraErrors=${r.total}(classes=${r.firstSeenClasses.join(',')})`
}
