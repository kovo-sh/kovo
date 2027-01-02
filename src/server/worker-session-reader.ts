import { join } from 'node:path'
import { isAsciiDigit, isWordChar } from './core/text/ascii-chars.ts'
import { parseSessionId } from './core/ids/custody-ids.ts'
import { hasProveStep, parseCodingSwarmCommand, type ParsedCodingSwarmCommand } from './engine/coding-swarm/builtin-command-parser.ts'
import { parseProveHeader } from './engine/coding-swarm/kovo-run-prove-text.ts'
import { mountedRepoReaderPort } from './core/ports/storage-boundary-ports.ts'
import { safeJsonParse } from './core/ports/store-primitives.ts'
import { loadRunPersonaKeyring } from './boundary/custody/vault.ts'
import { unwrapOrThrow } from './core/fx/result.ts'
import { requireRedactionKeyring } from './core/result/stage-result.ts'
import { redact } from './redact.ts'
import type { NamedSecret } from './redact.ts'
import type { Store } from './store.ts'
import { createSessionQuery } from './session-query/index.ts'
import type { SessionToolCall, SessionTurn } from './session-query/index.ts'

export { testPersonaAuth } from './boundary/auth/persona-auth-probe.ts'
export { personaCheckProgress } from './boundary/auth/persona-check-ask.ts'

export interface WorkerSessionToolCall {
  id: string
  name: string
  argsPreview: string
  status: 'ok' | 'error' | 'finding' | 'pending'
  durationMs?: number
  resultPreview?: string
}

export interface WorkerSessionTurn {
  turn: number
  timestamp?: number
  durationMs?: number
  thinking?: string
  text?: string
  tools: WorkerSessionToolCall[]
}

export interface WorkerShellArtifact {
  id: string
  kind: string
  title: string
  createdAt: number
  command?: string
  exitStatus?: number
  stdout?: string
  stderr?: string
  /** `null`: the saved file could not be read. Absent: the file is a shell run, shown by its `command`. */
  preview?: string | null
}

export interface WorkerSessionData {
  workerId: string
  sessionId: string
  turns: WorkerSessionTurn[]
  artifacts: WorkerShellArtifact[]
}

/**
 * Finding role of a tool call: a `proposal` is a finding on call; a `verification` is a finding only when its result
 * reports a confirmed outcome. Tools absent from the table have no finding role.
 */
type FindingToolRole = 'proposal' | 'verification'
const FINDING_TOOL_ROLE: Readonly<Record<string, FindingToolRole>> = {
  propose_chain_finding: 'proposal',
  verify_finding: 'verification',
  verify_chain: 'verification',
  kovo_verify: 'verification',
}
const findingToolRole = (name: string): FindingToolRole | null =>
  Object.hasOwn(FINDING_TOOL_ROLE, name) ? FINDING_TOOL_ROLE[name]! : null

const strArg = (rec: Record<string, unknown>, key: string): string | undefined => {
  const v = rec[key]
  return typeof v === 'string' && v.trim() ? v.trim() : undefined
}
const numArg = (rec: Record<string, unknown>, key: string): number | undefined => {
  const v = rec[key]
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined
}
/**
 * The worker's durable session DB failed mid-read (locked / corrupt / mid-write). Carries only the SQLite result code and
 * its generic text (never the path or row content); callers surface it instead of rendering a truncated transcript.
 */
export class WorkerSessionUnreadableError extends Error {
  /** SQLite primary result code (e.g. 5 = SQLITE_BUSY, 11 = SQLITE_CORRUPT); `null` for a non-SQLite failure. */
  readonly sqliteErrcode: number | null
  constructor(cause: unknown, turnsRead: number) {
    const rec = cause && typeof cause === 'object' ? (cause as { errcode?: unknown; errstr?: unknown }) : {}
    const reason = typeof rec.errstr === 'string' ? rec.errstr : cause instanceof Error ? cause.name : 'unknown error'
    super(`Worker session transcript is unreadable after ${turnsRead} turn(s) (${reason}); refusing to render a partial transcript.`)
    this.name = 'WorkerSessionUnreadableError'
    this.sqliteErrcode = typeof rec.errcode === 'number' ? rec.errcode : null
  }
}
const clip = (value: string, max: number): string => (value.length > max ? `${value.slice(0, max - 1)}…` : value)

function pathOfUrl(raw: string): string {
  try { const u = new URL(raw); return `${u.pathname}${u.search}` } catch { return raw }
}

/** Readable one-line summaries for v9 Option 7 investigator tools; `undefined` falls back to the generic shapes. */
function summarizeV9ToolArgs(name: string, rec: Record<string, unknown>): string | undefined {
  const actor = (): string => {
    const principal = strArg(rec, 'principalId')
    return principal ? ` [${principal}]` : ''
  }
  switch (name) {
    case 'http_send': {
      const method = (strArg(rec, 'method') ?? 'GET').toUpperCase()
      const path = strArg(rec, 'path') ?? strArg(rec, 'pathAndQuery') ?? '/'
      return `${method} ${path}${actor()}`
    }
    case 'race_burst': {
      const method = (strArg(rec, 'method') ?? 'POST').toUpperCase()
      const count = numArg(rec, 'count')
      return `race${count !== undefined ? ` ×${count}` : ''} ${method} ${pathOfUrl(strArg(rec, 'url') ?? '/')}${actor()}`
    }
    case 'verify_finding': {
      // C17 unified verdict tool: exactly one trace mode (exchangeIds | scriptRunId | reproducer | script).
      const ids = Array.isArray(rec.exchangeIds) ? rec.exchangeIds.filter((v): v is string => typeof v === 'string') : []
      const steps = Array.isArray(rec.reproducer) ? rec.reproducer.length : 0
      const script = strArg(rec, 'script')
      const trace = ids.length > 0
        ? `exchanges=${clip(ids.join(','), 120)}`
        : strArg(rec, 'scriptRunId') ? `scriptRun=${clip(strArg(rec, 'scriptRunId')!, 80)}`
          : steps > 0 ? `reproducer ×${steps}` : script ? `inline script (${script.split('\n').length} lines)` : 'trace=none'
      const oracle = strArg(rec, 'oracle')
      const title = strArg(rec, 'title')
      return [trace, oracle ? `oracle=${clip(oracle, 40)}` : '', title ? `title="${clip(title, 120)}"` : ''].filter(Boolean).join(' ')
    }
    case 'verify_chain': {
      const parts = [
        `terminal=${strArg(rec, 'terminalExchangeId') ?? 'auto'}`,
        strArg(rec, 'invariant') ? `invariant=${clip(strArg(rec, 'invariant')!, 80)}` : '',
        strArg(rec, 'hypothesis') ? `hypothesis="${clip(strArg(rec, 'hypothesis')!, 160)}"` : '',
      ]
      return parts.filter(Boolean).join(' ')
    }
    case 'kovo_verify': {
      const title = strArg(rec, 'title')
      const scriptPath = strArg(rec, 'scriptPath')
      const script = strArg(rec, 'script')
      const source = scriptPath ? `script=${scriptPath}` : script ? `inline script (${script.split('\n').length} lines)` : ''
      return [title ? `title="${clip(title, 160)}"` : '', source].filter(Boolean).join(' ') || undefined
    }
    case 'read_source': {
      const path = strArg(rec, 'path') ?? '?'
      const start = numArg(rec, 'startLine')
      const end = numArg(rec, 'endLine')
      return start !== undefined ? `${path}:${start}${end !== undefined ? `-${end}` : ''}` : path
    }
    case 'grep_source': {
      const prefix = strArg(rec, 'pathPrefix')
      return `"${clip(strArg(rec, 'query') ?? '', 120)}"${prefix ? ` in ${prefix}` : ''}`
    }
    case 'fork_branch': {
      const directive = strArg(rec, 'directive')
      return `${clip(strArg(rec, 'reason') ?? 'fork', 160)}${directive ? ` → ${clip(directive, 120)}` : ''}`
    }
    case 'complete':
      return clip(strArg(rec, 'summary') ?? 'complete', 240)
    default:
      return undefined
  }
}

/** Credential-bearing CLI flag values (`-b`/`--cookie`/`-u`/`--user`/`--password`/`--token`) masked before redaction. */
const maskCliSecretFlags = (line: string): string =>
  line.replace(/(\s(?:-b|-u|--cookie|--user|--password|--token)(?:\s+|=))(?:'[^']*'|"[^"]*"|\S+)/g, '$1[redacted]')

/** `repo_bash` turn: `$ <first command line> (+N lines) [in <cwd>]`. */
function summarizeShellCommand(rec: Record<string, unknown>, command: string): string {
  const lines = command.trim().split('\n')
  const more = lines.length > 1 ? ` (+${lines.length - 1} lines)` : ''
  const first = maskCliSecretFlags((lines[0] ?? '').trim())
  const cwd = strArg(rec, 'cwd')
  return `$ ${clip(first, 200)}${more}${cwd ? ` in ${clip(cwd, 80)}` : ''}`
}

/** `repo_bash` exit status from its structured result (`formatRepoBashToolResult` -> `exit_code`); unknown otherwise. */
function shellExitStatus(resultText: string): number | undefined {
  const trimmed = resultText.trim()
  if (!trimmed.startsWith('{')) return undefined
  try {
    const out = JSON.parse(trimmed) as Record<string, unknown>
    return typeof out.exit_code === 'number' ? out.exit_code : undefined
  } catch {
    return undefined // non-JSON executor diagnostic: rendered as exit '?' and classified by isError below
  }
}

/** Coding swarm `bash` tool: its results open with an `exit=<code>` header (`worker-loop.ts` `shapeOutput`). */
const CODING_SWARM_SHELL_TOOL = 'bash'
const CODING_SWARM_EXIT_PREFIX = 'exit='

/**
 * Coding swarm `bash` result -> exit code + body (header line stripped); `undefined` exit when the first line is not an
 * `exit=<int>` header (the integer must end at a word boundary, e.g. `exit=0 (12ms)`).
 */
function codingSwarmShellResult(resultText: string): { exit: number | undefined; body: string } {
  const absent = { exit: undefined, body: resultText }
  if (!resultText.startsWith(CODING_SWARM_EXIT_PREFIX)) return absent
  let end = CODING_SWARM_EXIT_PREFIX.length
  const digitsStart = resultText[end] === '-' ? end + 1 : end
  end = digitsStart
  while (isAsciiDigit(resultText[end])) end++
  if (end === digitsStart || isWordChar(resultText[end])) return absent
  const newline = resultText.indexOf('\n', end)
  const body = newline < 0 ? '' : resultText.slice(newline + 1)
  return { exit: Number(resultText.slice(CODING_SWARM_EXIT_PREFIX.length, end)), body }
}

/** Coding swarm `bash` args -> the host builtin parse (same parser the dispatcher uses); `undefined` when malformed. */
function parseCodingSwarmArgs(args: unknown): ParsedCodingSwarmCommand | undefined {
  if (args == null || typeof args !== 'object' || Array.isArray(args)) return undefined
  const rec = args as Record<string, unknown>
  if (typeof rec.command !== 'string') return undefined
  return parseCodingSwarmCommand(rec.command, typeof rec.stdin === 'string' ? rec.stdin : undefined)
}

/** A `kovo-run --prove` (historical: `kovo-prove`) call, alone or as a builtin `&&` chain step (`hasProveStep`). */
function isCodingSwarmProveCall(args: unknown): boolean {
  const parsed = parseCodingSwarmArgs(args)
  return parsed !== undefined && hasProveStep(parsed)
}

/** True when one verification result document reports a confirmed / verified outcome. */
function confirmedDocument(doc: unknown): boolean {
  if (doc === null || typeof doc !== 'object' || Array.isArray(doc)) return false
  const out = doc as Record<string, unknown>
  if (out.ok === false) return false
  return out.verified === true || out.confirmed === true || out.status === 'confirmed'
}

/** True when a verification tool result (one JSON document) reports a confirmed outcome. */
function verificationConfirmed(resultText: string): boolean {
  const trimmed = resultText.trim()
  return trimmed.startsWith('{') && confirmedDocument(safeJsonParse<unknown>(trimmed, null))
}

/** True when a `kovo-run --json` v2 verdict document's header is a confirmation. */
function confirmedHeader(doc: unknown): boolean {
  if (doc === null || typeof doc !== 'object' || !('header' in doc)) return false
  return typeof doc.header === 'string' && parseProveHeader(doc.header)?.kind === 'confirmed'
}

/**
 * A prove body carries a confirmed verdict: a plain-text `CONFIRMED <oracle>[/<mode>] r<N>` header line
 * (`parseProveHeader`), the `--json` v2 document's `header`, or a historical `confirmed: true` document. A compound call
 * prints every builtin's output in order, so a document is any top-level one at a line boundary: one compact `{...}`
 * line, or a column-0 `{` ... `}` pretty block.
 */
function proveBodyConfirmed(body: string): boolean {
  const lines = body.trim().split('\n')
  for (let i = 0; i < lines.length; i++) {
    if (parseProveHeader(lines[i]!)?.kind === 'confirmed') return true
    if (!lines[i]!.startsWith('{')) continue
    const end = lines[i] === '{' ? lines.indexOf('}', i + 1) : i
    if (end < 0) continue
    const doc = safeJsonParse<unknown>(lines.slice(i, end + 1).join('\n'), null)
    if (confirmedDocument(doc) || confirmedHeader(doc)) return true
  }
  return false
}

/** `kovo-run` with a script (heredoc or `stdin`) -> `$ <first line> (N-line script)`; other commands as shell. */
function summarizeCodingSwarmShell(rec: Record<string, unknown>, command: string): string {
  const parsed = parseCodingSwarmArgs(rec)
  if (parsed?.kind !== 'builtin' || parsed.builtin !== 'kovo-run' || !parsed.stdin) {
    return summarizeShellCommand(rec, command)
  }
  const first = maskCliSecretFlags((command.trim().split('\n')[0] ?? '').trim())
  const lines = (parsed.stdin.endsWith('\n') ? parsed.stdin.slice(0, -1) : parsed.stdin).split('\n').length
  return `$ ${clip(first, 200)} (${lines}-line script)`
}

function summarizeArgs(args: unknown, secrets: readonly NamedSecret[], toolName = ''): string {
  if (args == null) return ''
  if (typeof args === 'string') return redact(args, secrets).slice(0, 320)
  if (typeof args === 'object' && !Array.isArray(args)) {
    const rec = args as Record<string, unknown>
    const v9 = summarizeV9ToolArgs(toolName, rec)
    if (v9 !== undefined) return redact(v9, secrets).slice(0, 320)
    if (toolName === CODING_SWARM_SHELL_TOOL && typeof rec.command === 'string') {
      return redact(summarizeCodingSwarmShell(rec, rec.command), secrets).slice(0, 320)
    }
    if (toolName === 'repo_bash' && typeof rec.command === 'string') {
      return redact(summarizeShellCommand(rec, rec.command), secrets).slice(0, 320)
    }
    if (typeof rec.command === 'string') return redact(rec.command, secrets).slice(0, 320)
    if (typeof rec.method === 'string' && typeof rec.origin === 'string') {
      const path = typeof rec.pathAndQuery === 'string' ? rec.pathAndQuery : '/'
      const persona = typeof rec.persona === 'string' ? ` [persona:${rec.persona}]` : ''
      return redact(`${rec.method} ${rec.origin}${path}${persona}`, secrets).slice(0, 320)
    }
    if (typeof rec.title === 'string') {
      const sev = typeof rec.severity === 'string' ? ` severity=${rec.severity}` : ''
      return redact(`title="${rec.title}"${sev}`, secrets).slice(0, 320)
    }
    if (typeof rec.kind === 'string' && typeof rec.origin === 'string') {
      return redact(`kind=${rec.kind} origin=${rec.origin}`, secrets).slice(0, 320)
    }
    if (typeof rec.name === 'string') {
      return redact(`name=${rec.name}`, secrets).slice(0, 320)
    }
    try {
      return redact(JSON.stringify(rec), secrets).slice(0, 320)
    } catch {
      return ''
    }
  }
  return redact(String(args), secrets).slice(0, 320)
}

/** UI preview of one tool call: summarized args, status from its result, clipped redacted result preview. */
function previewToolCall(call: SessionToolCall, secrets: readonly NamedSecret[]): WorkerSessionToolCall {
  const role = findingToolRole(call.name)
  const tc: WorkerSessionToolCall = {
    id: call.id,
    name: call.name,
    argsPreview: summarizeArgs(call.arguments, secrets, call.name),
    status: role === 'proposal' ? 'finding' : 'pending',
  }
  const result = call.result
  if (result.kind === 'pending') return tc
  const isErr = result.isError
  if (call.name === 'repo_bash') {
    const exit = shellExitStatus(result.text)
    tc.argsPreview = `${tc.argsPreview} → exit ${exit ?? '?'}`
    tc.status = isErr || exit !== 0 ? 'error' : 'ok'
  } else if (call.name === CODING_SWARM_SHELL_TOOL) {
    // `kovo-run --prove` (historical: `kovo-prove`) exits 0 only on a kernel confirmation; its body (or, in a
    // builtin `&&` chain, one step's output in it) is the kernel verdict (`proveBodyConfirmed`).
    const { exit, body } = codingSwarmShellResult(result.text)
    if (exit !== undefined) tc.argsPreview = `${tc.argsPreview} → exit ${exit}`.trim()
    const proved = isCodingSwarmProveCall(call.arguments) && proveBodyConfirmed(body)
    tc.status = isErr || exit !== 0 ? 'error' : proved ? 'finding' : 'ok'
  } else if (isErr) tc.status = 'error'
  else if (role === 'verification') tc.status = verificationConfirmed(result.text) ? 'finding' : 'ok'
  else if (role === null) tc.status = 'ok'
  if (result.durationMs !== null) tc.durationMs = result.durationMs
  const preview = result.text ? redact(result.text, secrets).slice(0, 1200) : ''
  if (preview) tc.resultPreview = preview.slice(0, 600)
  return tc
}

/** UI preview of one unclipped session turn; `undefined` when it carries no thinking, text, or tool call. */
function previewTurn(turn: SessionTurn, secrets: readonly NamedSecret[]): WorkerSessionTurn | undefined {
  const blocks = (parts: readonly string[]): string | undefined => {
    const kept = parts.filter(p => p.trim()).map(p => redact(p.trim(), secrets))
    return kept.length ? kept.join('\n').slice(0, 1400) : undefined
  }
  const thinking = blocks(turn.thinking)
  const text = blocks(turn.text)
  if (thinking === undefined && text === undefined && turn.toolCalls.length === 0) return undefined
  return {
    turn: turn.turn,
    ...(turn.timestamp !== null ? { timestamp: turn.timestamp } : {}),
    ...(turn.durationMs !== null ? { durationMs: turn.durationMs } : {}),
    ...(thinking !== undefined ? { thinking } : {}),
    ...(text !== undefined ? { text } : {}),
    tools: turn.toolCalls.map(call => previewToolCall(call, secrets)),
  }
}

export function readWorkerSession(storage: Store, runId: string, workerId: string): WorkerSessionData & { unreadableRows: number } {
  const run = storage.run(runId)
  const assignment = storage.runTelemetryRows.assignment(workerId)
  if (!assignment || assignment.runId !== run.id) {
    throw new Error('Worker assignment not found.')
  }

  // Fail closed: an empty keyring (no approved personas) is legitimate, but a keyring that failed to
  // load throws `RedactionUnavailableError` — never render transcripts with `secrets = []`.
  const secrets: NamedSecret[] = requireRedactionKeyring([loadRunPersonaKeyring(storage, run)], 'worker session transcript')

  const sessionId = parseSessionId(assignment.sessionId)
  if (sessionId === null) throw new Error('Worker assignment session id is not a custody token.')
  // An unreadable session DB: never hand back the rows read so far as if they were the transcript.
  const session = unwrapOrThrow(
    createSessionQuery(storage.directory).session(sessionId),
    ({ cause, turnsRead }) => new WorkerSessionUnreadableError(cause, turnsRead),
  )
  const turns: WorkerSessionTurn[] = []
  const unreadableRows = session.kind === 'read' ? session.unreadableRows : 0
  for (const turn of session.kind === 'read' ? session.turns : []) {
    const preview = previewTurn(turn, secrets)
    if (preview !== undefined) turns.push(preview)
  }

  const evidenceRows = storage.runTelemetryRows.assignmentEvidence(assignment.id)

  const artifacts: WorkerShellArtifact[] = []
  for (const ev of evidenceRows) {
    if (ev.operationId === 'assignment') continue
    const row = { id: ev.id, kind: ev.kind, title: ev.title, createdAt: ev.createdAt }
    let raw: string
    try {
      raw = storage.artifact(run.id, ev.id).content
    } catch {
      artifacts.push({ ...row, preview: null })
      continue
    }
    const clean = redact(raw, secrets)
    let command: string | undefined
    let exitStatus: number | undefined
    let stdout: string | undefined
    let stderr: string | undefined
    if (clean.trim().startsWith('{')) {
      try {
        const obj = JSON.parse(clean) as Record<string, unknown>
        if (typeof obj.command === 'string') command = redact(obj.command, secrets)
        if (typeof obj.exitStatus === 'number') exitStatus = obj.exitStatus
        else if (typeof obj.exitCode === 'number') exitStatus = obj.exitCode
        if (typeof obj.stdout === 'string') stdout = redact(obj.stdout, secrets).slice(0, 4000)
        if (typeof obj.stderr === 'string' && obj.stderr.trim()) stderr = redact(obj.stderr, secrets).slice(0, 1500)
      } catch {
        // Non-JSON artifact; use preview fallback below.
      }
    }
    artifacts.push({
      ...row,
      ...(command !== undefined ? { command } : {}),
      ...(exitStatus !== undefined ? { exitStatus } : {}),
      ...(stdout !== undefined ? { stdout } : {}),
      ...(stderr !== undefined ? { stderr } : {}),
      ...(command ? {} : { preview: clean.slice(0, 2400) }),
    })
  }

  return {
    workerId: assignment.id,
    sessionId: assignment.sessionId,
    turns,
    unreadableRows,
    artifacts,
  }
}

const stripMountPrefix = (path: string, prefix: '/repos/' | 'repos/'): string =>
  path.startsWith(prefix) ? path.slice(prefix.length) : path
function trimSlashes(path: string): string {
  let start = 0
  let end = path.length
  while (start < end && path[start] === '/') start++
  while (end > start && path[end - 1] === '/') end--
  return path.slice(start, end)
}

/**
 * Resolve the primary synced repository directory (`<dataDir>/repos/<projectId>/<owner>/<repo>`)
 * for local-lab execution, honoring an optional `labConfig.repo` selector and falling back to
 * `<dataDir>/repos/<projectId>` when no synced `<owner>/<repo>` directory exists.
 */
export function resolvePrimaryLabRepoDir(dataDir: string, projectId: string, preferredRepo?: string): string {
  const repos = mountedRepoReaderPort()
  const baseDir = repos.projectReposDir(dataDir, projectId)
  const mountedRepos = repos.listMountedRepos(baseDir)
  if (!mountedRepos.length) return baseDir

  const wanted = preferredRepo?.trim()
  const normalizedWanted =
    wanted === undefined ? undefined : trimSlashes(stripMountPrefix(wanted, wanted.startsWith('/') ? '/repos/' : 'repos/'))
  if (normalizedWanted) {
    const wantedLower = normalizedWanted.toLowerCase()
    const exact = mountedRepos.find(m => stripMountPrefix(m, '/repos/').toLowerCase() === wantedLower)
    if (exact) return join(baseDir, stripMountPrefix(exact, '/repos/'))
    const byRepoName = mountedRepos.find(m => stripMountPrefix(m, '/repos/').toLowerCase().endsWith(`/${wantedLower}`))
    if (byRepoName) return join(baseDir, stripMountPrefix(byRepoName, '/repos/'))
  }

  const primaryRel = stripMountPrefix(mountedRepos[0]!, '/repos/')
  return primaryRel ? join(baseDir, primaryRel) : baseDir
}
