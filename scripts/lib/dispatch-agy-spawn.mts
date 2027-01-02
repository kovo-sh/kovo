/** The agy child process of dispatch-agy.mts: one memory-capped spawn, and the JSON result document it prints. */
import type { ChildProcessByStdio, SpawnOptions } from 'node:child_process'
import type { Readable } from 'node:stream'
import { capInvocation } from './child-mem-cap.mts'

type Env = Record<string, string | undefined>
type LogSink = { write(chunk: string): unknown }
type AgyChild = ChildProcessByStdio<null, Readable, Readable>
export type SpawnImpl = (bin: string, argv: string[], opts: SpawnOptions) => AgyChild

export type AgyTokens = { in: number | null; out: number | null }
export type AgyOutput = {
  text: string | null
  tokens: AgyTokens
  error: string | null
}

const NO_TOKENS: AgyTokens = Object.freeze({ in: null, out: null })
const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object'
const count = (v: unknown) => (Number.isInteger(v) && Number(v) >= 0 ? Number(v) : null)
const sum = (xs: Array<number | null>) =>
  xs.some(x => x !== null) ? xs.reduce<number>((a, x) => a + (x ?? 0), 0) : null

/**
 * Token counts of one agy result document, from whichever usage block the CLI emitted: `usage` (input_tokens /
 * output_tokens), Gemini `usageMetadata` (promptTokenCount / candidatesTokenCount), or per-model
 * `stats.models.<id>.tokens` (prompt / candidates, summed). Absent counts stay null (`-` in the DONE line).
 */
export function agyTokenUsage(doc: Record<string, unknown>): AgyTokens {
  const u = isObj(doc.usage) ? doc.usage : null
  if (u && (count(u.input_tokens) !== null || count(u.output_tokens) !== null))
    return { in: count(u.input_tokens), out: count(u.output_tokens) }
  const m = isObj(doc.usageMetadata) ? doc.usageMetadata : null
  if (m) return { in: count(m.promptTokenCount), out: count(m.candidatesTokenCount) }
  const models = isObj(doc.stats) && isObj(doc.stats.models) ? Object.values(doc.stats.models) : []
  const tokens = models.map(x => (isObj(x) && isObj(x.tokens) ? x.tokens : {}))
  if (!tokens.length) return NO_TOKENS
  return {
    in: sum(tokens.map(t => count(t.prompt))),
    out: sum(tokens.map(t => count(t.candidates))),
  }
}

/** Comma-joined tool names headless agy auto-denied (`denied_actions[].action`, else display_name), or null. */
function deniedActions(v: unknown): string | null {
  const name = (a: unknown) => (isObj(a) ? (a.action ?? a.display_name) : null)
  const names = (Array.isArray(v) ? v : []).map(a => String(name(a) ?? 'unknown'))
  const safe = [...new Set(names.map(n => n.replace(/[^\w.-]/g, '_')))]
  return safe.length ? safe.join(',') : null
}

/**
 * Parse `agy -p --output-format json` stdout: one JSON result document (`{ result, is_error, usage }`; an event array
 * folds to its last element). Unparseable output is an error, never an empty success; an empty response with
 * `denied_actions` is `agy-permission-denied:<actions>`.
 */
export function parseAgyJsonOutput(stdout: string): AgyOutput {
  const raw = String(stdout ?? '').trim()
  const fail = (error: string): AgyOutput => ({ text: null, tokens: NO_TOKENS, error })
  if (!raw) return fail('agy-empty-output')
  let doc: unknown
  try {
    doc = JSON.parse(raw)
  } catch {
    return fail('agy-unparseable-output')
  }
  const last = Array.isArray(doc) ? doc.at(-1) : doc
  if (!last || typeof last !== 'object') return fail('agy-unparseable-output')
  const r = last as Record<string, unknown>
  const text =
    typeof r.result === 'string' ? r.result : typeof r.response === 'string' ? r.response : null
  const denied = text ? null : deniedActions(r.denied_actions)
  const error =
    r.is_error === true
      ? String(text ?? r.error ?? 'agy-turn-failed').split('\n')[0]
      : denied && `agy-permission-denied:${denied}`
  return { text: error ? null : text, tokens: agyTokenUsage(r), error }
}

export type SpawnResult = {
  code: number | null
  spawnError: string | null
  /** The memory cap that killed the session (child-mem-cap.mts `finish`), else null. */
  memKill: string | null
  aborted: boolean
  out: AgyOutput
}

/** One agy process under the worker memory cap: its session's commands share the cap, and one that hits it dies alone. */
export function spawnAgy(o: {
  bin: string
  argv: string[]
  cwd: string
  env: Env
  signal?: AbortSignal
  spawnImpl: SpawnImpl
  sink: LogSink
}): Promise<SpawnResult> {
  const {
    command,
    args,
    env,
    track,
    finish: finishCap,
  } = capInvocation(
    { command: o.bin, args: o.argv, env: o.env },
    { role: 'agy', cwd: o.cwd, hostEnv: o.env, capKills: 'command' },
  )
  return new Promise(settle => {
    let stdout = ''
    let done = false
    let child: AgyChild | undefined
    const onAbort = () => child?.kill('SIGTERM')
    const finish = (
      code: number | null,
      signal: NodeJS.Signals | null,
      spawnError: string | null = null,
    ) => {
      if (done) return
      done = true
      o.signal?.removeEventListener('abort', onAbort)
      const aborted = Boolean(o.signal?.aborted)
      const memKill = finishCap({ exitCode: code, signal })
      settle({ code, spawnError, memKill, aborted, out: parseAgyJsonOutput(stdout) })
    }
    const errCode = (e: unknown, d: string) => String((e as { code?: string })?.code ?? d)
    try {
      child = o.spawnImpl(command, args, {
        cwd: o.cwd,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
    } catch (err) {
      finish(null, null, errCode(err, 'spawn-throw'))
      return
    }
    track()
    const c = child
    o.signal?.addEventListener('abort', onAbort, { once: true })
    if (o.signal?.aborted) onAbort()
    c.stdout.setEncoding('utf8')
    c.stdout.on('data', (chunk: string) => {
      o.sink.write(chunk)
      stdout += chunk
    })
    c.stderr.on('data', (chunk: Buffer) => o.sink.write(String(chunk)))
    c.on('error', err => finish(null, null, errCode(err, 'spawn-error')))
    c.on('close', (code, signal) => finish(code, signal))
  })
}
