#!/usr/bin/env node
/**
 * wave-ledger — deterministic cross-room wave-completion ledger (HOST-BOOKKEEPING-AUTOMATIONS: c).
 *
 * A room registers a multi-stream wave once; any later session (post-compaction, other room) asks the ledger whether
 * every stream has landed on the main ref instead of re-deriving it from memory. A wave is `WAVE_COMPLETE` only when
 * 100% of its streams resolve to a landing commit on `--main-ref` (default `origin/main`):
 *   1. merge subject: a merge commit on the main ref's first-parent chain whose subject is `Merge agents/<stream>`
 *      (optionally followed by ` …`, e.g. ` (merge batch)`) or git's default `Merge branch 'agents/<stream>'…`;
 *      the newest such merge is the landing sha;
 *   2. branch ancestry: the tip of `origin/agents/<stream>` (else local `agents/<stream>`) is an ancestor of the main
 *      ref but NOT itself on its first-parent chain; the landing sha is the oldest first-parent commit containing it.
 * A tip that sits on the first-parent chain (a zero-commit branch, or a fast-forward landing) is not attributable to
 * the stream and stays pending (fail closed: never a false `WAVE_COMPLETE`). Git read failures exit 1.
 *
 *   node scripts/wave-ledger.mts register --wave <id> --room <slug> --streams <csv> [--note <text>]
 *   node scripts/wave-ledger.mts status [--repo <dir>] [--main-ref <ref>] [--json]   read-only evaluation
 *   node scripts/wave-ledger.mts check  [--repo <dir>] [--main-ref <ref>] [--json]   evaluation + persist completion
 *   node scripts/wave-ledger.mts mark-replied --wave <id> [--repo <dir>] [--main-ref <ref>]
 *   common: [--state <path>]   (default `${KOVO_STATE_DIR:-~/.config/kovo}/wave-ledger.json`)
 *
 * Output lines (replied waves are never re-alerted): `WAVE_COMPLETE <wave> room=<slug> shas=<sha,…>` (stream order)
 * and `WAVE_PENDING <wave> landed=<k>/<n> room=<slug> missing=<stream,…>`.
 * The ledger is written atomically (same-dir temp + fsync + rename, mode 0600) under an owner-checked file lock;
 * a malformed ledger fails closed instead of being reset. Exit: 0 ok, 1 error / refused, 2 usage.
 */
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { withFileLockSync } from './lib/file-lock.mts'
import { GateGitReadError, gateGitProbe, gateGitRead } from './lib/gate-git.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'

const TAG = 'wave-ledger'
export const WAVE_LEDGER_FILE = 'wave-ledger.json'
export const DEFAULT_MAIN_REF = 'origin/main'
const LEDGER_LOCK = Object.freeze({
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: TAG,
  busyCode: 'EWAVELEDGERLOCKBUSY',
})
/** Identifier grammar for wave ids, room slugs and stream names (git-ref safe; never starts with `-`). */
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._/:-]*$/
const SHA_RE = /^[0-9a-f]{40,64}$/

export interface WaveEntry {
  wave: string
  room: string
  streams: string[]
  note: string | null
  registeredAt: string
  updatedAt: string
  /** First check that saw every stream landed (null while pending). */
  completedAt: string | null
  /** Landing shas in `streams` order, refreshed by every completing check. */
  shas: string[] | null
  repliedAt: string | null
}

export interface WaveLedger {
  version: 1
  waves: Record<string, WaveEntry>
}

export type StreamLanding =
  | {
      readonly stream: string
      readonly landed: true
      readonly sha: string
      readonly via: 'merge_subject' | 'ancestry'
    }
  | { readonly stream: string; readonly landed: false }

/** Injected git boundary: resolves one stream to its landing on the main ref. */
export type StreamLookup = (stream: string) => StreamLanding

export type WaveEvaluation =
  | {
      readonly kind: 'complete'
      readonly wave: string
      readonly room: string
      readonly streams: readonly string[]
      readonly shas: readonly string[]
      readonly landings: readonly StreamLanding[]
    }
  | {
      readonly kind: 'pending'
      readonly wave: string
      readonly room: string
      readonly streams: readonly string[]
      readonly landed: number
      readonly total: number
      readonly missing: readonly string[]
    }
  | {
      readonly kind: 'replied'
      readonly wave: string
      readonly room: string
      readonly repliedAt: string
    }

export class WaveLedgerError extends Error {
  readonly code: string

  constructor(code: string, message: string) {
    super(`${code}: ${message}`)
    this.name = 'WaveLedgerError'
    this.code = code
  }
}

function assertId(kind: string, value: string): void {
  if (!ID_RE.test(value))
    throw new WaveLedgerError(
      'WAVE_LEDGER_BAD_ID',
      `${kind} ${JSON.stringify(value)} is not a valid identifier`,
    )
}

/** `--streams` CSV → trimmed, de-duplicated stream names (an `agents/` prefix is accepted and dropped). */
export function parseStreamsCsv(csv: string): string[] {
  const out: string[] = []
  for (const raw of csv.split(',')) {
    const name = raw.trim().replace(/^agents\//, '')
    if (!name) continue
    assertId('stream', name)
    if (!out.includes(name)) out.push(name)
  }
  if (out.length === 0)
    throw new WaveLedgerError('WAVE_LEDGER_NO_STREAMS', '--streams names no stream')
  return out
}

export const emptyLedger = (): WaveLedger => ({ version: 1, waves: {} })

const isStr = (v: unknown): v is string => typeof v === 'string'
const isNullableStr = (v: unknown): v is string | null => v === null || isStr(v)

function validEntry(id: string, e: unknown): e is WaveEntry {
  if (!e || typeof e !== 'object') return false
  const w = e as Record<string, unknown>
  return (
    w.wave === id &&
    isStr(w.room) &&
    Array.isArray(w.streams) &&
    w.streams.length > 0 &&
    w.streams.every(isStr) &&
    isNullableStr(w.note) &&
    isStr(w.registeredAt) &&
    isStr(w.updatedAt) &&
    isNullableStr(w.completedAt) &&
    (w.shas === null || (Array.isArray(w.shas) && w.shas.every(s => isStr(s) && SHA_RE.test(s)))) &&
    isNullableStr(w.repliedAt)
  )
}

/** Strict parse: any schema violation throws (a corrupt ledger is never silently reset). */
export function parseLedger(text: string, label: string): WaveLedger {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch (err) {
    throw new WaveLedgerError('WAVE_LEDGER_MALFORMED', `${label}: ${(err as Error).message}`)
  }
  const d = doc as Partial<WaveLedger> | null
  if (!d || d.version !== 1 || !d.waves || typeof d.waves !== 'object' || Array.isArray(d.waves))
    throw new WaveLedgerError('WAVE_LEDGER_MALFORMED', `${label}: expected {version:1,waves:{}}`)
  for (const [id, entry] of Object.entries(d.waves))
    if (!validEntry(id, entry))
      throw new WaveLedgerError(
        'WAVE_LEDGER_MALFORMED',
        `${label}: wave ${JSON.stringify(id)} is malformed`,
      )
  return { version: 1, waves: d.waves }
}

export function defaultLedgerPath(env: Record<string, string | undefined> = process.env): string {
  return join(resolveKovoStateDir(env), WAVE_LEDGER_FILE)
}

export function loadLedger(path: string): WaveLedger {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return emptyLedger()
    throw err
  }
  return parseLedger(text, path)
}

/** Atomic publish: same-directory temp (mode 0600, O_EXCL) + fsync + rename. */
export function saveLedger(path: string, ledger: WaveLedger): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const tmp = join(dirname(path), `.${WAVE_LEDGER_FILE}.${randomUUID()}.tmp`)
  const fd = openSync(tmp, 'wx', 0o600)
  try {
    try {
      writeSync(fd, `${JSON.stringify(ledger, null, 2)}\n`)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

/** Read-modify-write under the ledger lock; returns the ledger that was written. */
export function updateLedger(path: string, fn: (fresh: WaveLedger) => WaveLedger): WaveLedger {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  return withFileLockSync(
    path,
    () => {
      const next = fn(loadLedger(path))
      saveLedger(path, next)
      return next
    },
    LEDGER_LOCK,
  )
}

const sameStreams = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])

/** Idempotent register: same streams keep completion/reply state; a changed stream list resets it. */
export function registerWave(
  ledger: WaveLedger,
  input: { wave: string; room: string; streams: readonly string[]; note?: string | null },
  at: string,
): WaveLedger {
  assertId('wave', input.wave)
  assertId('room', input.room)
  if (input.streams.length === 0) throw new WaveLedgerError('WAVE_LEDGER_NO_STREAMS', 'no streams')
  for (const s of input.streams) assertId('stream', s)
  const next = structuredClone(ledger)
  const prev = next.waves[input.wave]
  const keep = prev !== undefined && sameStreams(prev.streams, input.streams)
  next.waves[input.wave] = {
    wave: input.wave,
    room: input.room,
    streams: [...input.streams],
    note: input.note !== undefined ? input.note : (prev?.note ?? null),
    registeredAt: prev?.registeredAt ?? at,
    updatedAt: at,
    completedAt: keep ? prev.completedAt : null,
    shas: keep ? prev.shas : null,
    repliedAt: keep ? prev.repliedAt : null,
  }
  return next
}

export function evaluateWave(entry: WaveEntry, lookup: StreamLookup): WaveEvaluation {
  if (entry.repliedAt !== null)
    return { kind: 'replied', wave: entry.wave, room: entry.room, repliedAt: entry.repliedAt }
  const landings = entry.streams.map(s => lookup(s))
  const missing = landings.filter(l => !l.landed).map(l => l.stream)
  if (missing.length > 0)
    return {
      kind: 'pending',
      wave: entry.wave,
      room: entry.room,
      streams: entry.streams,
      landed: landings.length - missing.length,
      total: landings.length,
      missing,
    }
  const shas = landings.map(l => (l.landed ? l.sha : ''))
  return {
    kind: 'complete',
    wave: entry.wave,
    room: entry.room,
    streams: entry.streams,
    shas,
    landings,
  }
}

/** Waves in registration order (ties by id) — deterministic output. */
export function orderedWaves(ledger: WaveLedger): WaveEntry[] {
  return Object.values(ledger.waves).sort(
    (a, b) => a.registeredAt.localeCompare(b.registeredAt) || a.wave.localeCompare(b.wave),
  )
}

export function evaluateLedger(ledger: WaveLedger, lookup: StreamLookup): WaveEvaluation[] {
  return orderedWaves(ledger).map(e => evaluateWave(e, lookup))
}

/**
 * Persist completions onto a (fresh) ledger. An evaluation is applied only while the wave still has the streams it
 * was evaluated against, so a concurrent re-register is never clobbered.
 */
export function applyEvaluations(
  ledger: WaveLedger,
  evaluations: readonly WaveEvaluation[],
  at: string,
): WaveLedger {
  const next = structuredClone(ledger)
  for (const ev of evaluations) {
    if (ev.kind !== 'complete') continue
    const entry = next.waves[ev.wave]
    if (!entry || entry.repliedAt !== null || !sameStreams(entry.streams, ev.streams)) continue
    entry.completedAt ??= at
    entry.shas = [...ev.shas]
  }
  return next
}

/** Mark a completed wave as notified; it then never appears as ready again. Throws while it is not complete. */
export function markReplied(ledger: WaveLedger, wave: string, at: string): WaveLedger {
  const entry = ledger.waves[wave]
  if (!entry)
    throw new WaveLedgerError(
      'WAVE_LEDGER_UNKNOWN_WAVE',
      `wave ${JSON.stringify(wave)} is not registered`,
    )
  if (entry.repliedAt !== null) return ledger
  if (entry.completedAt === null || entry.shas === null)
    throw new WaveLedgerError(
      'WAVE_LEDGER_NOT_COMPLETE',
      `wave ${JSON.stringify(wave)} has not completed`,
    )
  const next = structuredClone(ledger)
  next.waves[wave].repliedAt = at
  return next
}

/** Completed, not-yet-replied waves (the alert list). */
export function readyWaves(ledger: WaveLedger): WaveEntry[] {
  return orderedWaves(ledger).filter(
    e => e.completedAt !== null && e.shas !== null && e.repliedAt === null,
  )
}

/** One output line per evaluation; replied waves emit nothing (never re-alert). */
export function formatEvaluation(ev: WaveEvaluation): string | null {
  if (ev.kind === 'replied') return null
  if (ev.kind === 'complete')
    return `WAVE_COMPLETE ${ev.wave} room=${ev.room} shas=${ev.shas.join(',')}`
  return `WAVE_PENDING ${ev.wave} landed=${ev.landed}/${ev.total} room=${ev.room} missing=${ev.missing.join(',')}`
}

/** `Merge agents/<s>[ …]` or `Merge branch 'agents/<s>'[ …]` — exact stream boundary, never a name prefix. */
export function subjectLandsStream(subject: string, stream: string): boolean {
  for (const head of [`Merge agents/${stream}`, `Merge branch 'agents/${stream}'`])
    if (subject === head || subject.startsWith(`${head} `)) return true
  return false
}

/** Real git boundary over one repo + main ref (one first-parent log read, then per-stream probes). */
export function createGitLookup(repo: string, mainRef: string): StreamLookup {
  const mainSha = gateGitRead(repo, [
    'rev-parse',
    '--verify',
    '--quiet',
    `${mainRef}^{commit}`,
  ]).trim()
  const chain: { sha: string; merge: boolean; subject: string }[] = []
  for (const line of gateGitRead(repo, [
    'log',
    '--first-parent',
    '--format=%H%x09%P%x09%s',
    mainSha,
  ]).split('\n')) {
    if (!line) continue
    const [sha, parents = '', ...rest] = line.split('\t')
    chain.push({ sha, merge: parents.trim().split(' ').length >= 2, subject: rest.join('\t') })
  }
  const chainIndex = new Map(chain.map((c, i) => [c.sha, i]))
  const viaAncestry = (stream: string): string | null => {
    for (const ref of [`refs/remotes/origin/agents/${stream}`, `refs/heads/agents/${stream}`]) {
      const probe = gateGitProbe(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
      if (!probe.ok) continue
      const tip = probe.stdout.trim()
      if (chainIndex.has(tip)) return null
      if (!gateGitProbe(repo, ['merge-base', '--is-ancestor', tip, mainSha]).ok) continue
      let oldest = -1
      for (const sha of gateGitRead(repo, [
        'rev-list',
        '--ancestry-path',
        `${tip}..${mainSha}`,
      ]).split('\n')) {
        const i = chainIndex.get(sha)
        if (i !== undefined && i > oldest) oldest = i
      }
      return oldest >= 0 ? chain[oldest].sha : null
    }
    return null
  }
  return stream => {
    const merge = chain.find(c => c.merge && subjectLandsStream(c.subject, stream))
    if (merge) return { stream, landed: true, sha: merge.sha, via: 'merge_subject' }
    const sha = viaAncestry(stream)
    return sha ? { stream, landed: true, sha, via: 'ancestry' } : { stream, landed: false }
  }
}

const USAGE =
  'usage: wave-ledger.mts <register|status|check|mark-replied> [--state <path>] [--repo <dir>] [--main-ref <ref>]\n' +
  '  register --wave <id> --room <slug> --streams <csv> [--note <text>]\n' +
  '  status|check [--json]        mark-replied --wave <id>\n'

class UsageError extends Error {}

function required(values: Record<string, unknown>, name: string): string {
  const v = values[name]
  if (typeof v !== 'string' || !v.trim()) throw new UsageError(`--${name} is required`)
  return v.trim()
}

function evaluationJson(ev: WaveEvaluation): Record<string, unknown> {
  if (ev.kind !== 'complete') return { ...ev }
  return { ...ev, landings: ev.landings.map(l => ({ ...l })) }
}

export function main(
  argv: readonly string[],
  env: Record<string, string | undefined> = process.env,
): number {
  const out = (s: string) => process.stdout.write(`${s}\n`)
  let parsed
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      strict: true,
      options: {
        state: { type: 'string' },
        repo: { type: 'string' },
        'main-ref': { type: 'string' },
        wave: { type: 'string' },
        room: { type: 'string' },
        streams: { type: 'string' },
        note: { type: 'string' },
        json: { type: 'boolean', default: false },
        help: { type: 'boolean', default: false },
      },
    })
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n${USAGE}`)
    return 2
  }
  const { values, positionals } = parsed
  if (values.help) {
    out(USAGE.trimEnd())
    return 0
  }
  const cmd = positionals[0]
  if (
    positionals.length !== 1 ||
    !['register', 'status', 'check', 'mark-replied'].includes(cmd ?? '')
  ) {
    process.stderr.write(`${TAG}: expected exactly one subcommand\n${USAGE}`)
    return 2
  }
  const statePath = resolve(values.state?.trim() || defaultLedgerPath(env))
  const repo = resolve(values.repo?.trim() || process.cwd())
  const mainRef = values['main-ref']?.trim() || DEFAULT_MAIN_REF
  const now = () => new Date().toISOString()
  try {
    if (cmd === 'register') {
      const wave = required(values, 'wave')
      const room = required(values, 'room')
      const streams = parseStreamsCsv(required(values, 'streams'))
      const ledger = updateLedger(statePath, fresh =>
        registerWave(fresh, { wave, room, streams, note: values.note ?? undefined }, now()),
      )
      const e = ledger.waves[wave]
      out(`WAVE_REGISTERED ${wave} room=${e.room} streams=${e.streams.join(',')}`)
      return 0
    }
    if (cmd === 'mark-replied') {
      const wave = required(values, 'wave')
      const snapshot = loadLedger(statePath)
      const entry = snapshot.waves[wave]
      if (!entry)
        throw new WaveLedgerError(
          'WAVE_LEDGER_UNKNOWN_WAVE',
          `wave ${JSON.stringify(wave)} is not registered`,
        )
      const ev =
        entry.repliedAt === null ? evaluateWave(entry, createGitLookup(repo, mainRef)) : null
      if (ev?.kind === 'pending') {
        out(formatEvaluation(ev) ?? '')
        throw new WaveLedgerError(
          'WAVE_LEDGER_NOT_COMPLETE',
          `wave ${JSON.stringify(wave)} has not completed`,
        )
      }
      const ledger = updateLedger(statePath, fresh =>
        markReplied(applyEvaluations(fresh, ev ? [ev] : [], now()), wave, now()),
      )
      const e = ledger.waves[wave]
      out(`WAVE_REPLIED ${wave} room=${e.room} shas=${(e.shas ?? []).join(',')}`)
      return 0
    }
    const snapshot = loadLedger(statePath)
    const pendingWork = Object.values(snapshot.waves).some(e => e.repliedAt === null)
    // Every wave replied (or none registered): evaluateWave never consults git, so no repo is required.
    const lookup: StreamLookup = pendingWork
      ? createGitLookup(repo, mainRef)
      : stream => {
          throw new WaveLedgerError('WAVE_LEDGER_INTERNAL', `unexpected lookup of ${stream}`)
        }
    const evaluations = evaluateLedger(snapshot, lookup)
    if (cmd === 'check' && evaluations.some(e => e.kind === 'complete'))
      updateLedger(statePath, fresh => applyEvaluations(fresh, evaluations, now()))
    if (values.json) {
      out(
        JSON.stringify(
          {
            ok: true,
            ledger: statePath,
            mainRef,
            ready: evaluations.filter(e => e.kind === 'complete').map(evaluationJson),
            pending: evaluations.filter(e => e.kind === 'pending').map(evaluationJson),
            replied: evaluations.filter(e => e.kind === 'replied').map(evaluationJson),
          },
          null,
          2,
        ),
      )
    } else {
      for (const ev of evaluations) {
        const line = formatEvaluation(ev)
        if (line) out(line)
      }
    }
    return 0
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`${TAG}: ${err.message}\n${USAGE}`)
      return 2
    }
    if (err instanceof WaveLedgerError || err instanceof GateGitReadError) {
      process.stderr.write(`${TAG}: FAIL ${err.message}\n`)
      return 1
    }
    throw err
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main(process.argv.slice(2))
