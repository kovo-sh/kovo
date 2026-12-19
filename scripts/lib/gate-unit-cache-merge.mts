/**
 * Gate unit cache host merge (GATE-CACHE-S2b-1): folds one unit run's streamed per-process records
 * (`unit-<pid>-<thread>.jsonl`, written by `scripts/lib/gate-unit-cache-tracer-hooks.mts`) into one `Trace`.
 *
 * Fail closed: a torn / unknown / misnamed record, a root without its `start`, any process without its clean-exit
 * `end`, a spawned node child / Worker that never started the tracer, and a loopback connect to a port no process of
 * the unit bound all taint the unit. Taints the processes reported themselves come first (they name the cause).
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Read, Runtime, Taint, Trace } from './gate-unit-cache.mts'
import { hostFactDigest, isHostFact } from './gate-unit-cache-host-paths.mts'
import type { TracedRead, UnitTraceLine } from './gate-unit-cache-tracer-hooks.mts'
import { UNIT_RECORD_PREFIX, UNIT_RECORD_SUFFIX, UNIT_TRACE_VERSION } from './test-import-trace.mts'

/** Per-session host facts: clean git-tracked paths, kernel members, `<bin> --version` and node binary identities. */
export interface HostFacts {
  readonly root: string
  readonly kernel: ReadonlySet<string>
  trackedClean: ReadonlySet<string> | null
  readonly versions: Map<string, string | null>
  /** sha256 of each node binary a traced root reported running (hashed once per session). */
  readonly binaries: Map<string, string>
}

function binaryDigest(h: HostFacts, exec: string): string {
  let d = h.binaries.get(exec)
  if (d === undefined)
    h.binaries.set(exec, (d = createHash('sha256').update(readFileSync(exec)).digest('hex')))
  return d
}

export function binVersion(h: HostFacts, bin: string): string | null {
  if (!h.versions.has(bin)) {
    const r = spawnSync(bin, ['--version'], { encoding: 'utf8' })
    h.versions.set(bin, r.status === 0 ? r.stdout.trim() : null)
  }
  return h.versions.get(bin) ?? null
}

/**
 * Tracked paths whose worktree copy equals the index and HEAD. A dirty tracked path is labelled `untracked`: its
 * read is keyed by the worktree bytes alone, never by an object id. No git (or a failing `git status`): none.
 */
function trackedClean(h: HostFacts): ReadonlySet<string> {
  if (h.trackedClean === null) {
    const git = (args: readonly string[]) =>
      spawnSync('git', ['-C', h.root, ...args], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 })
    const files = git(['ls-files', '-z'])
    const dirty = git(['status', '--porcelain=v1', '-z', '--untracked-files=no', '--no-renames'])
    const dirtyPaths = new Set(
      dirty.stdout
        .split('\0')
        .filter(Boolean)
        .map(l => l.slice(3)),
    )
    h.trackedClean =
      files.status === 0 && dirty.status === 0
        ? new Set(files.stdout.split('\0').filter(p => p !== '' && !dirtyPaths.has(p)))
        : new Set()
  }
  return h.trackedClean
}

const TRACED_READ_KINDS = new Set<TracedRead['kind']>([
  'file',
  'absent',
  'dir',
  'env',
  'spawn',
  'host',
])
const TAINT_KINDS = new Set<Taint['kind']>([
  'worker_or_child_no_handshake',
  'untraced_child',
  'native_addon',
  'network',
  'outside_tree',
  'untraced_read',
  'trace_write_failed',
])

interface ProcRecord {
  token: string | null
  runtime: { readonly node: string; readonly exec: string } | null
  ended: boolean
  cpuMs: number
  reads: TracedRead[]
  readonly taints: Taint[]
  readonly spawned: string[]
  readonly listens: number[]
  readonly connects: number[]
}

const hasKind = (x: unknown, known: ReadonlySet<string>): boolean =>
  typeof x === 'object' && x !== null && known.has((x as { kind: string }).kind)

/** One record file's lines, or why it cannot be trusted. */
function parseRecord(text: string): ProcRecord | string {
  const rec: ProcRecord = {
    token: null,
    runtime: null,
    ended: false,
    cpuMs: 0,
    reads: [],
    taints: [],
    spawned: [],
    listens: [],
    connects: [],
  }
  const lines = text.split('\n')
  if (lines.at(-1) !== '') return 'torn'
  for (const [i, raw] of lines.slice(0, -1).entries()) {
    let l: UnitTraceLine
    try {
      l = JSON.parse(raw) as UnitTraceLine
    } catch (err) {
      return `torn:${(err as Error).name}`
    }
    if ((i === 0) !== (l.t === 'start')) return 'no_start'
    switch (l.t) {
      case 'start':
        if (l.v !== UNIT_TRACE_VERSION || typeof l.pid !== 'number') return 'unknown_version'
        rec.token = l.token
        if (typeof l.node === 'string' && typeof l.exec === 'string')
          rec.runtime = { node: l.node, exec: l.exec }
        break
      case 'token':
        rec.token ??= l.token
        break
      case 'read':
        if (!hasKind(l.read, TRACED_READ_KINDS)) return 'unknown_read'
        rec.reads.push(l.read)
        break
      case 'taint':
        if (!hasKind(l.taint, TAINT_KINDS)) return 'unknown_taint'
        rec.taints.push(l.taint)
        break
      case 'spawned':
        rec.spawned.push(l.token)
        break
      case 'listen':
        rec.listens.push(l.port)
        break
      case 'connect':
        rec.connects.push(l.port)
        break
      case 'env_rebase':
        rec.reads = rec.reads.filter(r => r.kind !== 'env')
        break
      case 'end':
        rec.ended = true
        rec.cpuMs = typeof l.cpuMs === 'number' ? l.cpuMs : 0
        break
      default:
        return 'unknown_line'
    }
  }
  return lines.length > 1 ? rec : 'empty'
}

/** Merge every process record of one unit run (`rootToken`: the root process's handshake). */
export function mergeTrace(h: HostFacts, dir: string, rootToken: string): Trace {
  const reported: Taint[] = []
  const structural: Taint[] = []
  const records: ProcRecord[] = []
  for (const f of readdirSync(dir)) {
    if (!f.startsWith(UNIT_RECORD_PREFIX) || !f.endsWith(UNIT_RECORD_SUFFIX)) {
      structural.push({ kind: 'trace_write_failed', detail: `torn:${f}` })
      continue
    }
    const r = parseRecord(readFileSync(join(dir, f), 'utf8'))
    if (typeof r === 'string') structural.push({ kind: 'trace_write_failed', detail: `${r}:${f}` })
    else records.push(r)
  }
  const started = new Set(records.map(r => r.token))
  const root = records.find(r => r.token === rootToken)
  if (root === undefined) structural.push({ kind: 'trace_write_failed', detail: 'no_root_record' })
  else if (root.runtime === null)
    structural.push({ kind: 'trace_write_failed', detail: 'no_root_runtime' })
  if (records.some(r => r.spawned.some(t => !started.has(t))))
    structural.push({ kind: 'worker_or_child_no_handshake', phase: 'start' })
  if (records.some(r => !r.ended))
    structural.push({ kind: 'worker_or_child_no_handshake', phase: 'exit' })
  const listens = new Set(records.flatMap(r => r.listens))
  for (const port of new Set(records.flatMap(r => r.connects)))
    if (!listens.has(port)) structural.push({ kind: 'network', addr: `loopback-unbound:${port}` })
  for (const r of records) reported.push(...r.taints)
  const cpuMs = records.reduce((s, r) => s + r.cpuMs, 0)
  const reads = new Map<string, Read>()
  for (const tr of records.flatMap(r => r.reads)) {
    const read = toRead(h, tr)
    if (read === null)
      structural.push({
        kind: 'trace_write_failed',
        detail: tr.kind === 'spawn' ? `spawn_identity:${tr.bin}` : `${tr.kind}_identity`,
      })
    else reads.set(JSON.stringify(read), read)
  }
  const taints = new Map([...reported, ...structural].map(t => [JSON.stringify(t), t]))
  if (taints.size > 0 || !root?.runtime)
    return { kind: 'tainted', taints: [...taints.values()], cpuMs }
  let runtime: Runtime
  try {
    runtime = { node: root.runtime.node, binary: binaryDigest(h, root.runtime.exec) }
  } catch (err) {
    const detail = `runtime_unreadable:${(err as NodeJS.ErrnoException).code ?? 'error'}`
    return { kind: 'tainted', taints: [{ kind: 'trace_write_failed', detail }], cpuMs }
  }
  return { kind: 'clean', reads: [...reads.values()], cpuMs, runtime }
}

function toRead(h: HostFacts, r: TracedRead): Read | null {
  switch (r.kind) {
    case 'file':
      return {
        kind: trackedClean(h).has(r.path) ? 'blob' : 'untracked',
        path: r.path,
        digest: r.digest,
      }
    case 'spawn': {
      const version = binVersion(h, r.bin)
      return version === null ? null : { kind: 'spawn', bin: r.bin, version }
    }
    case 'host':
      // A torn / foreign fact name never keys a read: the host only re-derives the facts it knows.
      return isHostFact(r.fact)
        ? { kind: 'host', fact: r.fact, digest: hostFactDigest(r.fact) }
        : null
    case 'absent':
    case 'dir':
    case 'env':
      return r
    default:
      return r satisfies never
  }
}

/** A read's identity (what was read, not what it held): the trace-diff falsifier's unit of comparison. */
export function readIdentity(r: Read): string {
  switch (r.kind) {
    case 'env':
      return `env:${r.name}`
    case 'spawn':
      return `spawn:${r.bin}`
    case 'host':
      return `host:${r.fact}`
    case 'dir':
      return `dir:${r.deep ? 'deep' : 'list'}:${r.path}`
    case 'blob':
    case 'untracked':
    case 'absent':
      return `path:${r.path}`
    default:
      return r satisfies never
  }
}
