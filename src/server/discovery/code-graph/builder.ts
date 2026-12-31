/**
 * Code-graph builder: shared bounded repo walk (`buildRepoSourceIndex`: gitignore-aware, symlink-free, secret paths
 * dropped) -> parallel `worker_threads` Tree-sitter extraction -> one SQLite transaction (files, defs, calls,
 * header refs, typed bindings, imports, `name_counts`, resolved `call_edges`) -> indexes / views ->
 * `journal_mode=DELETE` -> atomic rename onto `dbPath`. Every path the walk or the parser left out is recorded (`coverage_gaps` view), never silent:
 * one bad file costs that file, not the graph.
 */
import { mkdirSync, renameSync, rmSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { basename, dirname, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { DatabaseSync } from 'node:sqlite'
import { Worker } from 'node:worker_threads'
import { resolveDataAccessObligationScanBudgets } from '../../core/budgets/run-safety-budgets-whitebox.ts'
import {
  ContractViolationError,
  currentContractScope,
  invariant,
  recordRelayedViolation,
  type ContractScope,
} from '../../core/contracts/index.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { PLAIN_STEP, type Turn0Timeline } from '../../observability/turn0-timeline.ts'
import { resolveAppAsset } from '../../runtime/app-paths.ts'
import { buildRepoSourceIndex } from '../repo-walk.ts'
import { codeGraphFailureReason } from './failure-reason.ts'
import { grammarForExt, GrammarExtSet } from './grammar-fields.ts'
import { CallResolver, ImportPathResolver, type IndexedCall } from './resolve.ts'
import {
  ARGUMENT_FUNCTIONS_KEY,
  argumentFunctionsJson,
  CODE_GRAPH_INDEX_SQL,
  CODE_GRAPH_SCHEMA_SQL,
} from './schema.ts'
import { WORKER_SHARD_CONSERVED } from './shard-contract.ts'
import type { BuildStats, ExtractedFile, ShardItem, ShardMessage, SkippedPath } from './types.ts'

const WORKER_ENTRY = 'src/server/discovery/code-graph/worker-entry.ts'

/** Shared state of one parallel parse: results, per-file failures, and the live threads (terminated on a fatal error). */
interface ParsePool {
  readonly files: ExtractedFile[]
  readonly skipped: SkippedPath[]
  readonly live: Set<Worker>
  /** The run's contract scope at the build's start: a thread's `message` event has no ambient one of its own. */
  readonly scope: ContractScope | null
  /** Worker threads whose files were all accounted for. */
  conserved: number
  stopped: boolean
}

export function openParsePool(): ParsePool {
  const scope = currentContractScope()
  return { files: [], skipped: [], live: new Set(), scope, conserved: 0, stopped: false }
}

/**
 * What the builder knows of one live thread. `death` is separate from the phase: after a busy spell the `error` event can
 * be handled before messages the thread had already sent, so those still count.
 */
type ParserThread = { readonly settled: number } & (
  | {
      readonly phase: 'starting' | 'parsing'
      readonly death: { readonly by: 'exit' } | { readonly by: 'error'; readonly reason: string }
    }
  | { readonly phase: 'file_failed' }
  | { readonly phase: 'fatal'; readonly error: Error }
)

/**
 * Parse a prefix of `shard` in one worker and resolve with how many files it settled (always >= 1). A file that throws,
 * or that was in flight when the thread died (memory limit, WASM abort), settles as a `parse_failed` skip. Only a worker
 * that dies before `ready` rejects: that is the parser install, not the repository. So does one whose runtime contract
 * tripped, once the violation is recorded in the run's scope.
 */
export function runWorker(shard: readonly ShardItem[], pool: ParsePool): Promise<number> {
  return new Promise((res, rej) => {
    const w = new Worker(resolveAppAsset(WORKER_ENTRY, import.meta.url), { workerData: { shard } })
    pool.live.add(w)
    let thread: ParserThread = { phase: 'starting', settled: 0, death: { by: 'exit' } }
    const settle = (): void => void (thread = { ...thread, settled: thread.settled + 1 })
    const skipInFlight = (detail: string): void => {
      pool.skipped.push({ path: shard[thread.settled]!.rel, reason: 'parse_failed', detail })
      settle()
    }
    const fail = (error: Error): void => {
      if (thread.phase !== 'fatal') thread = { phase: 'fatal', settled: thread.settled, error }
    }
    w.on('message', (raw: unknown) => {
      const breach = recordRelayedViolation(raw, pool.scope)
      if (breach !== null) {
        if (breach.severity !== 'diagnostic') fail(new ContractViolationError(breach))
        return
      }
      const msg = raw as ShardMessage
      switch (msg.kind) {
        case 'ready':
          if (thread.phase === 'starting') thread = { ...thread, phase: 'parsing' }
          return
        case 'file':
          pool.files.push(msg.file)
          settle()
          return
        case 'file_failed':
          skipInFlight(msg.reason)
          if (thread.phase !== 'fatal') thread = { phase: 'file_failed', settled: thread.settled }
          return
        case 'worker_failed':
          fail(new Error(`code-graph parser worker failed: ${msg.reason}`, { cause: msg.stack }))
          return
        default:
          assertNever(msg, 'code-graph shard message')
      }
    })
    w.once('error', err => {
      if (thread.phase === 'starting' || thread.phase === 'parsing')
        thread = { ...thread, death: { by: 'error', reason: codeGraphFailureReason(err) } }
    })
    // `exit` follows every message and the `error` event, so the shard is accounted for once, here.
    w.once('exit', code => {
      pool.live.delete(w)
      if (pool.stopped) return rej(new Error('code-graph parse stopped'))
      if (thread.phase === 'fatal') return rej(thread.error)
      if (thread.phase !== 'file_failed') {
        const { phase, settled, death } = thread
        const cause = death.by === 'error' ? death.reason : `parser worker exited with code ${code}`
        if (phase === 'starting') return rej(new Error(`code-graph parser worker failed: ${cause}`))
        if (settled < shard.length) skipInFlight(cause)
      }
      pool.conserved++
      res(thread.settled)
    })
  })
}

async function runShard(shard: readonly ShardItem[], pool: ParsePool): Promise<void> {
  for (let rest = shard; rest.length > 0;) rest = rest.slice(await runWorker(rest, pool))
}

/**
 * Round-robin shards, one per available core (never more shards than files). An abort terminates every live thread, so
 * a parse that never finishes still settles (rejects with the signal's reason).
 */
async function parseAll(
  items: readonly ShardItem[],
  signal: AbortSignal | null,
): Promise<Pick<ParsePool, 'files' | 'skipped' | 'conserved'>> {
  const k = Math.min(availableParallelism(), items.length)
  const shards: ShardItem[][] = Array.from({ length: k }, () => [])
  items.forEach((f, i) => shards[i % k]!.push(f))
  const pool = openParsePool()
  const stop = (): Promise<unknown> => {
    pool.stopped = true
    return Promise.all([...pool.live].map(w => w.terminate()))
  }
  const onAbort = (): void => void stop()
  signal?.addEventListener('abort', onAbort, { once: true })
  try {
    await Promise.all(shards.map(s => runShard(s, pool)))
  } catch (err) {
    await stop()
    signal?.throwIfAborted() // the abort, not the terminated thread, is the cause
    throw err
  } finally {
    signal?.removeEventListener('abort', onAbort)
  }
  const settled = pool.files.length + pool.skipped.length
  const facts = { settled, given: items.length }
  invariant(WORKER_SHARD_CONSERVED, settled === items.length, facts, pool.scope)
  const [first] = pool.skipped
  if (first && pool.files.length === 0)
    throw new Error(
      `none of ${items.length} source file(s) could be parsed (${first.path}: ${first.detail})`,
    )
  pool.files.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0))
  return pool
}

interface InsertCounts {
  defs: number
  calls: number
  headerRefs: number
  callEdges: number
}

function insertAll(db: DatabaseSync, parsed: readonly ExtractedFile[], counts: InsertCounts): void {
  const insFile = db.prepare(
    'INSERT INTO files (path, grammar, lines, sha1, parse_errors) VALUES (?, ?, ?, ?, ?)',
  )
  const insDef = db.prepare(
    `INSERT INTO defs (file_id, parent_id, path, name, name_via, qualname, owner, is_local, kind, callable,
       start_line, line, end_line) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
  const insCall = db.prepare(
    `INSERT INTO calls (file_id, caller_id, line, callee, receiver, receiver_kind, receiver_name, node_type)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  )
  const insHref = db.prepare(
    'INSERT INTO header_refs (def_id, role, head, via, line) VALUES (?, ?, ?, ?, ?)',
  )
  const insBind = db.prepare(
    'INSERT INTO typed_bindings (scope_id, name, type_head, line) VALUES (?, ?, ?, ?)',
  )
  const insImp = db.prepare(
    'INSERT INTO imports (file_id, line, bound, specifier, resolved_file_id) VALUES (?, ?, ?, ?, ?)',
  )
  const insNc = db.prepare(
    'INSERT INTO name_counts (name, owned, target_id, cnt) VALUES (?, ?, ?, ?)',
  )
  const insEdge = db.prepare(
    'INSERT INTO call_edges (caller_id, call_id, target_id, tier, rank, n) VALUES (?, ?, ?, ?, ?, ?)',
  )

  const fileIdByPath = new Map<string, number>()
  for (const f of parsed) {
    const info = insFile.run(f.relPath, f.grammar, f.lines, f.sha1, f.parseErrors)
    fileIdByPath.set(f.relPath, Number(info.lastInsertRowid))
  }
  const importPaths = new ImportPathResolver(new Set(fileIdByPath.keys()))
  const resolver = new CallResolver()
  const allCalls: IndexedCall[] = []
  const callableNames = new Set<string>()
  for (const f of parsed) for (const d of f.defs) if (d.callable === 1) callableNames.add(d.name)

  for (const f of parsed) {
    const fid = fileIdByPath.get(f.relPath)!
    const ids: number[] = []
    for (const d of f.defs) {
      const pid = d.parentLocalId === null ? null : ids[d.parentLocalId]!
      const id = Number(
        insDef.run(
          fid,
          pid,
          f.relPath,
          d.name,
          d.nameVia,
          d.qualname,
          d.owner,
          d.isLocal,
          d.nodeType,
          d.callable,
          d.startLine,
          d.nameLine,
          d.endLine,
        ).lastInsertRowid,
      )
      ids.push(id)
      resolver.addDef({
        id,
        fid,
        pid,
        name: d.name,
        owner: d.owner,
        isLocal: d.isLocal,
        startLine: d.startLine,
        endLine: d.endLine,
      })
    }
    counts.defs += f.defs.length
    for (const c of f.calls) {
      // A bare-name argument is a callback reference only if it can name a callable; the rest are data (`req`, `id`).
      if (c.nodeType === 'arg_ref' && c.receiverKind === 'none' && !callableNames.has(c.callee))
        continue
      counts.calls++
      const cid = c.callerLocalId === null ? null : ids[c.callerLocalId]!
      const info = insCall.run(
        fid,
        cid,
        c.line,
        c.callee,
        c.receiver,
        c.receiverKind,
        c.receiverName,
        c.nodeType,
      )
      allCalls.push({
        id: Number(info.lastInsertRowid),
        fid,
        cid,
        line: c.line,
        callee: c.callee,
        receiverKind: c.receiverKind,
        receiverName: c.receiverName,
      })
    }
    for (const h of f.headerRefs) {
      const did = ids[h.defLocalId]!
      insHref.run(did, h.role, h.head, h.via, h.line)
      if (h.role === 'heritage') resolver.addHeritage(resolver.def(did).name, h.head)
    }
    counts.headerRefs += f.headerRefs.length
    for (const b of f.typedBindings) {
      const sid = ids[b.scopeLocalId]!
      insBind.run(sid, b.name, b.typeHead, b.line)
      resolver.addBinding(sid, b.name, b.typeHead)
    }
    for (const im of f.imports) {
      const resolvedPath = importPaths.resolve(f.relPath, im.specifier)
      const rfid = resolvedPath === null ? null : (fileIdByPath.get(resolvedPath) ?? null)
      insImp.run(fid, im.line, im.bound, im.specifier, rfid)
      if (rfid !== null) resolver.addImport(fid, im.bound, rfid)
    }
  }
  for (const [k, list] of resolver.byNameOwned) {
    const sep = k.lastIndexOf('\0')
    insNc.run(k.slice(0, sep), Number(k.slice(sep + 1)), list[0]!.id, list.length)
  }
  for (const c of allCalls) {
    const edges = resolver.resolve(c)
    for (const e of edges) insEdge.run(c.cid, c.id, e.targetId, e.tier, e.rank, edges.length)
    counts.callEdges += edges.length
  }
}

function countByReason<R extends string>(
  skipped: readonly { readonly reason: R }[],
): Map<R, number> {
  const counts = new Map<R, number>()
  for (const { reason } of skipped) counts.set(reason, (counts.get(reason) ?? 0) + 1)
  return counts
}

/** Write the whole graph beside `absDb`, then rename it into place. */
function writeGraphDatabase(
  absRoot: string,
  absDb: string,
  parsed: readonly ExtractedFile[],
  skipped: readonly SkippedPath[],
): InsertCounts {
  mkdirSync(dirname(absDb), { recursive: true })
  const tmp = `${absDb}.${process.pid}.tmp`
  rmSync(tmp, { force: true })
  const counts: InsertCounts = { defs: 0, calls: 0, headerRefs: 0, callEdges: 0 }
  const db = new DatabaseSync(tmp)
  try {
    db.exec(CODE_GRAPH_SCHEMA_SQL)
    db.exec('BEGIN')
    const insMeta = db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)')
    insMeta.run('root', absRoot)
    insMeta.run('built_at', new Date().toISOString())
    insMeta.run('skipped', JSON.stringify(skipped))
    insMeta.run(ARGUMENT_FUNCTIONS_KEY, argumentFunctionsJson(parsed))
    insertAll(db, parsed, counts)
    db.exec('COMMIT')
    db.exec(CODE_GRAPH_INDEX_SQL)
    db.close()
  } catch (err) {
    if (db.isOpen) db.close()
    rmSync(tmp, { force: true })
    throw err
  }
  renameSync(tmp, absDb)
  return counts
}

/**
 * Build the code graph for `repoRoot` and atomically publish it at `dbPath`. An aborted `signal` rejects with its
 * reason and publishes nothing (`null`: the caller never cancels). `timeline` records what each stage did.
 */
export async function buildCodeGraph(
  repoRoot: string,
  dbPath: string,
  signal: AbortSignal | null,
  timeline: Pick<Turn0Timeline, 'codeGraph' | 'files'>,
): Promise<BuildStats> {
  signal?.throwIfAborted()
  const t0 = performance.now()
  const absRoot = resolve(repoRoot)
  const index = timeline.codeGraph.trace({
    ...PLAIN_STEP,
    atom: { kind: 'repo_files_read' },
    run: () =>
      buildRepoSourceIndex(absRoot, resolveDataAccessObligationScanBudgets(), {
        exts: new GrammarExtSet(),
      }),
    succeeded: read => ({
      kind: 'repo_files_read',
      fileCount: read.files.length,
      skipped: [...countByReason(read.skipped)].map(([reason, fileCount]) => ({
        reason,
        fileCount,
      })),
    }),
  })
  const items: ShardItem[] = []
  for (const f of index.files) {
    const grammar = grammarForExt(f.ext)
    if (grammar) items.push({ rel: f.rel, grammar, text: f.text })
  }
  const tWalk = performance.now()
  const parse = await timeline.codeGraph.trace({
    ...PLAIN_STEP,
    atom: { kind: 'repo_files_parsed' },
    run: () => parseAll(items, signal),
    succeeded: ({ files, skipped: unparsed }) => ({
      kind: 'repo_files_parsed',
      definitionCount: files.reduce((n, f) => n + f.defs.length, 0),
      callCount: files.reduce((n, f) => n + f.calls.length, 0),
      parseErrorFiles: [
        ...files.filter(f => f.parseErrors > 0).map(f => f.relPath),
        ...unparsed.map(s => s.path),
      ],
    }),
  })
  const parsed = parse.files
  const skipped: SkippedPath[] = [
    ...index.skipped.map(({ rel, reason, detail }) => ({ path: rel, reason, detail })),
    ...parse.skipped,
  ].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  const tParse = performance.now()

  const absDb = resolve(dbPath)
  const counts = timeline.codeGraph.trace({
    ...PLAIN_STEP,
    atom: { kind: 'graph_database_written' },
    run: () => {
      signal?.throwIfAborted()
      return writeGraphDatabase(absRoot, absDb, parsed, skipped)
    },
    succeeded: written => ({
      kind: 'graph_database_written',
      edgeCount: written.callEdges,
      files: timeline.files(dirname(absDb), [basename(absDb)]),
    }),
  })
  const tEnd = performance.now()
  return {
    files: parsed.length,
    ...counts,
    walkTruncated: index.truncated,
    oversizeSkipped: index.oversizeSkipped,
    skipped: Object.fromEntries(countByReason(skipped)),
    withheld: index.withheld,
    workerShards: parse.conserved,
    parseErrorFiles: parsed.filter(f => f.parseErrors > 0).length,
    walkMs: Math.round(tWalk - t0),
    parseMs: Math.round(tParse - tWalk),
    insertMs: Math.round(tEnd - tParse),
    totalMs: Math.round(tEnd - t0),
  }
}
