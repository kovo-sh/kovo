/**
 * Code-graph builder: shared bounded repo walk (`buildRepoSourceIndex`: gitignore-aware, symlink-free, secret paths
 * dropped) -> parallel `worker_threads` Tree-sitter extraction -> one SQLite transaction (files, defs, calls,
 * header refs, typed bindings, imports, `name_counts`, resolved `call_edges`) -> indexes / views ->
 * `journal_mode=DELETE` -> atomic rename onto `dbPath`. Walk truncation is recorded in `meta`, never silent.
 */
import { mkdirSync, renameSync, rmSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { dirname, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { DatabaseSync } from 'node:sqlite'
import { Worker } from 'node:worker_threads'
import { resolveDataAccessObligationScanBudgets } from '../../core/budgets/run-safety-budgets-whitebox.ts'
import { buildRepoSourceIndex } from '../repo-walk.ts'
import { grammarForExt, GrammarExtSet } from './grammar-fields.ts'
import { CallResolver, ImportPathResolver, type IndexedCall } from './resolve.ts'
import { CODE_GRAPH_INDEX_SQL, CODE_GRAPH_SCHEMA_SQL } from './schema.ts'
import type { BuildStats, ExtractedFile, ShardItem, ShardResult } from './types.ts'

const WORKER_ENTRY = new URL('./worker-entry.ts', import.meta.url)

function runShard(shard: readonly ShardItem[]): Promise<readonly ExtractedFile[]> {
  return new Promise((res, rej) => {
    const w = new Worker(WORKER_ENTRY, { workerData: { shard } })
    let settled = false
    w.once('message', (msg: ShardResult) => {
      settled = true
      if (msg.kind === 'ok') res(msg.files)
      else rej(new Error(`code-graph parser worker failed: ${msg.message}`))
    })
    w.once('error', err => {
      settled = true
      rej(err)
    })
    w.once('exit', code => {
      if (!settled)
        rej(new Error(`code-graph parser worker exited with code ${code} before replying`))
    })
  })
}

/** Round-robin shards, one per available core (never more shards than files). */
async function parseAll(items: readonly ShardItem[]): Promise<ExtractedFile[]> {
  const k = Math.min(availableParallelism(), items.length)
  if (k === 0) return []
  const shards: ShardItem[][] = Array.from({ length: k }, () => [])
  items.forEach((f, i) => shards[i % k]!.push(f))
  const chunks = await Promise.all(shards.map(runShard))
  return chunks.flat().sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0))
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
    counts.calls += f.calls.length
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

/** Build the code graph for `repoRoot` and atomically publish it at `dbPath`. */
export async function buildCodeGraph(repoRoot: string, dbPath: string): Promise<BuildStats> {
  const t0 = performance.now()
  const absRoot = resolve(repoRoot)
  const index = buildRepoSourceIndex(absRoot, resolveDataAccessObligationScanBudgets(), {
    exts: new GrammarExtSet(),
  })
  const items: ShardItem[] = []
  for (const f of index.files) {
    const grammar = grammarForExt(f.ext)
    if (grammar) items.push({ rel: f.rel, grammar, text: f.text })
  }
  const tWalk = performance.now()
  const parsed = await parseAll(items)
  const tParse = performance.now()

  const absDb = resolve(dbPath)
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
    insMeta.run('walk_truncated', String(index.truncated))
    insMeta.run('oversize_skipped', String(index.oversizeSkipped))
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
  const tEnd = performance.now()
  return {
    files: parsed.length,
    ...counts,
    walkTruncated: index.truncated,
    oversizeSkipped: index.oversizeSkipped,
    walkMs: Math.round(tWalk - t0),
    parseMs: Math.round(tParse - tWalk),
    insertMs: Math.round(tEnd - tParse),
    totalMs: Math.round(tEnd - t0),
  }
}
