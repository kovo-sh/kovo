#!/usr/bin/env node
/**
 * action-pack-to-dag (`FLEET-LEVERAGE-AUTOMATIONS: d`): compile one `kovo.action-pack/v1` triage pack
 * (scripts/lib/action-pack-schema.mts) into runnable `kovo-dispatch --dag` manifests in one command.
 *
 *   node scripts/action-pack-to-dag.mjs <pack.json> --out <dir> [--leases <leases.json>] [--register-wave]
 *
 * `partitionActionPack({ pack, activeLeases, repoFiles })` is pure and deterministic. Items are visited in
 * priority order (p0..p3, then pack order) and land in exactly one bucket:
 *   - `blocked`: a file sits inside an active lease (or the item's own stream is already running), or it
 *     shares a file with an earlier ready item of the OTHER lane (the two lanes are separate DAGs and cannot
 *     `dependsOn` each other). Every conflict names the exact branch to `waitForMergedBranch` on.
 *   - `readyNonKernel` / `readyKernel`: zero active-lease overlap; a later item sharing files with earlier
 *     items of the same lane is serialized behind them with `dependsOn` (one writer per file).
 * Each file path is checked against `repoFiles`: a missing path whose basename matches exactly one tracked
 * file is a typo (fail closed, with the suggestion); any other missing path is a new file.
 *
 * CLI: `repoFiles` = `git ls-files` of the cwd repo; `activeLeases` = `--leases <json>` ([{ branch, stream,
 * lease }]) or, by default, every pending/active leased node of this repo's live `--dag` runs
 * (`$KOVO_STATE_DIR/dag-runs/*\/meta.json`, scripts/lib/kovo-dispatch-dag-inbox.mts). It writes
 * `<out>/briefs/<id>.md` (<= BRIEF_MAX_BYTES, worker-brief lint clean), `nonkernel.dag.json`,
 * `kernel.dag.json` (`kernelReview` + `allowKernel` per job) and `blocked.json`, then prints the dispatch and
 * `wave-ledger.mjs register` commands (paths relative to the repo root); `--register-wave` also runs the register command. Any typo, oversized
 * brief or brief-lint finding exits 1 before writing anything. Exit 2 = usage error.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseActionPack } from './lib/action-pack-schema.mts'
import { fileInLease } from './lib/kovo-dispatch-greening.mjs'
import { dagRunsDir, readDagRunMeta } from './lib/kovo-dispatch-dag-inbox.mts'
import { formatBriefLintFailure, lintWorkerBrief } from './check-worker-brief.mjs'

/** Spec ceiling for one generated worker brief; an oversized brief fails closed (never truncated). */
export const BRIEF_MAX_BYTES = 1536
export const BLOCKED_SCHEMA_VERSION = 'kovo.action-pack-blocked/v1'
const PRIORITY_RANK = Object.freeze({ p0: 0, p1: 1, p2: 2, p3: 3 })
const LIVE_STATUSES = new Set(['pending', 'active'])
const WAVE_LEDGER = 'scripts/wave-ledger.mjs'

class UsageError extends Error {}

const branchOf = stream => `agents/${stream}`
const sharedFiles = (a, b) => a.files.filter(f => b.files.includes(f))

/** Missing-path triage: a unique basename match among tracked files is a typo, anything else a new file. */
function classifyPaths(items, repoFiles) {
  const tracked = new Set(repoFiles)
  const byBase = new Map()
  for (const f of tracked) byBase.set(basename(f), [...(byBase.get(basename(f)) ?? []), f])
  const typos = []
  const newFiles = []
  for (const item of items) {
    for (const file of item.files.filter(f => !tracked.has(f))) {
      const hits = byBase.get(basename(file)) ?? []
      if (hits.length === 1) typos.push({ itemId: item.id, file, suggestion: hits[0] })
      else newFiles.push({ itemId: item.id, file })
    }
  }
  return { typos, newFiles }
}

function activeConflicts(item, activeLeases) {
  const out = []
  for (const a of activeLeases) {
    const files = item.files.filter(f => fileInLease(f, a.lease))
    if (files.length === 0 && a.stream !== item.stream) continue
    out.push({
      source: 'active-lease',
      branch: a.branch,
      stream: a.stream,
      runId: a.runId ?? null,
      files,
    })
  }
  return out
}

/**
 * Pure, deterministic partition. `pack` is validated with the strict schema; `activeLeases` is
 * `[{ branch, stream, lease: string[] }]` (globs); `repoFiles` is every tracked repo-relative path.
 */
export function partitionActionPack({ pack, activeLeases, repoFiles }) {
  const parsed = parseActionPack(pack)
  const order = parsed.items
    .map((item, i) => ({ item, i }))
    .sort((a, b) => PRIORITY_RANK[a.item.priority] - PRIORITY_RANK[b.item.priority] || a.i - b.i)
    .map(x => x.item)
  const { typos, newFiles } = classifyPaths(order, repoFiles)
  const lanes = { nonKernel: [], kernel: [] }
  const blocked = []
  for (const item of order) {
    const own = item.kernel ? lanes.kernel : lanes.nonKernel
    const other = item.kernel ? lanes.nonKernel : lanes.kernel
    const conflicts = [
      ...activeConflicts(item, activeLeases),
      ...other
        .filter(r => sharedFiles(item, r.item).length > 0)
        .map(r => ({
          source: 'pack-sibling',
          branch: branchOf(r.item.stream),
          stream: r.item.stream,
          runId: null,
          files: sharedFiles(item, r.item),
        })),
    ]
    if (conflicts.length > 0) {
      const waitForMergedBranch = [...new Set(conflicts.map(c => c.branch))]
      blocked.push({ item, conflicts, waitForMergedBranch })
      continue
    }
    const dependsOn = own.filter(r => sharedFiles(item, r.item).length > 0).map(r => r.item.id)
    own.push({ item, dependsOn })
  }
  return {
    pack: parsed,
    order: order.map(i => i.id),
    readyNonKernel: lanes.nonKernel,
    readyKernel: lanes.kernel,
    blocked,
    typos,
    newFiles,
  }
}

/** One crisp worker brief (markdown) for an item. */
export function renderBrief(item, pack) {
  const lane = item.kernel ? 'KERNEL lane (R3-05 pre-merge review)' : 'non-kernel lane'
  return [
    `# ${item.title}`,
    '',
    `Wave \`${pack.waveId}\` (room \`${pack.requesterRoom}\`) · item \`${item.id}\` · ${item.priority} · ${lane}`,
    '',
    '## Why',
    item.why,
    '',
    '## Goal',
    item.goal,
    '',
    '## Strict file lease',
    ...item.files.map(f => `- \`${f}\``),
    '',
    '## Verification',
    item.verification,
    ...(item.fpPin ? ['', '## Rejecting FP pin', item.fpPin] : []),
    '',
  ].join('\n')
}

function dagJob(entry) {
  const { item, dependsOn } = entry
  return {
    id: item.id,
    stream: item.stream,
    promptFile: `briefs/${item.id}.md`,
    lease: item.files,
    dependsOn,
    title: item.title,
    why: item.why,
    ...(item.kernel ? { kernelReview: true, allowKernel: true } : {}),
  }
}

/** `{ files: { relPath: content }, errors }` for the whole output set (nothing is written here). */
export function compileActionPack(result) {
  const { pack } = result
  const errors = result.typos.map(
    t => `${t.itemId}: unknown file ${t.file} (did you mean ${t.suggestion}?)`,
  )
  const files = {}
  const all = [...result.readyNonKernel, ...result.readyKernel, ...result.blocked]
  for (const { item } of all) {
    const brief = renderBrief(item, pack)
    const bytes = Buffer.byteLength(brief)
    if (bytes > BRIEF_MAX_BYTES) {
      errors.push(
        `${item.id}: brief is ${bytes} bytes > BRIEF_MAX_BYTES=${BRIEF_MAX_BYTES} (tighten it)`,
      )
    }
    const lint = lintWorkerBrief(brief)
    if (!lint.ok) {
      const where = {
        stream: item.stream,
        promptFile: `briefs/${item.id}.md`,
        findings: lint.findings,
      }
      errors.push(formatBriefLintFailure(where, { prefix: '[action-pack-to-dag]' }).trimEnd())
    }
    files[`briefs/${item.id}.md`] = brief
  }
  const dag = (lane, entries) => ({
    title: `${pack.waveId} ${lane}`,
    jobs: entries.map(dagJob),
  })
  files['nonkernel.dag.json'] = dag('non-kernel', result.readyNonKernel)
  files['kernel.dag.json'] = dag('kernel', result.readyKernel)
  files['blocked.json'] = {
    schemaVersion: BLOCKED_SCHEMA_VERSION,
    waveId: pack.waveId,
    requesterRoom: pack.requesterRoom,
    blocked: result.blocked.map(({ item, conflicts, waitForMergedBranch }) => ({
      id: item.id,
      stream: item.stream,
      priority: item.priority,
      kernel: item.kernel,
      files: item.files,
      promptFile: `briefs/${item.id}.md`,
      waitForMergedBranch,
      conflicts,
    })),
  }
  return { files, errors }
}

/** The wave-ledger registration command for a compiled output dir. */
export function waveRegisterArgv(pack, outDir) {
  return [
    WAVE_LEDGER,
    'register',
    '--wave',
    pack.waveId,
    '--room',
    pack.requesterRoom,
    '--dag',
    join(outDir, 'nonkernel.dag.json'),
    '--dag',
    join(outDir, 'kernel.dag.json'),
    '--blocked',
    join(outDir, 'blocked.json'),
  ]
}

function git(cwd, args) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  if (r.status !== 0) {
    throw new UsageError(`git ${args.join(' ')} failed in ${cwd}: ${(r.stderr || '').trim()}`)
  }
  return r.stdout
}

function pidAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err.code === 'EPERM'
  }
}

/** Pending/active leased nodes of this repo's live `--dag` runs; garbled descriptors are reported. */
export function liveDagLeases({ env, mainRepo, warn }) {
  const root = dagRunsDir(env)
  if (!existsSync(root)) return []
  const out = []
  for (const name of readdirSync(root).sort()) {
    if (name.startsWith('.')) continue
    const read = readDagRunMeta(join(root, name))
    if (!read.ok) {
      warn(`dag-run ${name}: ${read.why} (skipped)`)
      continue
    }
    const { meta } = read
    if (meta.closed || meta.repo !== mainRepo || !pidAlive(meta.pid)) continue
    for (const n of meta.nodes) {
      if (!LIVE_STATUSES.has(n.status) || !n.stream || !n.lease) continue
      out.push({ branch: branchOf(n.stream), stream: n.stream, lease: n.lease, runId: meta.runId })
    }
  }
  return out
}

function readJson(path, what) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new UsageError(`cannot read ${what} ${path}: ${err.message}`)
  }
}

function parseLeasesFile(path) {
  const raw = readJson(path, '--leases')
  const ok = l =>
    l &&
    typeof l.branch === 'string' &&
    typeof l.stream === 'string' &&
    Array.isArray(l.lease) &&
    l.lease.every(g => typeof g === 'string' && g)
  if (!Array.isArray(raw) || !raw.every(ok)) {
    throw new UsageError(`--leases ${path}: expected [{ branch, stream, lease: string[] }]`)
  }
  return raw
}

function parseArgs(argv) {
  const opts = { packPath: null, out: null, leases: null, registerWave: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--out' || a === '--leases') {
      const v = argv[++i]
      if (!v) throw new UsageError(`${a} needs a value`)
      opts[a.slice(2)] = v
    } else if (a === '--register-wave') opts.registerWave = true
    else if (a.startsWith('-')) throw new UsageError(`unknown flag ${a}`)
    else if (opts.packPath) throw new UsageError(`unexpected argument ${a}`)
    else opts.packPath = a
  }
  if (!opts.packPath || !opts.out) {
    throw new UsageError(
      'usage: action-pack-to-dag.mjs <pack.json> --out <dir> [--leases <json>] [--register-wave]',
    )
  }
  return opts
}

export function main(
  argv = process.argv.slice(2),
  { env = process.env, cwd = process.cwd() } = {},
) {
  const say = s => process.stdout.write(`${s}\n`)
  const warn = s => process.stderr.write(`[action-pack-to-dag] ${s}\n`)
  let opts, repoRoot, pack, activeLeases, result
  try {
    opts = parseArgs(argv)
    repoRoot = git(cwd, ['rev-parse', '--show-toplevel']).trim()
    pack = readJson(resolve(cwd, opts.packPath), 'pack')
    const commonDir = git(repoRoot, ['rev-parse', '--path-format=absolute', '--git-common-dir'])
    const mainRepo = dirname(commonDir.trim())
    const repoFiles = git(repoRoot, ['ls-files', '-z']).split('\0').filter(Boolean)
    activeLeases = opts.leases
      ? parseLeasesFile(resolve(cwd, opts.leases))
      : liveDagLeases({ env, mainRepo, warn })
    result = partitionActionPack({ pack, activeLeases, repoFiles })
  } catch (err) {
    warn(err.message)
    return err instanceof UsageError ? 2 : 1
  }
  const { files, errors } = compileActionPack(result)
  if (errors.length > 0) {
    for (const e of errors) warn(e)
    warn(`${errors.length} error(s); nothing written`)
    return 1
  }
  const outDir = resolve(cwd, opts.out)
  mkdirSync(join(outDir, 'briefs'), { recursive: true })
  for (const [rel, content] of Object.entries(files)) {
    const body = typeof content === 'string' ? content : `${JSON.stringify(content, null, 2)}\n`
    writeFileSync(join(outDir, rel), body)
  }
  const inRepo = relative(repoRoot, outDir)
  const shown = inRepo.startsWith('..') || isAbsolute(inRepo) ? outDir : inRepo || '.'
  for (const n of result.newFiles) say(`new file: ${n.itemId} -> ${n.file}`)
  say(
    `wave ${result.pack.waveId}: ${result.readyNonKernel.length} non-kernel, ` +
      `${result.readyKernel.length} kernel, ${result.blocked.length} blocked (active leases: ${activeLeases.length})`,
  )
  for (const b of result.blocked) {
    say(`blocked: ${b.item.id} waitForMergedBranch ${b.waitForMergedBranch.join(', ')}`)
  }
  if (result.readyNonKernel.length > 0)
    say(`dispatch: node scripts/kovo-dispatch.mjs --dag ${join(shown, 'nonkernel.dag.json')}`)
  if (result.readyKernel.length > 0)
    say(`dispatch: node scripts/kovo-dispatch.mjs --dag ${join(shown, 'kernel.dag.json')}`)
  const register = waveRegisterArgv(result.pack, shown)
  say(`register: node ${register.join(' ')}`)
  if (!opts.registerWave) return 0
  if (!existsSync(join(repoRoot, WAVE_LEDGER))) {
    warn(
      `--register-wave: ${WAVE_LEDGER} not found in ${repoRoot}; artifacts written, wave NOT registered`,
    )
    return 1
  }
  const r = spawnSync(process.execPath, register, { cwd: repoRoot, stdio: 'inherit', env })
  if (r.status !== 0)
    warn(`--register-wave: ${WAVE_LEDGER} register exited ${r.status ?? r.signal}`)
  return r.status === 0 ? 0 : 1
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
