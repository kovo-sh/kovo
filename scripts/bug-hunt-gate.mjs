#!/usr/bin/env node
/**
 * Bug-hunt factory `$0` diff-gate (`.agents/room-skills/bug-hunt-factory/SKILL.md` Step 1). Decides,
 * with zero LLM calls, whether the recurring defensive QA audit runs the full multi-lens sweep
 * (`RUN_FULL`), only the `$0` soak (`SOAK_ONLY`), or yields to a red main (`YIELD_RED_MAIN`).
 * `RUN_FULL` emits the wide fan-out plan (BUG-HUNT-UPGRADE a):
 *   - `lenses`: every lens, all on `opus`; a lens with a `scope` covers only what that field says;
 *   - `hotspotLenses`: the top P0/P1-density directory buckets from the ledger, minus kernel directories;
 *   - `deltaShards`: `lastAuditedSha..HEAD` production changes grouped into directory shards, each with a
 *     git `pathspec` the room renders as one `git diff` per shard;
 *   - `siblingSweeps`: every P0/P1 fixed since the previous audit run (first-hit sibling sweep), minus kernel files.
 *   - `adtDebtHotspots`: the top primitive-obsession clusters outside kernel files (`check-adt-primitive-debt.mts` scan,
 *     in-process), attached to the `golden-arch` lens as context and repeated top-level for Step 3d structural briefs.
 * Kernel code (`kernelMembership`) is read only where it changed, through `deltaShards`: no standing lens,
 * hotspot, debt cluster or sibling sweep names it (BUGHUNT-REAL-CASES c).
 * Every non-red output also carries `classFlushAlerts` and `structuralEscalations` (recurring P0/P1 classes
 * to escalate to the coordinator for a structural fix: `burst` / `recurred_after_fix` / `consecutive_cycles`).
 * Consumer: the bug-hunt room reading this `--json` output; the room-doc step listing these fields
 * (`.agents/room-skills/bug-hunt-factory/`) is owned by the Neon-only agent-docs lane.
 * `rotationCursor` / `--advance-rotation` are kept for ledger + CLI backward compatibility only; they no
 * longer select lenses.
 * State: atomic JSON ledger `~/.config/kovo/bug-hunt-ledger.json` (`--ledger` override).
 * Usage: [--json] [--ledger p] [--repo p] [--min-commits 3] [--min-loc 250] [--red-lock p]
 *   | --mark-audited <sha> [--advance-rotation 2] [--summary <json>] | --record-finding <json>
 * Exit: 0 ok (any action) | 1 bad input | 2 corrupt ledger / busy ledger lock / git failure.
 */
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { rankClusters, scanRepo } from './check-adt-primitive-debt.mts'
import { kernelMembership } from './check-plain-object-wire-keys.mts'
import { resolveKovoStateDir, resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { readRedLock } from './lib/main-red-lock-ownership.mts'
import { CLOSED_STATUSES, OPEN_STATUSES, fail, isObj } from './lib/fingerprint-ledger.mjs'
import { git, intFlag, isP0OrP1, isReachable, jsonObject } from './lib/fingerprint-ledger.mjs'
import {
  detectClassFlushAlerts,
  detectStructuralEscalations,
  fixedSiblingSweeps,
  loadLedger as loadSharedLedger,
  recordFinding,
  updateLedger,
} from './lib/fingerprint-ledger.mjs'

export const LENSES = Object.freeze([
  ...['storage-ui-mcp', 'c16-protocol-floor', 'real-cve-circularity'],
  ...['lifecycle-concurrency', 'accel-vel-infra', 'golden-arch'],
])
/** What a lens leaves out, emitted as its `scope`; a lens without an entry has no such limit. */
const LENS_SCOPES = Object.freeze({
  'c16-protocol-floor':
    'only files that are no kernel files: skip every file listed in scripts/kernel-manifest.json, ' +
    'src/server/kernel/** and src/server/proof-kernel/**',
})
/** Every lens runs on regular `opus`. */
const LENS_MODEL = 'opus'
/** Production paths only: test dirs and `*.test.*` files never count toward the diff gate. */
export const PRODUCTION_PATHSPEC = Object.freeze([
  ...['src', 'scripts', 'packages', 'worker', ':(exclude)tests'],
  ...[':(exclude,glob)**/tests/**', ':(exclude,glob)**/*.test.*'],
])
const MAX_RUNS = 50
const MAX_LEASE_FILES = 400
const MAX_FINGERPRINTS = 500
// The one state resolver merge-stream.sh / sync-priorities.mjs use, so the gate sees the real red lock.
const STATE_DIR = resolveKovoStateDir()
const GATE_DIR = resolveKovoStatePath('gate')
// Planning tunables (how wide the audit fans out), not runtime/OOM ceilings: they size LLM review
// lanes and never truncate data the gate reads.
/** Hotspot lenses (and ADT-debt clusters) emitted per RUN_FULL, and the P0/P1 count a bucket needs to qualify. */
const HOTSPOT_LENS_COUNT = 2
const HOTSPOT_MIN_P1S = 5
/** Delta shards: each closed shard carries >= this many changed LOC; at most this many shards. */
const DELTA_SHARD_MIN_LOC = 400
const DELTA_SHARD_COUNT = 4

const LOAD_OPTIONS = Object.freeze({ rotationModulo: LENSES.length })
/** Bug-hunt ledger view: the shared loader with the rotation cursor wrapped to `LENSES.length`. */
export const loadLedger = path => loadSharedLedger(path, LOAD_OPTIONS)

/** Every lens on `opus`, every cycle. */
export const selectLenses = () =>
  LENSES.map(lens => ({
    lens,
    model: LENS_MODEL,
    ...(LENS_SCOPES[lens] ? { scope: LENS_SCOPES[lens] } : {}),
  }))

/**
 * Per-file changed LOC (added + deleted) for production paths in `range`. `-z` keeps paths unquoted;
 * renames report the destination path; binary files count 0.
 */
function changedFileLoc(repo, range) {
  const out = git(repo, ['diff', '--numstat', '-z', range, '--', ...PRODUCTION_PATHSPEC])
  const tokens = out.split('\0')
  const files = []
  for (let i = 0; i < tokens.length; i++) {
    const m = /^(\d+|-)\t(\d+|-)\t(.*)$/s.exec(tokens[i])
    if (!m) continue
    let file = m[3]
    if (file === '') {
      file = tokens[i + 2] ?? ''
      i += 2
    }
    const loc = [m[1], m[2]].reduce((n, v) => n + (v === '-' ? 0 : Number(v)), 0)
    if (file) files.push({ file, loc })
  }
  return files
}

export function computeDelta(repo, baseSha) {
  const range = `${baseSha}..HEAD`
  const revs = git(repo, ['rev-list', '--no-merges', range, '--', ...PRODUCTION_PATHSPEC])
  const loc = changedFileLoc(repo, range).reduce((n, f) => n + f.loc, 0)
  return { range, nonTestCommits: revs.split('\n').filter(Boolean).length, nonTestChangedLoc: loc }
}

/**
 * Directory bucket for a repo-relative path: `src/server/<dir>` under `src/server/`, otherwise the
 * first two directory segments (`scripts/lib`, `worker/src`, `packages/cli`), so loose `scripts/*.mjs`
 * land in `scripts`. `spec` is the git pathspec covering exactly that bucket's files: a deepest bucket
 * covers its subtree; a shallower one (`scripts`, `src/server`) only its direct children.
 */
function bucketOf(path) {
  const dirs = path.split('/').slice(0, -1)
  const depth = dirs[0] === 'src' && dirs[1] === 'server' ? 3 : 2
  const bucket = dirs.slice(0, depth).join('/') || '.'
  const spec = dirs.length >= depth ? bucket : `:(glob)${bucket === '.' ? '' : `${bucket}/`}*`
  return { bucket, spec }
}

const TEST_EXCLUDES = PRODUCTION_PATHSPEC.filter(p => p.startsWith(':(exclude'))

/** Are more than half of the production files `spec` covers in `repo` kernel files? */
function isMostlyKernel(repo, spec, isKernel) {
  const out = git(repo, ['ls-files', '-z', '--', spec, ...TEST_EXCLUDES])
  const files = out.split('\0').filter(Boolean)
  return files.filter(isKernel).length * 2 > files.length
}

/**
 * Highest P0/P1-density buckets in the ledger (all statuses): top `count` with `>= minP1s`. A bucket of all or
 * mostly kernel files is passed over and the next one takes its place.
 */
function selectHotspotLenses(
  repo,
  ledger,
  isKernel,
  { count = HOTSPOT_LENS_COUNT, minP1s = HOTSPOT_MIN_P1S } = {},
) {
  const byBucket = new Map()
  for (const f of Object.values(ledger.findings)) {
    if (!isObj(f) || typeof f.file !== 'string' || !f.file.trim() || !isP0OrP1(f.severity)) continue
    const { bucket, spec } = bucketOf(f.file.trim())
    const entry = byBucket.get(bucket) ?? { bucket, spec, p1Count: 0 }
    entry.p1Count++
    byBucket.set(bucket, entry)
  }
  return [...byBucket.values()]
    .filter(b => b.p1Count >= minP1s && !isMostlyKernel(repo, b.spec, isKernel))
    .sort((a, b) => b.p1Count - a.p1Count || a.bucket.localeCompare(b.bucket))
    .slice(0, count)
    .map(b => ({
      lens: `hot-${b.bucket.replace(/[^A-Za-z0-9]+/g, '-')}`,
      paths: [b.spec],
      p1Count: b.p1Count,
    }))
}

/**
 * Group per-file LOC into directory-bucket shards. Buckets go largest-first into the open shard, which
 * closes at `target = max(minLoc, ceil(total / maxShards))` LOC; the leftover becomes one remainder shard
 * (may be under `minLoc`). `maxShards` closed shards would already hold >= total LOC, so the remainder
 * only exists below that count and the plan never exceeds `maxShards`.
 */
export function planDeltaShards(
  fileLocs,
  { minLoc = DELTA_SHARD_MIN_LOC, maxShards = DELTA_SHARD_COUNT } = {},
) {
  const buckets = new Map()
  for (const { file, loc } of fileLocs) {
    const { bucket, spec } = bucketOf(file)
    const b = buckets.get(bucket) ?? { bucket, spec, files: [], loc: 0 }
    b.files.push(file)
    b.loc += loc
    buckets.set(bucket, b)
  }
  const total = [...buckets.values()].reduce((n, b) => n + b.loc, 0)
  const target = Math.max(minLoc, Math.ceil(total / maxShards))
  const ordered = [...buckets.values()].sort(
    (a, b) => b.loc - a.loc || a.bucket.localeCompare(b.bucket),
  )
  const shards = []
  let open = null
  for (const b of ordered) {
    open ??= { buckets: [], loc: 0 }
    open.buckets.push(b)
    open.loc += b.loc
    if (open.loc >= target) {
      shards.push(open)
      open = null
    }
  }
  if (open) shards.push(open)
  return shards.map((s, i) => ({
    shard: `delta-${i + 1}`,
    pathspec: [...s.buckets.map(b => b.spec).sort(), ...TEST_EXCLUDES],
    files: s.buckets.flatMap(b => b.files).sort(),
    loc: s.loc,
  }))
}

/**
 * Sibling-sweep window start (epoch ms) for the previous audit: the earlier of `lastAuditedSha`'s
 * committer time and the latest run's `at` (when it audited that sha). The run's `at` is stamped at
 * `--mark-audited` close (Step 4.3), *after* that run's gate output (Step 1) froze its sweep list, so a
 * P0/P1 fixed between the two would fall out of both windows. The audited head was already committed
 * when that gate saw it as HEAD, so its committer time lower-bounds the gate time: nothing fixed after
 * the previous gate is dropped (fixes in `(commit, gate]` may be swept twice). Callers pass a reachable sha.
 */
function previousAuditMs(repo, ledger) {
  const sha = ledger.lastAuditedSha
  const committedMs = Number(git(repo, ['show', '-s', '--format=%ct', sha]).trim()) * 1000
  const last = ledger.runs.at(-1)
  const at = isObj(last) && last.sha === sha ? Date.parse(last.at) : Number.NaN
  return Number.isFinite(at) ? Math.min(at, committedMs) : committedMs
}

const unquote = p => p.replace(/^.* -> /, '').replace(/^"|"$/g, '')
const porcelainPaths = out =>
  out.split('\n').flatMap(l => (l.length > 3 ? [unquote(l.slice(3))] : []))

const realOrSelf = p => {
  try {
    return realpathSync(p)
  } catch {
    return resolve(p) // not created yet: nothing can live inside it, so the lexical path is exact
  }
}
/** `${KOVO_CACHE_DIR:-~/.cache/kovo}/tmp`: where the host checks out its own detached gate/review worktrees. */
const hostTmpRoot = env =>
  realOrSelf(join(env.KOVO_CACHE_DIR?.trim() || join(homedir(), '.cache', 'kovo'), 'tmp'))
const isInside = (path, root) => {
  const rel = relative(root, realOrSelf(path))
  return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel)
}

/**
 * Dirty files across every non-main worktree, so auto-fix dispatch never collides with a lease. Host-owned
 * temp worktrees (detached AND under `${KOVO_CACHE_DIR}/tmp`: warm gate slots, merge manifests, post-merge
 * reviews) are not agent leases and are skipped; the count stays visible in `skippedHostWorktrees`. Every
 * branch-carrying worktree is kept wherever it lives.
 */
export function activeLeases(repo, env = process.env) {
  const blocks = (git(repo, ['worktree', 'list', '--porcelain'], true) ?? '').split('\n\n')
  const tmpRoot = hostTmpRoot(env)
  const files = new Set()
  const worktrees = []
  let skippedHostWorktrees = 0
  blocks.forEach((block, idx) => {
    const lines = block.split('\n')
    const path = lines.find(l => l.startsWith('worktree '))?.slice(9)
    const branch = lines.find(l => l.startsWith('branch '))?.slice(18) ?? null
    const skip = lines.includes('bare') || lines.some(l => l.startsWith('prunable'))
    if (idx === 0 || !path || skip || branch === 'main' || !existsSync(path)) return
    if (branch === null && lines.includes('detached') && isInside(path, tmpRoot)) {
      skippedHostWorktrees += 1
      return
    }
    const status = git(path, ['status', '--porcelain', '--untracked-files=all'], true)
    const dirty = status === null ? [] : porcelainPaths(status)
    if (dirty.length) worktrees.push({ path, branch, dirty: dirty.length })
    for (const f of dirty) files.add(f)
  })
  const sorted = [...files].sort()
  return {
    activeLeaseFiles: sorted.slice(0, MAX_LEASE_FILES),
    activeLeaseFilesTruncated: sorted.length > MAX_LEASE_FILES,
    skippedHostWorktrees,
    worktrees,
  }
}

export function fingerprintsByStatus(ledger) {
  const entries = Object.entries(ledger.findings)
  const pick = st => entries.filter(([, f]) => st.includes(f?.status)).map(([fp]) => fp)
  const cap = fps => fps.sort().slice(0, MAX_FINGERPRINTS)
  return {
    knownOpenFingerprints: cap(pick(OPEN_STATUSES)),
    knownFixedFingerprints: cap(pick(CLOSED_STATUSES)),
  }
}

export function evaluateGate({ repo, ledgerPath, redLockPath, minCommits, minLoc }) {
  const lockText = readRedLock(redLockPath)?.text ?? null
  if (lockText !== null) {
    const reason = lockText.split('\n')[0].trim().slice(0, 200) || null
    // Red main yields before the ledger is read, so the class-flush scan is explicitly skipped.
    const flush = {
      classFlushAlerts: [],
      classFlushAlertsSkipped: 'main_red_lock',
      structuralEscalations: [],
    }
    return { action: 'YIELD_RED_MAIN', redLock: redLockPath, reason, ...flush }
  }
  const ledger = loadLedger(ledgerPath)
  const nowMs = Date.now()
  const classFlushAlerts = detectClassFlushAlerts(ledger, { nowMs })
  const structuralEscalations = detectStructuralEscalations(ledger, { nowMs })
  const headSha = git(repo, ['rev-parse', 'HEAD']).trim()
  const initialRun = !isReachable(repo, ledger.lastAuditedSha)
  const delta = initialRun
    ? { range: null, nonTestCommits: null, nonTestChangedLoc: null }
    : computeDelta(repo, ledger.lastAuditedSha)
  const full = initialRun || delta.nonTestCommits >= minCommits || delta.nonTestChangedLoc >= minLoc
  return {
    action: full ? 'RUN_FULL' : 'SOAK_ONLY',
    headSha,
    lastAuditedSha: ledger.lastAuditedSha,
    initialRun,
    ...delta,
    thresholds: { minCommits, minLoc },
    rotationCursor: ledger.rotationCursor,
    lenses: selectLenses(),
    ...(full ? fanOutPlan(repo, ledger, delta.range) : {}),
    ...activeLeases(repo),
    ...fingerprintsByStatus(ledger),
    classFlushAlerts,
    structuralEscalations,
    ledger: ledgerPath,
  }
}

/**
 * RUN_FULL-only fan-out: hotspot lenses, delta shards (none on an initial run), sibling sweeps, and the top
 * ADT-debt clusters. Its `lenses` replaces the plain list: same lenses, `golden-arch` carrying the clusters.
 */
function fanOutPlan(repo, ledger, range) {
  // `range` is null exactly on an initial run (no reachable prior audit): every fixed P0/P1 is a sweep.
  const sinceMs = range ? previousAuditMs(repo, ledger) : null
  const isKernel = kernelMembership(repo)
  const debtHits = scanRepo(repo).hits.filter(h => !isKernel(h.file))
  const adtDebtHotspots = rankClusters(debtHits).slice(0, HOTSPOT_LENS_COUNT)
  return {
    lenses: selectLenses().map(l => (l.lens === 'golden-arch' ? { ...l, adtDebtHotspots } : l)),
    adtDebtHotspots,
    hotspotLenses: selectHotspotLenses(repo, ledger, isKernel),
    deltaShards: range ? planDeltaShards(changedFileLoc(repo, range)) : [],
    siblingSweepsSince: sinceMs === null ? null : new Date(sinceMs).toISOString(),
    siblingSweeps: fixedSiblingSweeps(ledger, { sinceMs }).filter(
      s => typeof s.file !== 'string' || !isKernel(s.file.trim()),
    ),
  }
}

export function markAudited({ repo, ledgerPath, sha, advance = 2, summary = null }) {
  const resolved = git(repo, ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`], true)?.trim()
  if (!resolved) throw fail(`--mark-audited: cannot resolve commit ${sha}`)
  const mark = ledger => {
    const run = { sha: resolved, previousSha: ledger.lastAuditedSha, at: new Date().toISOString() }
    run.lenses = [...LENSES]
    if (summary) run.summary = summary
    ledger.runs = [...ledger.runs, run].slice(-MAX_RUNS)
    ledger.lastAuditedSha = resolved
    ledger.rotationCursor = (ledger.rotationCursor + advance) % LENSES.length
    return ledger.rotationCursor
  }
  const rotationCursor = updateLedger(ledgerPath, mark, LOAD_OPTIONS)
  const nextLenses = selectLenses()
  return { action: 'MARKED_AUDITED', lastAuditedSha: resolved, rotationCursor, nextLenses }
}

const OPTIONS = {
  json: { type: 'boolean', default: false },
  ledger: { type: 'string', default: join(STATE_DIR, 'bug-hunt-ledger.json') },
  repo: { type: 'string', default: '.' },
  'min-commits': { type: 'string', default: '3' },
  'min-loc': { type: 'string', default: '250' },
  'red-lock': { type: 'string', default: join(GATE_DIR, 'main-red.lock') },
  'mark-audited': { type: 'string' },
  'advance-rotation': { type: 'string', default: '2' },
  summary: { type: 'string' },
  'record-finding': { type: 'string' },
}

export function main(argv = process.argv.slice(2), out = s => process.stdout.write(s)) {
  try {
    const { values } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    const repo = resolve(values.repo)
    const ledgerPath = resolve(values.ledger)
    const mark = values['mark-audited']
    const finding = values['record-finding']
    let result
    if (mark !== undefined && finding !== undefined) {
      throw fail('--mark-audited and --record-finding are mutually exclusive')
    } else if (mark !== undefined) {
      const summary = values.summary === undefined ? null : jsonObject(values.summary, '--summary')
      const advance = intFlag(values['advance-rotation'], '--advance-rotation', 0)
      result = markAudited({ repo, ledgerPath, sha: mark, advance, summary })
    } else if (finding !== undefined) {
      result = recordFinding({ ledgerPath, finding: jsonObject(finding, '--record-finding') })
    } else {
      const minCommits = intFlag(values['min-commits'], '--min-commits', 1)
      const minLoc = intFlag(values['min-loc'], '--min-loc', 1)
      const redLockPath = resolve(values['red-lock'])
      result = evaluateGate({ repo, ledgerPath, redLockPath, minCommits, minLoc })
    }
    out(`${JSON.stringify(result, null, values.json ? 0 : 2)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`bug-hunt-gate: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
