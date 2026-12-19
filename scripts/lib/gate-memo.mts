/**
 * Content-addressed gate check memo (CPU-EFFICIENCY-LAYER2: b; GATE-25S-FIX: a): one clean PASS of one check on one
 * immutable tree, shared by pre-enqueue (pre-enqueue-tree-memo.mts, pre-enqueue-static-ratchets.mts), the merge gate
 * (gate-check-memo.mts) and the remote gate transport (remote-gate-memo.mts).
 *
 * Key = (version, scope, HEAD tree SHA, [base commit SHA], Node version, installed TypeScript version, installed-deps
 * digest, check id). A check's scope says what its verdict reads besides the tree:
 *   - `tree`: only the tree (and the toolchain): the key carries NO base commit and NO checkout path, so an identical
 *     tree hits across worktree slots, hosts and unrelated base moves;
 *   - `base`: the tree AND the base ref (a `--base` range walk, a `KOVO_GATE_BASE_REF` baseline ratchet): the key keeps
 *     the exact base commit SHA.
 * No key carries the checkout's absolute path: a tree SHA already names its content, so an entry is portable between
 * hosts (remote-gate-memo.mts ships them).
 *
 * Entry file: `<KOVO_GATE_MEMO_DIR | ~/.cache/kovo-gate-memo>/<sha256 of the JSON key>.json` = one JSON line
 * `{ key, passedAt }`, written tmp + rename. A FAIL is never recorded; a checkout with tracked changes,
 * `KOVO_GATE_NO_MEMO=1`, an unresolvable ref, a missing / corrupt / foreign / expired (> GATE_MEMO_WINDOW_MS) entry
 * all run the check fresh (fail closed to the real check).
 *
 * Toolchain sidecar (diagnostics only, never a hit): each PASS also writes `<dir>/toolchains/<sha256 of the key minus
 * node/ts/deps>.json` = `{ kind: 'toolchain', key: <that key>, node, ts, deps, passedAt }`. An `absent` lookup whose
 * sidecar holds a fresh PASS of the same (scope, tree, [base], check) under another toolchain logs
 * `PRE_ENQUEUE_MEMO_MISS ... reason=toolchain_mismatch memo_key_mismatch=node|ts|deps` (the differing fields) instead of
 * staying a silent miss; the check still runs. Sidecars ride the cross-host transport beside the entries
 * (`memoEntriesForTree` / `installMemoEntry`), so a peer host's PASS under another toolchain is named, not silent.
 */
import { spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import {
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { checkReadsBase } from './check-base-reads.mts'
import { gateToolchain } from './gate-toolchain.mts'
import { specId, type StaticCheckSpec } from './static-check-specs.mts'

type Env = NodeJS.ProcessEnv
const GATE_MEMO_VERSION = 'gate-memo-v2'
const GATE_MEMO_WINDOW_MS = 60 * 60_000
/**
 * Bounds the memo directory's file count (expired entries go first, then the oldest), not a work budget. One gated
 * tree writes ~50 entries, so this holds ~160 trees: a busy merge train's whole GATE_MEMO_WINDOW_MS, never a few
 * minutes of it (~4 MB of one-line JSON files).
 */
// kovo-cap: physical:GATE_MEMO_DIR_ENTRIES
const GATE_MEMO_DIR_ENTRIES = 8192
const NO_MEMO_ENV = 'KOVO_GATE_NO_MEMO'
const MEMO_DIR_ENV = 'KOVO_GATE_MEMO_DIR'
const MEMO_FILE_RE = /^[0-9a-f]{64}\.json$/
const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/
const TOOLCHAIN_SUBDIR = 'toolchains'
const TOOLCHAIN_FIELDS = ['node', 'ts', 'deps'] as const

/** What a check's verdict reads besides the tree + toolchain (see the module doc). */
export type MemoScope = 'tree' | 'base'
/** One memoizable check: its id (`tsc-budget:...`, `static:<spec id>:<argv digest>`) and scope. */
export interface MemoCheck {
  readonly id: string
  readonly scope: MemoScope
}

/**
 * The gate typecheck: `tsc --noEmit -p tsconfig.json` clean AND within the check-tsc-budget ceilings. Pre-enqueue and
 * the merge gate run and record exactly this check (incremental-tsc.mts `gateTscBudgetFailure`).
 */
export const GATE_TSC_MEMO: MemoCheck = Object.freeze({
  id: 'tsc-budget:tsconfig.json',
  scope: 'tree',
})

/**
 * The memo check of one registry check (`node <script> <args...>`) in checkout `root`: `base` when its argv names
 * `--base` or its import closure reads the base ref (check-base-reads.mts), else `tree`.
 */
export function staticMemoCheck(
  root: string,
  spec: Pick<StaticCheckSpec, 'script' | 'args'>,
  reads: (root: string, script: string) => boolean = checkReadsBase,
): MemoCheck {
  const digest = createHash('sha256')
    .update(JSON.stringify([spec.script, ...spec.args]))
    .digest('hex')
    .slice(0, 12)
  const base = spec.args.includes('--base') || reads(root, spec.script)
  return { id: `static:${specId(spec)}:${digest}`, scope: base ? 'base' : 'tree' }
}

/** A clean checkout's memo: `hit` logs `PRE_ENQUEUE_MEMO_HIT`; `pass` records a PASS (never throws). */
export interface GateMemo {
  readonly tree: string
  hit: (check: MemoCheck) => boolean
  pass: (check: MemoCheck) => void
}

const memoLog = (line: string) => process.stderr.write(`${line}\n`)
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** The host memo directory. */
export function gateMemoDir(env: Env): string {
  return env[MEMO_DIR_ENV]?.trim() || join(homedir(), '.cache', 'kovo-gate-memo')
}

/** The memo of checkout `cwd` against base `base`; null (always run fresh) when bypassed, unresolvable or dirty. */
export function openGateMemo(
  cwd: string,
  base: string,
  env: Env,
  now: () => number = Date.now,
): GateMemo | null {
  if (env[NO_MEMO_ENV] === '1') return null
  const git = (args: string[]) => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', maxBuffer: 1 << 20 })
    return r.status === 0 ? String(r.stdout).trim() : null
  }
  const tree = git(['rev-parse', '--verify', '--quiet', 'HEAD^{tree}'])
  const baseSha = git(['rev-parse', '--verify', '--quiet', `${base}^{commit}`])
  if (!tree || !baseSha) return null
  // Only an unmodified checkout of the tree is that tree (untracked dependency links / build info do not count).
  if (git(['status', '--porcelain', '--untracked-files=no']) !== '') return null
  const { deps, ts, node } = gateToolchain(cwd, now())
  const dir = gateMemoDir(env)
  const keyOf = (c: MemoCheck) =>
    c.scope === 'tree'
      ? { v: GATE_MEMO_VERSION, scope: c.scope, tree, node, ts, deps, kind: c.id }
      : { v: GATE_MEMO_VERSION, scope: c.scope, tree, base: baseSha, node, ts, deps, kind: c.id }
  const fileOf = (c: MemoCheck) => join(dir, `${sha256(JSON.stringify(keyOf(c)))}.json`)
  const toolchainKeyOf = (c: MemoCheck): Record<string, unknown> => {
    const { node: _n, ts: _t, deps: _d, ...rest } = keyOf(c)
    return rest
  }
  const tag = (c: MemoCheck) =>
    `check=${c.id} scope=${c.scope} tree=${tree.slice(0, 12)}` +
    (c.scope === 'base' ? ` base=${baseSha.slice(0, 12)}` : '')
  return {
    tree,
    hit: c => {
      const why = memoMiss(fileOf(c), JSON.stringify(keyOf(c)), now())
      if (why === 'unreadable') memoLog(`PRE_ENQUEUE_MEMO_MISS ${tag(c)} reason=${why}`)
      if (why === 'absent') {
        const fields = toolchainMismatch(dir, toolchainKeyOf(c), { node, ts, deps }, now())
        if (fields.length > 0)
          memoLog(
            `PRE_ENQUEUE_MEMO_MISS ${tag(c)} reason=toolchain_mismatch memo_key_mismatch=${fields.join('|')}`,
          )
      }
      if (why === null) memoLog(`PRE_ENQUEUE_MEMO_HIT ${tag(c)}`)
      return why === null
    },
    pass: c => {
      const at = now()
      const wrote =
        writeEntry(dir, keyOf(c), at, at) ??
        writeToolchainSidecar(
          dir,
          {
            kind: 'toolchain',
            key: toolchainKeyOf(c),
            toolchain: { node, ts, deps },
            passedAt: at,
          },
          at,
        )
      if (wrote !== null) memoLog(`PRE_ENQUEUE_MEMO_WRITE_FAILED ${tag(c)} error=${wrote}`)
    },
  }
}

/** Atomically write entry `{ key, passedAt }` under its content address; the error message, or null when written. */
function writeEntry(dir: string, key: object, passedAt: number, now: number): string | null {
  try {
    mkdirSync(dir, { recursive: true })
    const file = join(dir, `${sha256(JSON.stringify(key))}.json`)
    const tmp = `${file}.${process.pid}.${randomUUID()}.tmp`
    writeFileSync(tmp, `${JSON.stringify({ key, passedAt })}\n`)
    renameSync(tmp, file)
    pruneGateMemo(dir, now)
    return null
  } catch (err) {
    return (err as Error).message
  }
}

type Toolchain = Readonly<Record<(typeof TOOLCHAIN_FIELDS)[number], string>>

/** One toolchain sidecar: the toolchain-free key it vouches for and the toolchain of that PASS. */
type ToolchainSidecar = {
  readonly kind: 'toolchain'
  readonly key: Record<string, unknown>
  readonly toolchain: Toolchain
  readonly passedAt: number
}

/** The sidecar file of toolchain-free key `key`: always `<dir>/toolchains/<sha256>.json` (no path from input). */
const sidecarFile = (dir: string, key: Record<string, unknown>): string =>
  join(dir, TOOLCHAIN_SUBDIR, `${sha256(JSON.stringify(key))}.json`)

const sidecarLine = (s: ToolchainSidecar): string =>
  JSON.stringify({ kind: s.kind, key: s.key, ...s.toolchain, passedAt: s.passedAt })

/** Record the toolchain of a PASS beside it (diagnostics only); the error message, or null when written. */
function writeToolchainSidecar(dir: string, sidecar: ToolchainSidecar, now: number): string | null {
  try {
    const file = sidecarFile(dir, sidecar.key)
    const sub = join(dir, TOOLCHAIN_SUBDIR)
    mkdirSync(sub, { recursive: true })
    const tmp = `${file}.${process.pid}.${randomUUID()}.tmp`
    writeFileSync(tmp, `${sidecarLine(sidecar)}\n`)
    renameSync(tmp, file)
    pruneGateMemo(sub, now)
    return null
  } catch (err) {
    return (err as Error).message
  }
}

/**
 * The toolchain fields under which the sidecar of `key` records a fresh PASS of this check on this tree, where they
 * differ from `current` (empty: no sidecar, unreadable, foreign, expired, or the same toolchain). Never makes a hit.
 */
function toolchainMismatch(
  dir: string,
  key: Record<string, unknown>,
  current: Toolchain,
  now: number,
): string[] {
  let text: string
  try {
    text = readFileSync(sidecarFile(dir, key), 'utf8')
  } catch (err) {
    // No sidecar (never passed / pruned) is the common plain `absent`; anything else is surfaced, still a miss.
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT')
      memoLog(`PRE_ENQUEUE_MEMO_SIDECAR_UNREADABLE error=${JSON.stringify(String(err))}`)
    return []
  }
  const line = parseLine(text.trim())
  if (line?.kind !== 'toolchain') {
    memoLog(`PRE_ENQUEUE_MEMO_SIDECAR_UNREADABLE error="malformed sidecar"`)
    return []
  }
  if (JSON.stringify(line.key) !== JSON.stringify(key)) return []
  const age = now - line.passedAt
  if (!(age >= 0 && age <= GATE_MEMO_WINDOW_MS)) return []
  return TOOLCHAIN_FIELDS.filter(f => line.toolchain[f] !== current[f])
}

/** Why `file` is no fresh PASS of exactly `key` (null: a hit). */
function memoMiss(file: string, key: string, now: number): string | null {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' ? 'absent' : 'unreadable'
  }
  let entry: { key?: unknown; passedAt?: unknown }
  try {
    entry = JSON.parse(text) as typeof entry
  } catch {
    return 'unreadable' // a corrupt entry is a miss: the check runs fresh and rewrites it
  }
  if (JSON.stringify(entry?.key) !== key) return 'foreign'
  const age = typeof entry.passedAt === 'number' ? now - entry.passedAt : -1
  return age >= 0 && age <= GATE_MEMO_WINDOW_MS ? null : 'expired'
}

/** Drop expired entries, then the oldest beyond GATE_MEMO_DIR_ENTRIES (`PRE_ENQUEUE_MEMO_PRUNED` telemetry). */
function pruneGateMemo(dir: string, now: number): void {
  const entries = readdirSync(dir)
    .filter(f => MEMO_FILE_RE.test(f))
    .map(f => ({ f, at: statSync(join(dir, f), { throwIfNoEntry: false })?.mtimeMs ?? 0 }))
    .sort((a, b) => b.at - a.at)
  const drop = entries.filter(
    (e, i) => i >= GATE_MEMO_DIR_ENTRIES || now - e.at > GATE_MEMO_WINDOW_MS,
  )
  for (const e of drop) rmSync(join(dir, e.f), { force: true })
  const capped = Math.max(0, entries.length - GATE_MEMO_DIR_ENTRIES)
  if (capped)
    memoLog(`PRE_ENQUEUE_MEMO_PRUNED dir_entries=${GATE_MEMO_DIR_ENTRIES} removed=${capped}`)
}

// --- Cross-host transport (remote-gate-memo.mts) ------------------------------------------------------------------

/** A parsed, well-formed transport line: a PASS entry (key carries the toolchain) or its toolchain sidecar. */
type MemoLine =
  | { readonly kind: 'entry'; readonly key: Record<string, unknown>; readonly passedAt: number }
  | ToolchainSidecar

/** A memo key naming a real tree and scope (`base` scope also names its base). */
function wellFormedKey(key: unknown): key is Record<string, unknown> {
  if (!key || typeof key !== 'object' || Array.isArray(key)) return false
  const k = key as Record<string, unknown>
  if (k.v !== GATE_MEMO_VERSION || typeof k.tree !== 'string' || !SHA_RE.test(k.tree)) return false
  return k.scope === 'tree' || (k.scope === 'base' && typeof k.base === 'string')
}

function parseLine(line: string): MemoLine | null {
  let o: unknown
  try {
    o = JSON.parse(line)
  } catch {
    return null
  }
  if (!o || typeof o !== 'object' || Array.isArray(o)) return null
  const r = o as Record<string, unknown>
  const { key, passedAt } = r
  if (typeof passedAt !== 'number' || !wellFormedKey(key)) return null
  if (r.kind === undefined) return { kind: 'entry', key, passedAt }
  if (r.kind !== 'toolchain') return null
  // A sidecar key is the toolchain-free key: a toolchain field inside it could never match a lookup.
  if (TOOLCHAIN_FIELDS.some(f => f in key || typeof r[f] !== 'string')) return null
  const toolchain = { node: String(r.node), ts: String(r.ts), deps: String(r.deps) }
  return { kind: 'toolchain', key, toolchain, passedAt }
}

/** The relative memo-dir path a transport line installs at: its own content address, never a name from input. */
export function memoLinePath(line: string): string | null {
  const e = parseLine(line.trim())
  if (!e) return null
  const name = `${sha256(JSON.stringify(e.key))}.json`
  return e.kind === 'toolchain' ? `${TOOLCHAIN_SUBDIR}/${name}` : name
}

/** The fresh lines (verbatim JSON) in `dir` (entries, or `toolchains/` sidecars) that vouch for `tree`. */
function freshLinesForTree(dir: string, tree: string, now: number): string[] {
  let names: string[]
  try {
    names = readdirSync(dir).filter(f => MEMO_FILE_RE.test(f))
  } catch {
    return [] // no memo dir on this host: nothing to ship
  }
  const out: string[] = []
  for (const name of names) {
    let line: string
    try {
      line = readFileSync(join(dir, name), 'utf8').trim()
    } catch {
      continue // pruned / replaced concurrently: not shipped
    }
    const e = parseLine(line)
    const age = e ? now - e.passedAt : -1
    if (e && e.key.tree === tree && age >= 0 && age <= GATE_MEMO_WINDOW_MS) out.push(line)
  }
  return out
}

/** The fresh entry lines and toolchain sidecar lines (verbatim JSON) of this host's memo that vouch for `tree`. */
export function memoEntriesForTree(tree: string, env: Env, now: number = Date.now()): string[] {
  const dir = gateMemoDir(env)
  return [
    ...freshLinesForTree(dir, tree, now),
    ...freshLinesForTree(join(dir, TOOLCHAIN_SUBDIR), tree, now),
  ]
}

/**
 * Install one entry or sidecar line received from another host under ITS OWN content address (sha256 of its key,
 * sidecars under `toolchains/`): a line can only ever answer the exact key it carries, and no path component comes
 * from the line. Returns null when installed, else the rejection reason.
 */
export function installMemoEntry(line: string, env: Env, now: number = Date.now()): string | null {
  const e = parseLine(line.trim())
  if (!e) return 'malformed'
  const dir = gateMemoDir(env)
  const wrote =
    e.kind === 'toolchain'
      ? writeToolchainSidecar(dir, e, now)
      : writeEntry(dir, e.key, e.passedAt, now)
  return wrote === null ? null : `write_failed:${wrote}`
}
