#!/usr/bin/env node
/**
 * Identity-based, shrink-only open-FN ratchet (`$0`, <0.5s, read-only).
 *
 * Inventories (auto-discovered per-item records, git-tracked + untracked-unignored):
 *   - `tests/fixtures/quirk-matrix/open-fn/<shard>/<stem>.json`: matrix `tdd_target` records, identity
 *     `<shard>/<defect>/<wire>`;
 *   - `tests/fixtures/kernel-fuzz/overstrict-fn/<stem>.json`: kernel-fuzzer over-strict FN records, identity `<cell>`.
 * Each record is strict-parsed by the same quirk-kit parser the suites load it with (bad record => exit 2).
 *
 * Invariants (fail closed, exit 1):
 *   a) Unwaivable 0.0% FP law: no identity may contain `:clean` or a `fp-*` part (any case) — a false
 *      positive is never parked as a known quirk (`--allow-new-axis` never waives it).
 *   b) Identity shrink-only: vs `--base` (default `origin/main` if it resolves) every identity must already exist at
 *      the base. Count is irrelevant: an equal-count swap (one record retired, another added) still fails. A new
 *      identity is authorized only by an exact `Allow-new-tdd-target: <identity>` commit trailer in `<base>..HEAD`,
 *      or wholesale by `--allow-new-axis`.
 *   c) No duplicate identity inside one inventory.
 *   d) Monolithic ledgers are banned: any `known-open-fn.json` / `known-overstrict-fn.json` file, or a
 *      `KNOWN_OPEN_FN_CELLS` / `KNOWN_OVERSTRICT_KERNEL_FNS` literal block in the suites that used to hold one.
 *
 * Usage: node scripts/check-quirk-ratchet.ts [--base <ref>] [--json] [--allow-new-axis]
 * Exit: 0 ok | 1 ratchet violation | 2 bad record / unreadable source / unresolvable explicit base.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { basename, dirname, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import {
  parseOpenFnTarget,
  parseOverstrictFn,
} from '../tests/helpers/quirk-kit/ratchet-and-shrink.ts'

type InventoryKind = 'open_fn' | 'overstrict_fn'

interface InventorySpec {
  readonly kind: InventoryKind
  /** Repo-relative directory, trailing slash. */
  readonly root: string
}

const INVENTORIES: readonly InventorySpec[] = [
  { kind: 'open_fn', root: 'tests/fixtures/quirk-matrix/open-fn/' },
  { kind: 'overstrict_fn', root: 'tests/fixtures/kernel-fuzz/overstrict-fn/' },
]
const MONOLITHIC_LEDGERS = ['known-open-fn.json', 'known-overstrict-fn.json']
const BLOCK_FILES = [
  'tests/zero-llm-quirk-matrix.test.ts',
  'tests/kernel-property-fn-fp-fuzzer.test.ts',
]
const BLOCK_DECL = /\b(?:const|let|var)\s+(KNOWN_OPEN_FN_CELLS|KNOWN_OVERSTRICT_KERNEL_FNS)\b/g
const FALLBACK_BASE = 'origin/main'
const ALLOW_TRAILER = 'Allow-new-tdd-target'

type Failure = Error & { exitCode: number }
const fail = (message: string, exitCode = 2): Failure =>
  Object.assign(new Error(message), { exitCode })

interface InventoryReport {
  kind: InventoryKind
  root: string
  count: number
  baseCount: number | null
  added: string[]
  removed: string[]
  allowedByTrailer: string[]
}

type Violation =
  | { kind: 'fp_law'; path: string; keys: string[] }
  | { kind: 'duplicate_identity'; path: string; keys: string[] }
  | { kind: 'tdd_target_grew'; path: string; keys: string[]; count: number; baseCount: number }
  | { kind: 'monolithic_ledger'; path: string; keys: string[] }

function git(repo: string, args: string[]): string | null {
  try {
    return execFileSync('git', ['-C', repo, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 64 << 20,
    })
  } catch {
    // Callers decide: a missing blob / unresolvable ref is data here, never an ignored crash.
    return null
  }
}

const lines = (out: string, sep: string): string[] => out.split(sep).filter(Boolean)

/* ---------------- identity ---------------- */

/** Identity of one record, from the same strict parser the suites load it with. */
function identityOf(spec: InventorySpec, path: string, text: string): string {
  const stem = basename(path).slice(0, -'.json'.length)
  try {
    if (spec.kind === 'overstrict_fn') {
      if (dirname(path) + '/' !== spec.root) throw new Error('records must sit directly under root')
      return parseOverstrictFn(stem, text).cell
    }
    const t = parseOpenFnTarget(stem, text)
    if (dirname(path) !== `${spec.root}${t.shard}`)
      throw new Error(`filed outside its shard directory ${t.shard}/`)
    return `${t.shard}/${t.defect}/${t.wire}`
  } catch (err) {
    throw fail(`${path}: ${(err as Error).message}`)
  }
}

/** Identities present on one side; `added` / `removed` by identity, never by count. */
function diffInventory(
  prev: readonly string[],
  cur: readonly string[],
): { added: string[]; removed: string[] } {
  const [p, c] = [new Set(prev), new Set(cur)]
  return { added: [...c].filter(k => !p.has(k)), removed: [...p].filter(k => !c.has(k)) }
}

const isFpKey = (k: string): boolean =>
  k.toLowerCase().includes(':clean') ||
  k.split(/[:/]/).some(part => part.toLowerCase().startsWith('fp-'))

/* ---------------- sources ---------------- */

function listWorking(repo: string, pathspecs: string[]): string[] {
  const out = git(repo, [
    'ls-files',
    '-z',
    '--cached',
    '--others',
    '--exclude-standard',
    '--',
    ...pathspecs,
  ])
  if (out === null) throw fail(`not a git repository: ${repo}`)
  return [...new Set(lines(out, '\0'))].filter(p => existsSync(resolve(repo, p))).sort()
}

const isRecordPath = (p: string): boolean => p.endsWith('.json')

function workingIdentities(repo: string, spec: InventorySpec): { path: string; id: string }[] {
  return listWorking(repo, [spec.root])
    .filter(isRecordPath)
    .map(path => ({ path, id: identityOf(spec, path, readFileSync(resolve(repo, path), 'utf8')) }))
}

/**
 * Paths under the inventory roots whose content at `base` differs from the working tree (added, modified, deleted,
 * type-changed; renames split into delete + add). One `git diff`, so an untouched inventory costs zero blob reads.
 */
function changedSinceBase(repo: string, base: string): Set<string> {
  const roots = INVENTORIES.map(spec => spec.root)
  const out = git(repo, ['diff', '--name-only', '-z', '--no-renames', base, '--', ...roots])
  if (out === null) throw fail(`cannot diff ${roots.join(' ')} against ${base}`)
  return new Set(lines(out, '\0'))
}

/** Reads `<base>:<path>` blobs with ONE `git cat-file --batch` process (fail closed on any missing object). */
function readBaseBlobs(repo: string, base: string, paths: readonly string[]): Map<string, string> {
  const blobs = new Map<string, string>()
  if (!paths.length) return blobs
  if (paths.some(p => p.includes('\n')))
    throw fail(`unsupported newline in a record path at ${base}`)
  let out: Buffer
  try {
    out = execFileSync('git', ['-C', repo, 'cat-file', '--batch'], {
      input: paths.map(p => `${base}:${p}\n`).join(''),
      stdio: ['pipe', 'pipe', 'pipe'],
      maxBuffer: 256 << 20,
    })
  } catch (err) {
    throw fail(`cannot read record blobs at ${base}: ${(err as Error).message}`)
  }
  let at = 0
  for (const path of paths) {
    const eol = out.indexOf(0x0a, at)
    const header = eol < 0 ? '' : out.toString('utf8', at, eol)
    const m = /^[0-9a-f]+ blob (\d+)$/.exec(header)
    if (!m) throw fail(`cannot read ${path} at ${base} (${header || 'truncated cat-file output'})`)
    const end = eol + 1 + Number(m[1])
    if (end > out.length) throw fail(`truncated cat-file output for ${path} at ${base}`)
    blobs.set(path, out.toString('utf8', eol + 1, end))
    at = end + 1
  }
  return blobs
}

/**
 * Identities at `base`. A base record whose path is unchanged in the working tree has byte-identical content, so its
 * identity is the working one; only changed / deleted records are read back from the base blob.
 */
function baseIdentities(
  repo: string,
  base: string,
  spec: InventorySpec,
  working: readonly { path: string; id: string }[],
  changed: ReadonlySet<string>,
): string[] | null {
  const listed = git(repo, ['ls-tree', '-r', '-z', '--name-only', base, '--', spec.root])
  if (listed === null) throw fail(`cannot list ${spec.root} at ${base}`)
  const paths = lines(listed, '\0').filter(isRecordPath)
  if (!paths.length) return null
  const workingId = new Map(working.map(r => [r.path, r.id]))
  const stale = paths.filter(p => changed.has(p) || !workingId.has(p))
  const blobs = readBaseBlobs(repo, base, stale)
  return paths.map(path => {
    const text = blobs.get(path)
    if (text !== undefined) return identityOf(spec, path, text)
    const id = workingId.get(path)
    if (id === undefined) throw fail(`cannot read ${path} at ${base}`)
    return id
  })
}

function allowTrailers(repo: string, base: string): Set<string> {
  const fmt = `--format=%(trailers:key=${ALLOW_TRAILER},valueonly,separator=%x00)%x00`
  const out = git(repo, ['log', fmt, `${base}..HEAD`])
  if (out === null) throw fail(`cannot read commit trailers in ${base}..HEAD`)
  return new Set(
    lines(out, '\0')
      .map(v => v.trim())
      .filter(Boolean),
  )
}

function monolithicLedgers(repo: string): Violation[] {
  const found: Violation[] = listWorking(
    repo,
    MONOLITHIC_LEDGERS.map(n => `*${n}`),
  ).map(path => ({
    kind: 'monolithic_ledger',
    path,
    keys: [basename(path)],
  }))
  for (const path of BLOCK_FILES) {
    const abs = resolve(repo, path)
    if (!existsSync(abs)) continue
    const blocks = [...readFileSync(abs, 'utf8').matchAll(BLOCK_DECL)].map(m => m[1]!)
    if (blocks.length) found.push({ kind: 'monolithic_ledger', path, keys: blocks })
  }
  return found
}

/* ---------------- main ---------------- */

const OPTIONS = {
  base: { type: 'string' },
  json: { type: 'boolean', default: false },
  'allow-new-axis': { type: 'boolean', default: false },
} as const

function resolveBase(repo: string, explicit: string | undefined): string | null {
  const ref = explicit ?? FALLBACK_BASE
  const sha = git(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])?.trim()
  if (sha) return sha
  if (explicit !== undefined) throw fail(`--base: cannot resolve ${explicit}`)
  return null
}

function run(argv: string[]): { code: number; report: Record<string, unknown> } {
  const { values } = parseArgs({ args: argv, options: OPTIONS, strict: true })
  const cwd = process.cwd()
  const repo = git(cwd, ['rev-parse', '--show-toplevel'])?.trim()
  if (!repo) throw fail(`not a git repository: ${cwd}`)
  const allowNewAxis = values['allow-new-axis']
  const base = resolveBase(repo, values.base)
  const allowed = base ? allowTrailers(repo, base) : new Set<string>()
  const changed = base ? changedSinceBase(repo, base) : new Set<string>()
  const violations: Violation[] = monolithicLedgers(repo)
  const reports: InventoryReport[] = []
  for (const spec of INVENTORIES) {
    const cur = workingIdentities(repo, spec)
    const prev = base ? baseIdentities(repo, base, spec, cur, changed) : null
    if (!cur.length && prev === null) continue
    const ids = cur.map(r => r.id)
    const fp = ids.filter(isFpKey)
    if (fp.length) violations.push({ kind: 'fp_law', path: spec.root, keys: fp })
    const dup = ids.filter((k, i) => ids.indexOf(k) !== i)
    if (dup.length) violations.push({ kind: 'duplicate_identity', path: spec.root, keys: dup })
    const { added, removed } = base ? diffInventory(prev ?? [], ids) : { added: [], removed: [] }
    const allowedByTrailer = added.filter(k => allowed.has(k))
    const unauthorized = added.filter(k => !allowed.has(k))
    reports.push({
      kind: spec.kind,
      root: spec.root,
      count: ids.length,
      baseCount: prev?.length ?? (base ? 0 : null),
      added,
      removed,
      allowedByTrailer,
    })
    if (unauthorized.length && !allowNewAxis) {
      violations.push({
        kind: 'tdd_target_grew',
        path: spec.root,
        keys: unauthorized,
        count: ids.length,
        baseCount: prev?.length ?? 0,
      })
    }
  }
  const report = {
    ok: violations.length === 0,
    checked: reports.length,
    base,
    allowNewAxis,
    inventories: reports,
    violations,
  }
  return { code: violations.length ? 1 : 0, report }
}

function render(r: Record<string, unknown>): string {
  const violations = r.violations as Violation[]
  const out = [
    `check-quirk-ratchet: ${r.ok ? 'PASS' : 'FAIL'} (${r.checked} inventory(ies), base ${r.base ?? 'none'})`,
  ]
  for (const v of violations) {
    const keys = v.keys.join(', ')
    if (v.kind === 'fp_law')
      out.push(`  FAIL [fp_law] ${v.path}: FP entries can never be parked as open FN: ${keys}`)
    else if (v.kind === 'duplicate_identity')
      out.push(`  FAIL [duplicate_identity] ${v.path}: ${keys}`)
    else if (v.kind === 'monolithic_ledger')
      out.push(
        `  FAIL [monolithic_ledger] ${v.path}: ${keys}; use auto-discovered per-item records`,
      )
    else
      out.push(
        `  FAIL [tdd_target_grew] ${v.path}: new identity ${keys} (${v.baseCount} -> ${v.count});` +
          ` needs an \`${ALLOW_TRAILER}: <identity>\` trailer or --allow-new-axis`,
      )
  }
  return `${out.join('\n')}\n`
}

export function main(): number {
  const json = process.argv.includes('--json')
  try {
    const { code, report } = run(process.argv.slice(2))
    process.stdout.write(json ? `${JSON.stringify(report)}\n` : render(report))
    return code
  } catch (err) {
    const e = err as { message?: string; exitCode?: number }
    process.stderr.write(`check-quirk-ratchet: ${e.message}\n`)
    return e.exitCode ?? 2
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main()
