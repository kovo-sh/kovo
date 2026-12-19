/**
 * Gate unit cache tree facts (GATE-CACHE-S2b-2): what a PASS is keyed on beyond its traced reads, computed the same way
 * by the producer (its checkout) and the coordinator (`<targetSha>^{tree}`), so the coordinator never trusts a node's
 * claim about either.
 *
 *   harness:  the untraced runner side of a unit verdict: the fast-test / static-check runners, their preloads, the
 *             leak baseline, the tier tables and every in-tree module they import (transitively; `ts.preProcessFile`
 *             scanner, relative specifiers only: bare packages are the toolchain's `deps`), plus `KOVO_LEAK_DETECT`.
 *             `harnessKey` hashes each path's bytes (or `absent`) with the env values the entry carries verbatim.
 *   tree:     `gitTreeReader` lists `<sha>^{tree}` once and reads blobs through one `git cat-file --batch` per call.
 *   verify:   `verifyAgainstTree` re-derives an entry's producer tree, harness digest and every `blob` read digest from the
 *             target tree, and rejects a kernel-manifest / kernel-dir read or a kernel / critical test unit (Bedrock).
 *   kernel:   `kernelReads` splits a local unit's kernel reads into blob-equality reuse vs. an uncommitted-kernel Bedrock.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join, posix } from 'node:path'
import { isKernelOrCriticalTestFile } from '../test-tiers.ts'
import type { Read } from './gate-unit-cache.mts'

/** The checkout bytes of each requested path (null: absent or not a regular file). */
export type BlobReader = (paths: readonly string[]) => ReadonlyMap<string, Buffer | null>

/** The untraced runner files every unit verdict depends on (their in-tree imports are followed). */
export const HARNESS_ROOTS: readonly string[] = [
  'scripts/run-fast-tests.sh',
  'scripts/lib/fast-test-runner-driver.mts',
  'scripts/lib/fast-test-cpu-preload.mts',
  'scripts/lib/leak-detector-preload.ts',
  'scripts/handle-leak-baseline.json',
  'scripts/runtime-profile.ts',
  'scripts/test-tiers.ts',
  'scripts/lib/static-program-cache.mts',
  'scripts/run-static-checks.ts',
]
/** Runner env the harness reads (never a traced unit read: it shapes the runner, not the unit). */
export const HARNESS_ENV: readonly string[] = ['KOVO_LEAK_DETECT']

export interface HarnessKey {
  readonly digest: string
  /** The harness env values the producer ran under (verbatim: the coordinator re-hashes them with the tree). */
  readonly env: Readonly<Record<string, string | null>>
}

export const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'
export const KERNEL_DIRS: readonly string[] = ['src/server/kernel/', 'src/server/proof-kernel/']
const SCANNED_EXT = /\.(?:[cm]?ts|[cm]?js|tsx|jsx)$/
const TREE_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/

const sha256 = (b: string | Buffer): string => createHash('sha256').update(b).digest('hex')

type PreProcess = (
  text: string,
  readImports: boolean,
  detectJs: boolean,
) => {
  readonly importedFiles: readonly { readonly fileName: string }[]
}
let preProcess: PreProcess | null = null
/** The scanner-only pre-processor (no AST, no typechecker), loaded on first harness key. */
function importSpecifiers(text: string): string[] {
  preProcess ??= (createRequire(import.meta.url)('typescript-v6') as { preProcessFile: PreProcess })
    .preProcessFile
  return preProcess(text, true, true).importedFiles.map(f => f.fileName)
}

/** The harness key of the checkout `read` sees under `env` (transitive in-tree imports of `HARNESS_ROOTS`). */
export function harnessKey(
  read: BlobReader,
  env: Readonly<Record<string, string | null | undefined>>,
): HarnessKey {
  const seen = new Map<string, string>()
  let level = [...HARNESS_ROOTS]
  while (level.length > 0) {
    const bytes = read(level)
    const next: string[] = []
    for (const path of level) {
      const buf = bytes.get(path) ?? null
      seen.set(path, buf === null ? 'absent' : sha256(buf))
      if (buf === null || !SCANNED_EXT.test(path)) continue
      for (const spec of importSpecifiers(buf.toString('utf8'))) {
        const clean = spec.replace(/[?#].*$/, '')
        if (!clean.startsWith('./') && !clean.startsWith('../')) continue
        const target = posix.normalize(posix.join(posix.dirname(path), clean))
        if (target.startsWith('../') || seen.has(target) || next.includes(target)) continue
        if (!level.includes(target)) next.push(target)
      }
    }
    level = next
  }
  const vals: Record<string, string | null> = {}
  for (const name of HARNESS_ENV) vals[name] = env[name] ?? null
  const files = [...seen.entries()].sort(([a], [b]) => (a < b ? -1 : 1))
  return { digest: sha256(JSON.stringify({ files, env: vals })), env: vals }
}

export function isHarnessKey(x: unknown): x is HarnessKey {
  const h = x as Record<string, unknown> | null
  if (typeof h !== 'object' || h === null || typeof h.digest !== 'string') return false
  const env = h.env as Record<string, unknown> | null
  return (
    typeof env === 'object' &&
    env !== null &&
    Object.keys(env).length === HARNESS_ENV.length &&
    HARNESS_ENV.every(n => env[n] === null || typeof env[n] === 'string')
  )
}

/** A producer checkout's bytes (`root`-relative; a non-file is absent). */
export function worktreeReader(root: string): BlobReader {
  return paths =>
    new Map(
      paths.map(p => {
        const abs = join(root, p)
        const st = statSync(abs, { throwIfNoEntry: false })
        return [p, st?.isFile() ? readFileSync(abs) : null] as const
      }),
    )
}

/** `git rev-parse <rev>^{tree}` in `dir`, or `none` (no git / unresolvable). */
export function treeOf(dir: string, rev: string): string {
  const r = spawnSync('git', ['-C', dir, 'rev-parse', '--verify', '--quiet', `${rev}^{tree}`], {
    encoding: 'utf8',
  })
  const tree = r.status === 0 ? r.stdout.trim() : ''
  return TREE_RE.test(tree) ? tree : 'none'
}

export const isTreeId = (v: unknown): v is string =>
  typeof v === 'string' && (v === 'none' || TREE_RE.test(v))

interface TreeEntry {
  readonly mode: string
  readonly oid: string
}

export interface GitTree {
  readonly tree: string
  entry(path: string): TreeEntry | null
  readonly read: BlobReader
}

/** `<sha>^{tree}` of `repoDir` (throws on a git fault: the caller reports it as a shadow fault). */
export function gitTreeReader(repoDir: string, sha: string): GitTree {
  const tree = treeOf(repoDir, sha)
  if (tree === 'none') throw new Error(`gate-unit-cache-tree: ${sha} has no tree in ${repoDir}`)
  const ls = spawnSync('git', ['-C', repoDir, 'ls-tree', '-r', '-z', '--full-tree', tree], {
    maxBuffer: 1 << 30,
  })
  if (ls.status !== 0)
    throw new Error(`gate-unit-cache-tree: git ls-tree ${tree} exited ${ls.status}`)
  const entries = new Map<string, TreeEntry>()
  for (const rec of ls.stdout.toString('utf8').split('\0')) {
    const tab = rec.indexOf('\t')
    if (tab < 0) continue
    const [mode, type, oid] = rec.slice(0, tab).split(' ')
    if (type === 'blob' && mode && oid) entries.set(rec.slice(tab + 1), { mode, oid })
  }
  const blobs = new Map<string, Buffer>()
  return {
    tree,
    entry: p => entries.get(p) ?? null,
    read(paths) {
      const want = paths
        .map(p => entries.get(p))
        .filter(e => e !== undefined && e.mode !== '120000')
      const missing = [...new Set(want.map(e => e!.oid))].filter(o => !blobs.has(o))
      for (const [oid, buf] of catBlobs(repoDir, missing)) blobs.set(oid, buf)
      return new Map(
        paths.map(p => {
          const e = entries.get(p)
          return [
            p,
            e === undefined || e.mode === '120000' ? null : (blobs.get(e.oid) ?? null),
          ] as const
        }),
      )
    },
  }
}

/** One `git cat-file --batch` over `oids` (throws on a git fault or a short read). */
function catBlobs(repoDir: string, oids: readonly string[]): Map<string, Buffer> {
  const out = new Map<string, Buffer>()
  if (oids.length === 0) return out
  const r = spawnSync('git', ['-C', repoDir, 'cat-file', '--batch'], {
    input: `${oids.join('\n')}\n`,
    maxBuffer: 1 << 30,
  })
  if (r.status !== 0) throw new Error(`gate-unit-cache-tree: git cat-file exited ${r.status}`)
  const buf = r.stdout
  let at = 0
  for (const oid of oids) {
    const nl = buf.indexOf(0x0a, at)
    const header = buf.subarray(at, nl).toString('utf8').split(' ')
    if (nl < 0 || header[0] !== oid || header[1] !== 'blob')
      throw new Error(
        `gate-unit-cache-tree: cat-file answered ${JSON.stringify(header.join(' '))} for ${oid}`,
      )
    const size = Number(header[2])
    out.set(oid, buf.subarray(nl + 1, nl + 1 + size))
    at = nl + 1 + size + 1
  }
  return out
}

/** A read of a checkout path (blob / untracked / absent / dir). */
export type PathRead = Extract<Read, { readonly path: string }>

/** A path read of a kernel-manifest member, a kernel dir (or a deep listing over one), or the manifest itself. */
function isKernelRead(kernel: ReadonlySet<string>, r: Read): r is PathRead {
  if (r.kind === 'env' || r.kind === 'spawn' || r.kind === 'host') return false
  const p = r.path
  if (p === KERNEL_MANIFEST || kernel.has(p) || KERNEL_DIRS.some(d => p.startsWith(d))) return true
  return r.kind === 'dir' && r.deep && KERNEL_DIRS.some(d => d.startsWith(`${p}/`) || p === '')
}

/** The first kernel read (coordinator admit Bedrock: a pulled entry reading the kernel is never signed). */
export function kernelBedrockRead(
  kernel: ReadonlySet<string>,
  reads: readonly Read[],
): string | null {
  for (const r of reads) if (isKernelRead(kernel, r)) return r.path
  return null
}

/**
 * A unit's kernel reads for local shadow reuse (`GATE-CACHE-KERNEL-READS: a`): `blob_eq` when every one is a clean
 * tracked blob, an absent probe or a dir digest, each re-derived byte-for-byte at lookup (any changed, added or
 * missing kernel blob is a miss); `bedrock` on an `untracked` kernel read (an uncommitted or dirty kernel file has no
 * git blob to pin): never a hit.
 */
export type KernelReads =
  | { readonly kind: 'none' }
  | { readonly kind: 'blob_eq'; readonly reads: readonly PathRead[] }
  | { readonly kind: 'bedrock'; readonly path: string }

export function kernelReads(kernel: ReadonlySet<string>, reads: readonly Read[]): KernelReads {
  const hits = reads.filter((r): r is PathRead => isKernelRead(kernel, r))
  const dirty = hits.find(r => r.kind === 'untracked')
  if (dirty !== undefined) return { kind: 'bedrock', path: dirty.path }
  return hits.length === 0 ? { kind: 'none' } : { kind: 'blob_eq', reads: hits }
}

/** The kernel manifest members in `text` (a missing manifest: none; a torn one throws). */
export function kernelMembers(text: string | null): ReadonlySet<string> {
  return text === null ? new Set() : new Set((JSON.parse(text) as { files: string[] }).files)
}

/** A unit whose name is a kernel / critical test file (`<lane>:<file>`): Bedrock, never a hit. */
export function kernelTestUnit(unit: string): string | null {
  const name = unit.slice(unit.indexOf(':') + 1)
  return isKernelOrCriticalTestFile(name) ? name : null
}

/** Why an entry's claims disagree with the target tree. */
export type TreeReject =
  | { readonly reason: 'tree'; readonly detail: string }
  | { readonly reason: 'harness'; readonly detail: string }
  | { readonly reason: 'blob'; readonly detail: string }
  | { readonly reason: 'bedrock'; readonly detail: string }

/** Verify a pulled entry against the target tree: null when every claim re-derives. */
export function verifyAgainstTree(
  t: GitTree,
  entry: {
    readonly unit: string
    readonly producer: { readonly tree: string }
    readonly harness: HarnessKey
    readonly reads: readonly Read[]
  },
): TreeReject | null {
  if (entry.producer.tree !== t.tree)
    return { reason: 'tree', detail: `claimed=${entry.producer.tree} target=${t.tree}` }
  const testUnit = kernelTestUnit(entry.unit)
  if (testUnit !== null) return { reason: 'bedrock', detail: `kernel_test:${testUnit}` }
  const manifest = t.read([KERNEL_MANIFEST]).get(KERNEL_MANIFEST) ?? null
  const kernel = kernelBedrockRead(kernelMembers(manifest?.toString('utf8') ?? null), entry.reads)
  if (kernel !== null) return { reason: 'bedrock', detail: `kernel_read:${kernel}` }
  const harness = harnessKey(t.read, entry.harness.env)
  if (harness.digest !== entry.harness.digest)
    return { reason: 'harness', detail: `claimed=${entry.harness.digest.slice(0, 12)}` }
  const blobs = entry.reads.filter(r => r.kind === 'blob')
  const bytes = t.read(blobs.map(b => b.path))
  for (const b of blobs) {
    const e = t.entry(b.path)
    const buf = bytes.get(b.path) ?? null
    if (e === null || buf === null || b.digest !== `${e.mode}:${sha256(buf)}`)
      return { reason: 'blob', detail: `path=${b.path}` }
  }
  return null
}
