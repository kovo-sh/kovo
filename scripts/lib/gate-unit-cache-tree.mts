/**
 * Gate unit cache tree facts (GATE-CACHE-S2b-2): what a PASS is keyed on beyond its traced reads, computed the same way
 * by the producer (its checkout) and the coordinator (`<targetSha>^{tree}`), so the coordinator never trusts a node's
 * claim about either.
 *
 *   harness:  the untraced runner side of a unit verdict, per lane (`HARNESS_ROOTS`): a test unit is keyed on the
 *             fast-test runner, the warm driver, the hermetic env / TAP judge and the unit-process preloads; a static
 *             unit on the static-check runner. Each root's in-tree RUNTIME imports are followed transitively (one
 *             `ts.createSourceFile` parse per file, no binder / typechecker; relative specifiers only: bare packages
 *             are the toolchain's `deps`; an `import type` / `export type` is erased before it runs, so it is no
 *             input), plus `KOVO_LEAK_DETECT`. `test-tiers.ts` is a test root: the runner's quarantine manifest decides
 *             which failing cases the verdict absorbs, and `run-fast-tests.sh` (unscanned: `.sh`) is its only loader.
 *             A file the unit itself reads after the tracer installs (`handle-leak-baseline.json`) is a traced read.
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
import { isKernelOrCriticalTestFile, parseTestFileTags } from '../test-tiers.ts'
import type { Read } from './gate-unit-cache.mts'

/** The checkout bytes of each requested path (null: absent or not a regular file). */
export type BlobReader = (paths: readonly string[]) => ReadonlyMap<string, Buffer | null>

/** A gate lane with its own runner (the `<lane>` of a `<lane>:<name>` unit id). */
export type HarnessLane = 'test' | 'static'

/**
 * The untraced runner files each lane's unit verdicts depend on (their in-tree runtime imports are followed):
 *   test:   `run-fast-tests.sh` (scheduling + the verdict judge), the warm driver, `runtime-profile.ts` (hermetic argv /
 *           env, TAP parser), the TAP reporter (node:test loads it, the tracer never sees it) and the preloads a unit
 *           process loads before the unit tracer installs (CPU probe, leak detector, which hosts the tracer, and the
 *           repo-guard shared-program hook), plus `test-tiers.ts`: its
 *           quarantine manifest feeds the runner's pass bit (`checkQuarantineManifest`), and the runner that loads it is
 *           a `.sh` root whose inline imports are never scanned.
 *   static: the static-check runner and its shared program cache.
 * Every lane also keys the unit tracer (its import closure): its own modules are harness, never per-unit reads
 * (`gate-unit-cache-tracer-hooks.mts` TRACER_HARNESS_FILES).
 */
export const HARNESS_ROOTS: Readonly<Record<HarnessLane, readonly string[]>> = {
  test: [
    'scripts/run-fast-tests.sh',
    'scripts/lib/fast-test-runner-driver.mts',
    'scripts/runtime-profile.ts',
    'scripts/lib/fast-test-cpu-preload.mts',
    'scripts/lib/leak-detector-preload.ts',
    'scripts/lib/fast-test-tap-reporter.mts',
    'scripts/lib/fast-test-shared-program-hook.mts',
    'scripts/test-tiers.ts',
    'scripts/lib/test-import-trace.mts',
  ],
  static: [
    'scripts/run-static-checks.ts',
    'scripts/lib/static-program-cache.mts',
    'scripts/lib/test-import-trace.mts',
  ],
}

/**
 * The harness roots of lane `lane`: its own runner's, or every lane's for any other lane (an ad-hoc / fixture lane is
 * keyed on every runner, never on fewer files than a real lane).
 */
function harnessRoots(lane: string): readonly string[] {
  if (lane === 'test' || lane === 'static') return HARNESS_ROOTS[lane]
  return [...new Set([...HARNESS_ROOTS.test, ...HARNESS_ROOTS.static])]
}

/** The `<lane>` of unit id `<lane>:<name>` (`''` without one: every lane's roots). */
const unitLane = (unit: string): string => {
  const at = unit.indexOf(':')
  return at < 0 ? '' : unit.slice(0, at)
}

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

type Ts = typeof import('typescript-v6')
let tsMod: Ts | null = null
/**
 * The module specifiers `text` loads at runtime: static imports and re-exports (not `import type` / `export type`,
 * which are erased before the module runs; an inline `{ type X }` import still loads its module), `import x =
 * require(...)`, and literal `import(...)` / `require(...)` calls. One syntax-only parse, loaded on first harness key.
 */
function runtimeSpecifiers(path: string, text: string): string[] {
  const ts = (tsMod ??= createRequire(import.meta.url)('typescript-v6') as Ts)
  const out: string[] = []
  const visit = (n: import('typescript-v6').Node): void => {
    if (ts.isImportDeclaration(n)) {
      if (!n.importClause?.isTypeOnly && ts.isStringLiteral(n.moduleSpecifier))
        out.push(n.moduleSpecifier.text)
    } else if (ts.isExportDeclaration(n)) {
      if (!n.isTypeOnly && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier))
        out.push(n.moduleSpecifier.text)
    } else if (ts.isImportEqualsDeclaration(n)) {
      const ref = n.moduleReference
      if (!n.isTypeOnly && ts.isExternalModuleReference(ref) && ts.isStringLiteral(ref.expression))
        out.push(ref.expression.text)
    } else if (ts.isCallExpression(n)) {
      const [arg] = n.arguments
      const callee = n.expression
      const loads =
        callee.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(callee) && callee.text === 'require')
      if (loads && arg !== undefined && ts.isStringLiteralLike(arg)) out.push(arg.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(ts.createSourceFile(path, text, ts.ScriptTarget.Latest, false))
  return out
}

/**
 * The harness key of lane `lane` in the checkout `read` sees under `env` (its `harnessRoots` and their transitive
 * in-tree runtime imports).
 */
export function harnessKey(
  read: BlobReader,
  lane: string,
  env: Readonly<Record<string, string | null | undefined>>,
): HarnessKey {
  const seen = new Map<string, string>()
  let level = [...harnessRoots(lane)]
  while (level.length > 0) {
    const bytes = read(level)
    const next: string[] = []
    for (const path of level) {
      const buf = bytes.get(path) ?? null
      seen.set(path, buf === null ? 'absent' : sha256(buf))
      if (buf === null || !SCANNED_EXT.test(path)) continue
      for (const spec of runtimeSpecifiers(path, buf.toString('utf8'))) {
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

/**
 * A unit whose file (`<lane>:<file>`) is a kernel / critical test: by name, or by a leading `@kernel` header tag read
 * from `read` (the producer checkout / the target tree; the repo's full definition, `isKernelOrCriticalTestFileWithTags`).
 * Bedrock, never a hit.
 */
export function kernelTestUnit(unit: string, read: BlobReader): string | null {
  const name = unit.slice(unit.indexOf(':') + 1)
  if (isKernelOrCriticalTestFile(name)) return name
  const bytes = read([name]).get(name) ?? null
  return bytes !== null && parseTestFileTags(bytes.toString('utf8')).kernel ? name : null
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
  const testUnit = kernelTestUnit(entry.unit, t.read)
  if (testUnit !== null) return { reason: 'bedrock', detail: `kernel_test:${testUnit}` }
  const manifest = t.read([KERNEL_MANIFEST]).get(KERNEL_MANIFEST) ?? null
  const kernel = kernelBedrockRead(kernelMembers(manifest?.toString('utf8') ?? null), entry.reads)
  if (kernel !== null) return { reason: 'bedrock', detail: `kernel_read:${kernel}` }
  const harness = harnessKey(t.read, unitLane(entry.unit), entry.harness.env)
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
