import { spawnSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join, posix } from 'node:path'
import { TRUSTED_MAINLINE_REFS } from './dispatch-branch-changes.mts'
import { isKernelFencedPath } from './dispatch-lease-overrun.mts'
import { TIMINGS_SEED_REL } from './fast-test-timings-refresh.mts'
import { RETIRED_GENERATED_PATHS } from './merge-train-regen-registry.mts'
import { scanSource } from './test-impact-scan.mts'

const require = createRequire(import.meta.url)

const RULE_DIR = '.agents/rules'
/** The R3-05 rule covers every generated kernel-manifest file, on top of its own frontmatter globs. */
const KERNEL_REVIEW_RULE_FILE = 'r3-05-kernel-review.md'
const FRONTMATTER = /^\uFEFF?---[ \t]*\r?\n((?:[\s\S]*?\r?\n)?)---[ \t]*(?:\r?\n|$)/
const FLOW_ITEM =
  /(?:^|,)\s*("(?:\\.|[^"\\])*"|'(?:''|[^'])*'|(?:\{[^{}]*\}|[^,{}])*?)(?=\s*(?:,|$))/g

type RuleFile = { relPath: string; content: string }
type SelectionOptions = {
  lease?: string[]
  allowKernel?: boolean
  kernelReview?: boolean
  mode?: string
}

function unquote(value: string): string {
  if (value.startsWith('"') && value.endsWith('"'))
    return value.slice(1, -1).replace(/\\(["\\])/g, '$1')
  if (value.startsWith("'") && value.endsWith("'")) return value.slice(1, -1).replace(/''/g, "'")
  return value
}

/** Read the glob list from simple YAML frontmatter. Trigger and description are metadata. */
function ruleGlobs(frontmatter: string): string[] {
  const flow = /^globs:[ \t]*\[([\s\S]*?)\][ \t]*(?:#.*)?$/m.exec(frontmatter)
  if (flow)
    return [...flow[1].matchAll(FLOW_ITEM)].map(([, value]) => unquote(value)).filter(Boolean)

  const block = /^globs:[ \t]*(?:#[^\r\n]*)?\r?\n((?:[ \t]*-[ \t]+[^\r\n]+\r?\n)*)/m.exec(
    frontmatter,
  )
  return [...(block?.[1] ?? '').matchAll(/^[ \t]*-[ \t]+(.+)$/gm)]
    .map(([, value]) => unquote(value.replace(/\s+#.*$/, '').trim()))
    .filter(Boolean)
}

type KernelManifestFiles =
  | { readonly kind: 'listed'; readonly files: readonly string[] }
  | { readonly kind: 'absent' }

/** The generated kernel manifest's `files[]`; `absent` when the tree has no manifest, throws on a malformed one. */
function readKernelManifestFiles(repoRoot: string): KernelManifestFiles {
  let text: string
  try {
    text = readFileSync(join(repoRoot, KERNEL_MANIFEST_LEASE_PATH), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { kind: 'absent' }
    throw err
  }
  let manifest: unknown
  try {
    manifest = JSON.parse(text)
  } catch (err) {
    throw new Error(`${KERNEL_MANIFEST_LEASE_PATH}: ${(err as Error).message}`, { cause: err })
  }
  const files = (manifest as { files?: unknown } | null)?.files
  if (!Array.isArray(files) || !files.every(f => typeof f === 'string'))
    throw new Error(`${KERNEL_MANIFEST_LEASE_PATH}: files[] is not a string array`)
  return { kind: 'listed', files }
}

export function selectMatchingRuleFiles(
  repoRoot: string,
  { lease = [], allowKernel, kernelReview, mode = 'implement' }: SelectionOptions,
): RuleFile[] {
  const includeKernel = allowKernel || kernelReview
  if (mode !== 'implement' || (!lease.length && !includeKernel)) return []

  let filenames: string[]
  try {
    filenames = readdirSync(join(repoRoot, RULE_DIR), { withFileTypes: true })
      .filter(entry => entry.isFile() && entry.name.endsWith('.md'))
      .map(entry => entry.name)
      .sort()
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }

  // Autofix imports the commit metadata from this module without needing the dispatcher CLI graph.
  const {
    leaseGlobsOverlap,
  }: {
    leaseGlobsOverlap: (left: string, right: string) => boolean
  } = require('./kovo-dispatch-greening.mjs')
  const rules: RuleFile[] = []
  for (const filename of filenames) {
    const relPath = `${RULE_DIR}/${filename}`
    const content = readFileSync(join(repoRoot, relPath), 'utf8')
    const globs = ruleGlobs(FRONTMATTER.exec(content)?.[1] ?? '')
    const kernelRule = includeKernel && [filename, ...globs].some(value => /kernel/i.test(value))
    if (filename === KERNEL_REVIEW_RULE_FILE) {
      const manifest = readKernelManifestFiles(repoRoot)
      if (manifest.kind === 'listed') globs.push(...manifest.files)
    }
    if (kernelRule || globs.some(glob => lease.some(path => leaseGlobsOverlap(glob, path)))) {
      rules.push({ relPath, content })
    }
  }
  return rules
}

export function formatInjectedRulesSection(rules: RuleFile[], maxBytes = Infinity): string {
  if (!rules.length) return ''

  const sections = rules.map(
    ({ relPath, content }) => `### ${relPath}\n\n${content.replace(FRONTMATTER, '').trim()}`,
  )
  const full = [`## Applicable Repo Rules (${RULE_DIR}/)`, ...sections].join('\n\n')
  if (Buffer.byteLength(full) <= maxBytes) return full

  const pointers = `Read ${rules.map(({ relPath }) => `\`${relPath}\``).join(', ')}`
  return Buffer.byteLength(pointers) <= maxBytes ? pointers : ''
}

/**
 * Merge-regenerated shared manifests (ACCEL-PARALLEL-KERNEL-MANIFEST-LANES, ENCODE-SPRINT-PRACTICES c):
 * `scripts/kernel-manifest.json` and `scripts/unwired-baseline.json` are derived
 * ratchet output the merge train reconciles across concurrent writers and rebuilds on the composed tip
 * (merge-train-regen-registry.mts rows; the unwired baseline shrink-only fenced). No worker ever leases one: a DAG lease
 * naming one literally is refused (`autofixOwnedLeaseRefusal`), a bot-only write is exempt from DAG_LEASE_VIOLATION
 * (`withAutofixRegenerated`), and a held companion copy never makes a `sibling_collision`. Only the manifest bytes are
 * exempt: every confirmation-kernel lane file keeps the `--allow-kernel` + R3-05 rule (the landing gate reads the lane
 * from the landing repo's manifest, never the branch's), and the manifest itself keeps its `kernelOptIn` rule. A branch
 * landing on a non-main `--target-branch` never reaches the train: the host rebuilds them there as the same bot commit
 * (dispatch-target-manifest-regen.mts, before the pre-merge lanes).
 */
export const KERNEL_MANIFEST_LEASE_PATH = 'scripts/kernel-manifest.json'
export const MERGE_REGENERATED_SHARED_MANIFESTS: readonly string[] = Object.freeze([
  KERNEL_MANIFEST_LEASE_PATH,
  'scripts/unwired-baseline.json',
])

const normalizeLeasePath = (g: string) => String(g).trim().replace(/^\.\//, '')

/** True when a lease glob / path names a merge-regenerated shared manifest literally. */
export function isMergeRegeneratedManifest(glob: string): boolean {
  return MERGE_REGENERATED_SHARED_MANIFESTS.includes(normalizeLeasePath(glob))
}

/** The ENQUEUE_AUTOFIX bot commit contract (enqueue-autofix.mts writes it; the lease gate reads it). */
export const ENQUEUE_AUTOFIX_SUBJECT = 'style(autofix)'
export const ENQUEUE_AUTOFIX_AUTHOR = Object.freeze({
  name: 'kovo-enqueue-autofix',
  email: 'enqueue-autofix@localhost',
})

type GitSpawn = (
  cmd: string,
  args: string[],
  opts: { encoding: 'utf8'; maxBuffer: number; input?: string },
) => { status: number | null; stdout: string | Buffer | null }
// kovo-cap: physical: git stdout buffer for one branch's own-commit log / diff-tree listing.
const GIT_STDOUT_BUFFER_BYTES = 64 << 20
const DIFF_TREE_STDIN = [
  'diff-tree',
  '--stdin',
  '--root',
  '-c',
  '-r',
  '--no-commit-id',
  '--no-renames',
]

/**
 * Files no worker maintains (the fast-test timing seed: its measured refresh, fast-test-timings-refresh.mts, is its one
 * writer): no worker leases them, so a bot-only write is exempt from DAG_LEASE_VIOLATION like a regenerated manifest.
 */
const AUTOFIX_SYNCED_FILES: readonly string[] = Object.freeze([TIMINGS_SEED_REL])

/** Files only ENQUEUE_AUTOFIX and the merge train write: never a worker lease entry (`autofixOwnedLeaseRefusal`). */
export const AUTOFIX_OWNED_LEASE_PATHS: readonly string[] = Object.freeze([
  ...MERGE_REGENERATED_SHARED_MANIFESTS,
  ...AUTOFIX_SYNCED_FILES,
])

/** True when a lease glob / backlog path names an `AUTOFIX_OWNED_LEASE_PATHS` file literally. */
export function isAutofixOwnedLeasePath(glob: string): boolean {
  return AUTOFIX_OWNED_LEASE_PATHS.includes(normalizeLeasePath(glob))
}

/**
 * DAG validation (kovo-dispatch-dag-lease.mjs `orderConcurrentLeases`): the refusal message for the first
 * lease entry of job `id` that names an autofix-owned file literally, else null. A glob that merely covers one is no
 * claim (the bot-only write exemption and companion admission already keep it out of DAG_LEASE_VIOLATION).
 */
export function autofixOwnedLeaseRefusal(id: string, lease: readonly string[]): string | null {
  const named = lease.find(isAutofixOwnedLeasePath)
  if (named === undefined) return null
  return (
    `--dag: job ${id} leases ${JSON.stringify(named)}: ENQUEUE_AUTOFIX (scripts/lib/enqueue-autofix.mts) and the ` +
    'merge train regenerate it (shrink-only for ratchet baselines); drop it from the lease, never hand-edit it'
  )
}

export interface AutofixRegenPolicy {
  readonly allowLedgers: boolean
  /** `--allow-kernel` or `--kernel-review`: only then may an autofix-regenerated kernel manifest leave the lease. */
  readonly kernelOptIn: boolean
}

export interface AutofixRegenWhere {
  readonly repoRoot: string | undefined
  readonly baseSha: string | undefined
  readonly branch: string | null | undefined
  readonly targetRef: string
}

/**
 * Out-of-lease merge-regenerated manifests and `AUTOFIX_SYNCED_FILES` a clean ENQUEUE_AUTOFIX pass alone wrote:
 * touched by >= 1 of the branch's own commits (`<branch> ^baseSha ^main ^origin/main ^targetRef`) that is a
 * single-parent `ENQUEUE_AUTOFIX_AUTHOR` commit with the `ENQUEUE_AUTOFIX_SUBJECT` subject, and by no other own commit
 * (a worker edit, a hand-edited merge resolution). A lease-bound admission (`allowLedgers: false`) gets nothing; the kernel manifest
 * needs `kernelOptIn`; no other path (oxfmt rewrites, kernel source) ever qualifies. Fails closed to an empty list on
 * a landed branch, an unparseable log or any git failure.
 */
function autofixRegeneratedOutOfLease(
  policy: AutofixRegenPolicy,
  where: AutofixRegenWhere,
  outOfLease: readonly string[],
  spawn: GitSpawn = spawnSync,
): string[] {
  const { repoRoot, baseSha, branch, targetRef } = where
  const candidates = outOfLease.filter(
    f =>
      AUTOFIX_SYNCED_FILES.includes(f) ||
      (isMergeRegeneratedManifest(f) && (f !== KERNEL_MANIFEST_LEASE_PATH || policy.kernelOptIn)),
  )
  if (!policy.allowLedgers || !candidates.length || !repoRoot || !baseSha || !branch) return []
  const opts = { encoding: 'utf8' as const, maxBuffer: GIT_STDOUT_BUFFER_BYTES }
  const run = (args: string[], input?: string) =>
    spawn('git', ['-C', repoRoot, ...args], input === undefined ? opts : { ...opts, input })
  const git = (args: string[], input?: string) => {
    const r = run(args, input)
    return r.status === 0 ? String(r.stdout ?? '') : null
  }
  const rev = (ref: string) => git(['rev-parse', '--verify', '--quiet', '--end-of-options', ref])
  const tip = rev(`refs/heads/${branch}^{commit}`)?.trim()
  if (!tip) return []
  const exclude = [baseSha]
  const target = targetRef.startsWith('refs/') ? targetRef : `refs/heads/${targetRef}`
  for (const ref of new Set([...TRUSTED_MAINLINE_REFS, target])) {
    const sha = rev(`${ref}^{commit}`)?.trim()
    if (!sha) continue
    if (run(['merge-base', '--is-ancestor', tip, sha]).status !== 1) return [] // landed / unreadable
    exclude.push(sha)
  }
  const log = git([
    'log',
    '-z',
    '--format=%H%x1f%P%x1f%an%x1f%ae%x1f%s',
    tip,
    ...exclude.map(s => `^${s}`),
  ])
  if (log === null) return []
  const records = log
    .split('\0')
    .filter(Boolean)
    .map(rec => rec.split('\x1f'))
  if (records.some(r => r.length !== 5)) return []
  const isBot = ([, parents, name, email, subject]: string[]) =>
    parents!.split(' ').filter(Boolean).length === 1 &&
    name === ENQUEUE_AUTOFIX_AUTHOR.name &&
    email === ENQUEUE_AUTOFIX_AUTHOR.email &&
    subject!.startsWith(`${ENQUEUE_AUTOFIX_SUBJECT}: `)
  const touched = (shas: string[]) =>
    shas.length ? git([...DIFF_TREE_STDIN, '--name-only', '-z'], `${shas.join('\n')}\n`) : ''
  const byBot = touched(records.filter(isBot).map(r => r[0]!))
  const byOther = touched(records.filter(r => !isBot(r)).map(r => r[0]!))
  if (byBot === null || byOther === null) return []
  const bot = new Set(byBot.split('\0').filter(Boolean))
  const other = new Set(byOther.split('\0').filter(Boolean))
  return candidates.filter(f => bot.has(f) && !other.has(f)).sort()
}

/**
 * `branchLeaseVerdict` post-pass: the out-of-lease files `autofixRegeneratedOutOfLease` exempts move from `outOfLease`
 * to `regenerated` (omitted when empty) and `ok` is recomputed over what is left.
 */
export function withAutofixRegenerated<T extends { ok: boolean; outOfLease: string[] }>(
  audit: T,
  policy: AutofixRegenPolicy,
  where: AutofixRegenWhere,
): T & { regenerated?: string[] } {
  const regenerated = autofixRegeneratedOutOfLease(policy, where, audit.outOfLease)
  if (!regenerated.length) return audit
  const outOfLease = audit.outOfLease.filter(f => !regenerated.includes(f))
  return { ...audit, ok: outOfLease.length === 0, outOfLease, regenerated }
}

/**
 * Generated / shared bookkeeping JSON baselines (MASTER-PLAN-ASAP a): timing seeds and ratchet baselines every worker
 * or ENQUEUE_AUTOFIX pass may refresh as a side effect; the merge train reconciles concurrent writers and its merged-
 * tree gate re-checks them. Out of lease they are auto-admitted (`withBookkeepingBaselines`; OPTIMISTIC-GIT-CONCURRENCY:
 * a sibling lease is a soft hint, never a claim). Never a source / kernel / agent doc path. A retired
 * generated file is admitted too: an open branch may still carry an edit, and a conflict on it takes main's side.
 */
export const BOOKKEEPING_BASELINE_FILES: readonly string[] = Object.freeze([
  TIMINGS_SEED_REL,
  ...RETIRED_GENERATED_PATHS,
  'scripts/unwired-baseline.json',
  'scripts/prose-coaching-baseline.json',
  'scripts/obligation-ir-pending.json',
])

/**
 * `branchLeaseVerdict` post-pass: out-of-lease `BOOKKEEPING_BASELINE_FILES` move from `outOfLease` to `bookkeeping`
 * (omitted when empty) and `ok` is recomputed. A lease-bound admission
 * (`allowLedgers: false`) admits none: its bookkeeping edits must sit inside the explicit lease.
 */
export function withBookkeepingBaselines<T extends { ok: boolean; outOfLease: string[] }>(
  audit: T,
  policy: { readonly allowLedgers: boolean },
): T & { bookkeeping?: string[] } {
  if (!policy.allowLedgers) return audit
  const bookkeeping = audit.outOfLease.filter(f => BOOKKEEPING_BASELINE_FILES.includes(f))
  if (!bookkeeping.length) return audit
  const outOfLease = audit.outOfLease.filter(f => !bookkeeping.includes(f))
  return { ...audit, ok: outOfLease.length === 0, outOfLease, bookkeeping }
}

/** Repo test files the fast-test runner schedules (the timing seed's key space too). */
export const FAST_TEST_FILE_RE = /^tests\/.+\.test\.(?:ts|mts|mjs|js)$/
/** Leased literal files under these roots pull in their direct test importers (`expandDirectTestImportersForLease`). */
const IMPORTER_SOURCE_ROOTS = ['src/', 'scripts/']

type TestImporterExpansion =
  | { readonly kind: 'expanded'; readonly files: readonly string[] }
  | { readonly kind: 'unreadable'; readonly reason: string }

function readTrackedTest(path: string): string | null {
  try {
    return readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/**
 * Pre-dispatch test-lease expansion (SPEED-PROCESS-NEXT b): the tracked `tests/**` suites that DIRECTLY import (a
 * runtime, non-type-only edge per test-impact-scan.mts `scanSource`, the merge gate's own import scanner) a LITERAL leased
 * `src/` / `scripts/` file, minus the tests the lease already covers, every kernel-fenced test (`isKernelFencedPath`) and every importer of
 * a kernel-manifest source (sorted). A
 * wildcard glob names files the worker may never edit, and its importer fan-out (hundreds of suites under one
 * subtree) would hold suites other streams need, so only literal paths expand. Contention (DAG siblings, active
 * registry holds) stays with the caller's companion admission. `unreadable`
 * when git cannot list the tracked tests or the kernel manifest cannot be parsed (the caller admits nothing).
 */
export function expandDirectTestImportersForLease(
  lease: readonly string[],
  repoRoot: string,
): TestImporterExpansion {
  const sources = new Set(
    lease
      .map(g => String(g).trim().replace(/^\.\//, ''))
      .filter(g => !/[*?{[]/.test(g) && IMPORTER_SOURCE_ROOTS.some(r => g.startsWith(r))),
  )
  if (!sources.size) return { kind: 'expanded', files: [] }
  const ls = spawnSync('git', ['-C', repoRoot, 'ls-files', '-z', '--', 'tests'], {
    encoding: 'utf8',
    maxBuffer: GIT_STDOUT_BUFFER_BYTES,
  })
  if (ls.status !== 0) return { kind: 'unreadable', reason: `git ls-files exit ${ls.status}` }
  let kernelFiles: Set<string>
  try {
    const manifest = readKernelManifestFiles(repoRoot)
    if (manifest.kind === 'absent')
      return {
        kind: 'unreadable',
        reason: `kernel manifest: ${KERNEL_MANIFEST_LEASE_PATH} is absent`,
      }
    kernelFiles = new Set(manifest.files)
  } catch (err) {
    return { kind: 'unreadable', reason: `kernel manifest: ${(err as Error).message}` }
  }
  const {
    fileInLease,
  }: {
    fileInLease: (file: string, lease: readonly string[]) => boolean
  } = require('./kovo-dispatch-greening.mjs')
  const neverPathLiteral = /(?!)/
  const out: string[] = []
  for (const test of ls.stdout.split('\0')) {
    // RELAX-LEASING (a): the one hard-fence predicate; a fenced test is never auto-leased (callers are non-kernel).
    if (!FAST_TEST_FILE_RE.test(test) || fileInLease(test, lease) || isKernelFencedPath(test))
      continue
    const src = readTrackedTest(join(repoRoot, test))
    if (src === null) continue // tracked but deleted in the dispatch checkout: nothing to lease
    const { deps } = scanSource(src, true, neverPathLiteral)
    const imports = deps.filter(d => d.kind === 'import' && d.spec.startsWith('.'))
    const targets = imports.map(d => posix.normalize(posix.join(posix.dirname(test), d.spec)))
    if (targets.some(t => sources.has(t) && !kernelFiles.has(t))) out.push(test)
  }
  return { kind: 'expanded', files: out.sort() }
}
