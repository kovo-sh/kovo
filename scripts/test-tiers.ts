/**
 * Canonical test-tier classification (`R2-02`).
 *
 * Single source of truth for:
 *   - `KERNEL_TEST_RE`: precision-kernel, receipt, oracle, floor-recipe, dispatch-funnel,
 *     contract-canary, path-parity, and taxonomy-conformance suites (also imported by
 *     `scripts/check-contract-change.ts` in Wave 2 / R2-03).
 *   - `CORE_GATE_INVARIANT_TESTS`: merge-gate invariant suites that may NEVER be quarantined.
 *   - `SCHEMA_AUTHORITY_TESTS` & `PROVIDER_REDACTION_TESTS`: critical security/persistence
 *     suites protected under strict kernel/critical quarantine rules.
 */

import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, isAbsolute, join, posix, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { AUTO_QUARANTINE_TTL_MS, type AutoQuarantineMeta, pureToolingClassifier, TOOLING_QUARANTINE_MAX_CASES,
  toolingQuarantineErrors } from './lib/flaky-auto-quarantine.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export const KERNEL_TEST_RE =
  /^tests\/.*(?:oracle|receipt|confirm-consistency|floor-recipe|verify-kernel|dispatch-funnel|contract-canary|path-parity|taxonomy-conformance).*\.test\.ts$/

export const CORE_GATE_INVARIANT_TESTS: readonly string[] = Object.freeze([
  'tests/v4-m7-orch.test.ts',
  'tests/v5-m1-wiring-correctness.test.ts',
  'tests/v5-m2-state.test.ts',
  'tests/sys-contract-canary.test.ts',
  'tests/v7-dispatch-funnel.test.ts',
  'tests/v7-confirm-consistency.test.ts',
  'tests/cq-3-merge-gate.test.ts',
  'tests/r2-02-quarantine.test.ts',
  'tests/r3-06-quarantine.test.ts',
])

export const GATE_TEST_EXACT: ReadonlySet<string> = new Set([...CORE_GATE_INVARIANT_TESTS])

export const SCHEMA_AUTHORITY_TESTS: readonly string[] = Object.freeze([
  'tests/arch-b3-cascade.test.ts',
  'tests/confirmation-gate-parity.test.ts',
])

export const PROVIDER_REDACTION_TESTS: readonly string[] = Object.freeze([
  'tests/provider-stream.test.ts',
  'tests/t1-provider-stream.test.ts',
  'tests/r3-provider-scrub.test.ts',
  'tests/cq-13a-redaction-restore.test.ts',
  'tests/r2-ws11-redact-dos.test.ts',
  'tests/r2-ws7-provider-keys.test.ts',
])

export const MAX_KERNEL_QUARANTINE_DAYS = 14

/** Entries carrying an `autoQuarantine` block (AUTO-QUARANTINE: b planner output; they retire by expiry). */
export const isAutoQuarantineEntry = (e: unknown): boolean =>
  !!e && typeof e === 'object' && (e as { autoQuarantine?: unknown }).autoQuarantine !== undefined

/**
 * Validation errors for ONE auto entry (empty = valid): well-formed, TTL <= AUTO_QUARANTINE_TTL_MS, NOT expired at
 * `nowMs` (an expired auto entry fails the gate), never on a kernel / critical suite. `label` prefixes every message.
 */
export function autoQuarantineErrors(
  e: { readonly file?: unknown; readonly testName?: unknown; readonly expires?: unknown; readonly autoQuarantine?: unknown },
  ctx: { readonly nowMs: number; readonly isKernelTest: (file: string) => boolean; readonly label: string },
): string[] {
  const m = (e.autoQuarantine ?? {}) as Partial<AutoQuarantineMeta>
  const where = `${ctx.label}: auto-quarantine ${String(e.file)} :: ${String(e.testName)}`
  const errs: string[] = []
  const at = Date.parse(String(m.quarantinedAt))
  const exp = Date.parse(String(m.expiresAt))
  if (m.kind !== 'flaky') errs.push(`${where}: autoQuarantine.kind must be 'flaky'`)
  if (typeof m.ledgerRef !== 'string' || !m.ledgerRef.trim()) errs.push(`${where}: missing autoQuarantine.ledgerRef`)
  if (!Number.isFinite(at) || !Number.isFinite(exp)) {
    errs.push(`${where}: autoQuarantine.quarantinedAt / expiresAt must be ISO timestamps`)
  } else {
    if (exp - at > AUTO_QUARANTINE_TTL_MS || exp <= at)
      errs.push(`${where}: TTL must be within 48h (${m.quarantinedAt} -> ${m.expiresAt})`)
    if (exp <= ctx.nowMs)
      errs.push(`${where}: expired auto-quarantine (expiresAt=${m.expiresAt}); fix the flaky test and remove the entry`)
    if (e.expires !== String(m.expiresAt).slice(0, 10))
      errs.push(`${where}: expires must equal the day of autoQuarantine.expiresAt`)
  }
  if (typeof e.file === 'string' && ctx.isKernelTest(e.file))
    errs.push(`${where}: kernel/critical suites are never auto-quarantined`)
  return errs
}

/**
 * Generic triage bucket owners that are forbidden on kernel/critical quarantine entries.
 * Kernel/critical entries require a concrete named owner stream (e.g. `triage-kernel-<slug>`,
 * `r2-12-schema-auth`, `sys-q1-worker-pool`).
 */
export const GENERIC_TRIAGE_OWNER_RE =
  /^(?:(?:arch|ux|v\d+(?:-v\d+)?|misc|general|unknown|unassigned|todo|temp|tmp)-?triage|triage|unassigned|unknown|todo|none|n\/a)$/i

const CORE_GATE_SET = new Set<string>(CORE_GATE_INVARIANT_TESTS)
const SCHEMA_AUTHORITY_SET = new Set<string>(SCHEMA_AUTHORITY_TESTS)
const PROVIDER_REDACTION_SET = new Set<string>(PROVIDER_REDACTION_TESTS)

export function normalizeTestRelPath(relPath: string): string {
  return relPath.replace(/\\/g, '/').replace(/^\.\//, '')
}

export function isCoreGateInvariantTestFile(relPath: string): boolean {
  return CORE_GATE_SET.has(normalizeTestRelPath(relPath))
}

export function isKernelTestFile(relPath: string): boolean {
  return KERNEL_TEST_RE.test(normalizeTestRelPath(relPath))
}

export function isSchemaAuthorityTestFile(relPath: string): boolean {
  return SCHEMA_AUTHORITY_SET.has(normalizeTestRelPath(relPath))
}

export function isProviderRedactionTestFile(relPath: string): boolean {
  return PROVIDER_REDACTION_SET.has(normalizeTestRelPath(relPath))
}

export function isKernelOrCriticalTestFile(relPath: string): boolean {
  const norm = normalizeTestRelPath(relPath)
  return (
    CORE_GATE_SET.has(norm) ||
    KERNEL_TEST_RE.test(norm) ||
    SCHEMA_AUTHORITY_SET.has(norm) ||
    PROVIDER_REDACTION_SET.has(norm)
  )
}

// ============================================================================
// Execution-tier pins (Test-Suite 10x W3C, `scripts/lib/test-execution-tiers.mts`)
// ============================================================================

/** Nested approved suites (simulation, kernel property, chaos): always executed on every fast run. */
const PRODUCT_FAST_PINNED_DIR_RE = /^tests\/(?:sim|kernel-prop|chaos)\//
/**
 * Safety-core suite names (the `kernel-core` vocabulary of `scripts/lib/test-impact.ts` plus R3-05 and clean-twin):
 * kernel, parity, contract, invariant, R3-05 kernel review and 0%-FP clean-twin suites.
 */
const SAFETY_CORE_TEST_RE = /^tests\/[^/]*(?:kernel|parity|contract|invariant|r3-?05|clean-twin)[^/]*\.test\.ts$/

/**
 * True when a fast suite is pinned to the `product-fast` execution tier: the conditional `ops-scripts` /
 * `bench-harness` tiers may never claim it (kernel/critical path rules, `@kernel` / `@fixes` header tags,
 * the nested sim / kernel-prop / chaos suites, `kernel-parity-pin`, and every safety-core suite name).
 */
export function isProductFastPinnedTestFile(relPath: string, tags: TestFileTags): boolean {
  const norm = normalizeTestRelPath(relPath)
  return (
    PRODUCT_FAST_PINNED_DIR_RE.test(norm) ||
    norm === 'tests/kernel-parity-pin.test.ts' ||
    SAFETY_CORE_TEST_RE.test(norm) ||
    isKernelOrCriticalTestFile(norm) ||
    hasProtectedTestTag(tags)
  )
}

export function isGenericTriageOwner(owner: string): boolean {
  const trimmed = owner.trim()
  if (!trimmed) return true
  return GENERIC_TRIAGE_OWNER_RE.test(trimmed)
}

// ============================================================================
// Semantic Test Header Tags (`R3-04`)
// ============================================================================

export interface TestFileTags {
  kernel: boolean
  fixes: string[]
}

const MAX_TAG_HEADER_LINES = 40
const TAG_KERNEL_RE = /(?:^|[\s*])@kernel(?=$|[\s,;:])/
const TAG_FIXES_RE = /(?:^|[\s*])@fixes\s+([A-Za-z0-9._-]+(?:\s*,\s*[A-Za-z0-9._-]+)*)/g

function extractTagsFromCommentFragment(
  fragment: string,
  onKernel: () => void,
  fixes: Set<string>,
): void {
  if (TAG_KERNEL_RE.test(fragment)) {
    onKernel()
  }
  TAG_FIXES_RE.lastIndex = 0
  for (const m of fragment.matchAll(TAG_FIXES_RE)) {
    for (const rawId of m[1]!.split(',')) {
      const id = rawId.trim()
      if (id.length > 0) fixes.add(id)
    }
  }
}

/**
 * Parse semantic `// @kernel` and `// @fixes <ID>` tags from the leading comment header
 * of a test file (stops at the first non-comment code line or after 40 lines).
 */
export function parseTestFileTags(sourceText: string): TestFileTags {
  let kernel = false
  const fixes = new Set<string>()
  const lines = sourceText.split(/\r?\n/)
  const limit = Math.min(lines.length, MAX_TAG_HEADER_LINES)
  let inBlockComment = false

  for (let i = 0; i < limit; i += 1) {
    const trimmed = lines[i]!.trim()
    if (trimmed === '') continue
    if (i === 0 && trimmed.startsWith('#!')) continue
    if (inBlockComment) {
      const endIdx = trimmed.indexOf('*/')
      const fragment = endIdx >= 0 ? trimmed.slice(0, endIdx) : trimmed
      extractTagsFromCommentFragment(fragment, () => { kernel = true }, fixes)
      if (endIdx >= 0) inBlockComment = false
      continue
    }
    if (trimmed.startsWith('//')) {
      extractTagsFromCommentFragment(trimmed.slice(2), () => { kernel = true }, fixes)
      continue
    }
    if (trimmed.startsWith('/*')) {
      const afterOpen = trimmed.slice(2)
      const endIdx = afterOpen.indexOf('*/')
      const fragment = endIdx >= 0 ? afterOpen.slice(0, endIdx) : afterOpen
      extractTagsFromCommentFragment(fragment, () => { kernel = true }, fixes)
      if (endIdx < 0) inBlockComment = true
      continue
    }
    break
  }

  return { kernel, fixes: [...fixes] }
}

/**
 * Read leading semantic test tags (`@kernel`, `@fixes <ID>`) from a test file on disk.
 * Returns `{ kernel: false, fixes: [] }` if the file does not exist or cannot be read.
 */
export function readTestFileTags(filePath: string, rootDir: string = REPO_ROOT): TestFileTags {
  const resolved = isAbsolute(filePath) ? filePath : join(rootDir, normalizeTestRelPath(filePath))
  if (!existsSync(resolved)) return { kernel: false, fixes: [] }
  try {
    return parseTestFileTags(readFileSync(resolved, 'utf8'))
  } catch {
    return { kernel: false, fixes: [] }
  }
}

export function hasProtectedTestTag(tags: TestFileTags): boolean {
  return tags.kernel || tags.fixes.length > 0
}

// ============================================================================
// Quarantine Backlog Owner & Verdict-Split Validation (`R3-06`, §6)
// ============================================================================

export type BacklogRowStatus = 'ready' | 'active' | 'blocked' | 'completed'

export interface BacklogRow {
  id: string
  status: BacklogRowStatus
  lease: string
  stream: string
  line: number
  checked: boolean
}

export type QuarantineTriageClass =
  | 'reason_only'
  | 'verdict_fp_guard'
  | 'verdict_tp_loss'
  | 'environment_or_harness'
  | 'non_kernel'

export type QuarantineAssertionKind = 'prose' | 'verdict' | 'harness'

export const VALID_QUARANTINE_TRIAGE_CLASSES: ReadonlySet<QuarantineTriageClass> = new Set<QuarantineTriageClass>([
  'reason_only',
  'verdict_fp_guard',
  'verdict_tp_loss',
  'environment_or_harness',
  'non_kernel',
])

export const VALID_QUARANTINE_ASSERTION_KINDS: ReadonlySet<QuarantineAssertionKind> = new Set<QuarantineAssertionKind>([
  'prose',
  'verdict',
  'harness',
])

export const KERNEL_VERDICT_TRIAGE_CLASSES: ReadonlySet<QuarantineTriageClass> = new Set<QuarantineTriageClass>([
  'verdict_fp_guard',
  'verdict_tp_loss',
])

/**
 * Explicit verdict-scoped test names (`[verdict]`, `verdict:`, `@verdict`) that can NEVER
 * be quarantined inside a kernel/critical suite.
 */
export const EXPLICIT_VERDICT_TEST_NAME_RE = /(?:\[verdict\]|\bverdict\s*:|@verdict\b)/i

const BACKLOG_ROW_RE = /^\s*-\s*\[( |x|X)\]\s*`([^`]+)`(.*)$/

function stripBackticks(value: string): string {
  const trimmed = value.trim()
  if (trimmed.startsWith('`') && trimmed.endsWith('`') && trimmed.length >= 2) {
    return trimmed.slice(1, -1).trim()
  }
  return trimmed
}

/**
 * Parse task rows from a stream backlog markdown file (host-local; never tracked in the public repo).
 * Format:
 *   `- [ ] \`<task-id>\` — <desc> | status: ready|active|blocked | lease: <files> | deps: <ids> | stream: <branch or ->`
 */
export function parseStreamBacklog(markdown: string): BacklogRow[] {
  const rows: BacklogRow[] = []
  const lines = markdown.split(/\r?\n/)
  for (let i = 0; i < lines.length; i += 1) {
    const m = BACKLOG_ROW_RE.exec(lines[i]!)
    if (!m) continue
    const checked = m[1]!.toLowerCase() === 'x'
    const id = m[2]!.trim()
    if (!id) continue
    const tail = m[3] ?? ''
    const statusMatch = /\|\s*status:\s*(ready|active|blocked|completed)\b/i.exec(tail)
    const leaseMatch = /\|\s*lease:\s*([^|]+)/i.exec(tail)
    const streamMatch = /\|\s*stream:\s*([^|]+)/i.exec(tail)
    const status: BacklogRowStatus = checked
      ? 'completed'
      : ((statusMatch?.[1]?.toLowerCase() as BacklogRowStatus | undefined) ?? 'ready')
    const lease = leaseMatch ? leaseMatch[1]!.trim() : ''
    const stream = streamMatch ? stripBackticks(streamMatch[1]!) : ''
    rows.push({
      id,
      status,
      lease,
      stream: stream === '-' ? '' : stream,
      line: i + 1,
      checked,
    })
  }
  return rows
}

/**
 * Read and parse an explicit stream backlog file path (`run-fast-tests.sh --backlog <file>`).
 */
export function readStreamBacklog(
  backlogPath: string,
  rootDir: string = REPO_ROOT,
): BacklogRow[] {
  const resolved = isAbsolute(backlogPath) ? backlogPath : join(rootDir, backlogPath)
  if (!existsSync(resolved)) return []
  try {
    return parseStreamBacklog(readFileSync(resolved, 'utf8'))
  } catch {
    return []
  }
}

/**
 * Return the set of live (`ready` or `active`, unchecked) owner IDs / stream slugs from the stream backlog.
 */
export function getLiveBacklogOwners(rows: readonly BacklogRow[]): Set<string> {
  const live = new Set<string>()
  for (const row of rows) {
    if (row.checked) continue
    if (row.status !== 'ready' && row.status !== 'active') continue
    live.add(row.id)
    if (row.stream && row.stream !== '-') {
      live.add(row.stream)
      const shortStream = row.stream.replace(/^(?:agents|swarm)\//, '')
      if (shortStream) live.add(shortStream)
    }
  }
  return live
}

/**
 * Check whether an `ownerStream` resolves to a live (`ready` or `active`) row in the stream backlog.
 */
export function isLiveBacklogOwner(owner: string, rows: readonly BacklogRow[]): boolean {
  const trimmed = owner.trim()
  if (!trimmed || isGenericTriageOwner(trimmed)) return false
  return getLiveBacklogOwners(rows).has(trimmed)
}

/**
 * Classify whether a test file is kernel/critical by path rules OR leading `@kernel` comment tag.
 */
export function isKernelOrCriticalTestFileWithTags(
  relPath: string,
  rootDir: string = REPO_ROOT,
): boolean {
  if (isKernelOrCriticalTestFile(relPath)) return true
  return readTestFileTags(relPath, rootDir).kernel
}

/**
 * True when a quarantine entry explicitly targets a verdict assertion (unconditionally unquarantinable
 * in kernel/critical suites).
 */
export function isExplicitVerdictQuarantineEntry(entry: {
  testName?: string
  assertionKind?: string
}): boolean {
  if (entry.assertionKind === 'verdict') return true
  return typeof entry.testName === 'string' && EXPLICIT_VERDICT_TEST_NAME_RE.test(entry.testName)
}

export function isKernelVerdictTriageClass(triageClass: string | undefined): boolean {
  return typeof triageClass === 'string' && KERNEL_VERDICT_TRIAGE_CLASSES.has(triageClass as QuarantineTriageClass)
}

// ============================================================================
// Quarantine manifest validation (`tests/QUARANTINE.json` schema v2 + R3-06 rules)
// ============================================================================

/** One validated per-case quarantine entry (`QuarantineCheck.quarantinedByFile` value). */
export interface QuarantinedCase {
  readonly file: string
  readonly testName: string
  readonly assertionLocation: string | undefined
  readonly ownerStream: string
  readonly reason: string
  readonly expires: string
  readonly triageClass: string | undefined
  readonly assertionKind: string | undefined
  readonly auto: boolean
}

export interface QuarantineCheckInput {
  readonly repoRoot: string
  /** Manifest path as passed (`--quarantine`); resolved against `repoRoot` and used as the error label. */
  readonly quarantinePath: string
  /** The repo's own `tests/` tree, or a `--tests-dir` fixture (`arg` labels stale-entry errors). */
  readonly testsDir: { readonly kind: 'repo' } | { readonly kind: 'custom'; readonly arg: string; readonly abs: string }
  /** Backlog that kernel/critical `ownerStream`s must resolve against; `off` disables the owner/triage checks. */
  readonly backlog:
    | { readonly kind: 'file'; readonly rel: string }
    /** Checks active but no host-local backlog supplied: no owner resolves (fail closed). */
    | { readonly kind: 'unsupplied' }
    | { readonly kind: 'off' }
  /** Previous snapshots for the cap / expiry ratchet: `--prev-quarantine <file>`, git `HEAD` + base, or none. */
  readonly baseline: { readonly kind: 'file'; readonly path: string } | { readonly kind: 'git' } | { readonly kind: 'none' }
  readonly forbidKernelVerdicts: boolean
  /** `YYYY-MM-DD` day for expiry checks (`--now`). */
  readonly today: string
  /** Epoch ms for auto-quarantine expiry checks. */
  readonly nowMs: number
  /** `EXCLUDE_TESTS` rows by file: a quarantined file may never also be excluded. */
  readonly excluded: ReadonlyMap<string, { readonly tier: string }>
  /** Every discovered `tests/**\/*.test.ts` (repo-relative): entries outside it are stale. */
  readonly discovered: ReadonlySet<string>
}

export interface QuarantineCheck {
  readonly errors: string[]
  readonly quarantinedByFile: Map<string, Map<string, QuarantinedCase>>
  maxQuarantinedCases: number | null
  maxKernelVerdictQuarantinedCases: number | null
  totalQuarantinedCases: number
  earliestExpiry: string | null
  kernelQuarantinedCases: number
  kernelVerdictQuarantinedCases: number
}

interface QuarantineSnapshot {
  readonly label: string
  readonly maxQuarantinedCases: number | null
  readonly maxKernelVerdictQuarantinedCases: number | null
  readonly entriesByKey: ReadonlyMap<string, { readonly expires: string }>
}

type JsonRecord = Record<string, unknown>
const isRecord = (v: unknown): v is JsonRecord => !!v && typeof v === 'object' && !Array.isArray(v)
const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const intOrNull = (v: unknown): number | null => (typeof v === 'number' && Number.isInteger(v) ? v : null)
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0
const posixRel = (from: string, to: string): string => relative(from, to).split(sep).join(posix.sep)

export function isValidIsoDate(s: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false
  const [y, m, d] = s.split('-').map(Number)
  const dt = new Date(Date.UTC(y, m - 1, d))
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d
}

export function diffCalendarDays(laterIso: string, earlierIso: string): number {
  const utc = (iso: string): number => {
    const [y, m, d] = iso.split('-').map(Number)
    return Date.UTC(y, m - 1, d)
  }
  return Math.round((utc(laterIso) - utc(earlierIso)) / 86_400_000)
}

/** Recursively list `*.test.ts` under `testsDirAbs` as sorted `tests/<rel>` paths (symlinks skipped). */
export function discoverTestFiles(testsDirAbs: string): string[] {
  const out: string[] = []
  const walk = (dirAbs: string): void => {
    if (!existsSync(dirAbs)) return
    for (const entry of readdirSync(dirAbs, { withFileTypes: true })) {
      const full = join(dirAbs, entry.name)
      if (entry.isSymbolicLink()) continue
      if (entry.isDirectory()) walk(full)
      else if (entry.isFile() && entry.name.endsWith('.test.ts')) out.push(`tests/${posixRel(testsDirAbs, full)}`)
    }
  }
  walk(testsDirAbs)
  return out.sort()
}

/** Parse `tier|file|reason` spec lines (the `EXCLUDE_SPECS` / `UI_TIER_PINNED` shape) into a by-file map. */
export function parseTierSpecs(lines: Iterable<string>): Map<string, { tier: string; reason: string }> {
  const out = new Map<string, { tier: string; reason: string }>()
  for (const line of lines) {
    const [tier, file, ...rest] = line.trim().split('|')
    if (tier && file) out.set(file, { tier, reason: rest.join('|') })
  }
  return out
}

/** A v2 snapshot, or `null` when `raw` is not a v2 manifest (nothing to ratchet against). */
function parseQuarantineSnapshot(label: string, raw: string): QuarantineSnapshot | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return null
  }
  if (!isRecord(parsed) || parsed.version !== 2) return null
  const entriesByKey = new Map<string, { expires: string }>()
  for (const e of Array.isArray(parsed.entries) ? (parsed.entries as unknown[]) : []) {
    if (!e || typeof e !== 'object') continue
    const { file, testName, expires } = e as JsonRecord
    if (str(file) && str(testName)) entriesByKey.set(`${str(file)}\0${str(testName)}`, { expires: str(expires) })
  }
  const maxQuarantinedCases = intOrNull(parsed.maxQuarantinedCases)
  return { label, maxQuarantinedCases, maxKernelVerdictQuarantinedCases: intOrNull(parsed.maxKernelVerdictQuarantinedCases), entriesByKey }
}

function loadQuarantineBaseline(input: QuarantineCheckInput, absQ: string, errors: string[]): QuarantineSnapshot[] {
  const { baseline, repoRoot } = input
  const git = (args: string[]) => spawnSync('git', args, { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
  switch (baseline.kind) {
    case 'none':
      return []
    case 'file': {
      const absPrev = resolve(repoRoot, baseline.path)
      if (!existsSync(absPrev)) {
        errors.push(`Previous quarantine snapshot not found: ${baseline.path}`)
        return []
      }
      const snap = parseQuarantineSnapshot(baseline.path, readFileSync(absPrev, 'utf8'))
      return snap ? [snap] : []
    }
    case 'git': {
      const relQ = posixRel(repoRoot, absQ)
      // Base = local `main`, else `origin/main` (GitHub Actions checkouts have no local main). Neither -> fail
      // closed: comparing only HEAD against itself would let a branch silently grow the quarantine cap.
      const baseRef = ['main', 'origin/main'].find(
        ref => git(['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`]).status === 0,
      )
      if (!baseRef) {
        errors.push(
          `${relQ}: cannot resolve a quarantine-cap base (neither 'main' nor 'origin/main' is a commit); ` +
            'fetch main or pass --prev-quarantine <file>',
        )
      }
      // A ref without the manifest (non-zero `git show`) has no prior cap/expiry to ratchet against.
      return (baseRef ? ['HEAD', baseRef] : ['HEAD']).flatMap(ref => {
        const shown = git(['show', `${ref}:${relQ}`])
        const snap = shown.status === 0 ? parseQuarantineSnapshot(ref, shown.stdout) : null
        return snap ? [snap] : []
      })
    }
    default: {
      const unreachable: never = baseline
      throw new Error(`unhandled quarantine baseline: ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * Validate a v2 `QUARANTINE.json` in process: schema, monotone caps vs the baseline, expiry (never extended, never
 * past), kernel/critical owner + verdict rules, EXCLUDE_TESTS overlap, stale and duplicate entries. Spawns no test;
 * the `git` baseline costs only `git rev-parse` + `git show` of the one manifest.
 */
export function checkQuarantineManifest(input: QuarantineCheckInput): QuarantineCheck {
  const { repoRoot, quarantinePath: label, testsDir, today, forbidKernelVerdicts } = input
  const out: QuarantineCheck = {
    errors: [],
    quarantinedByFile: new Map(),
    maxQuarantinedCases: null,
    maxKernelVerdictQuarantinedCases: null,
    totalQuarantinedCases: 0,
    earliestExpiry: null,
    kernelQuarantinedCases: 0,
    kernelVerdictQuarantinedCases: 0,
  }
  const { errors } = out
  const backlogRel =
    input.backlog.kind === 'file' ? input.backlog.rel : 'the stream backlog (none supplied; pass --backlog <file>)'
  const backlogCheckActive = input.backlog.kind !== 'off'
  let backlogRows: BacklogRow[] = []
  if (input.backlog.kind === 'file') {
    const absBacklog = resolve(repoRoot, backlogRel)
    if (!existsSync(absBacklog)) errors.push(`Stream backlog file not found: ${backlogRel}`)
    else backlogRows = readStreamBacklog(absBacklog, repoRoot)
  }
  const absTestOf = (f: string): string =>
    testsDir.kind === 'repo' ? resolve(repoRoot, f) : join(testsDir.abs, f.replace(/^tests\//, ''))
  const isKernelTest = (f: string): boolean => isKernelOrCriticalTestFile(f) || readTestFileTags(absTestOf(f)).kernel

  const absQ = resolve(repoRoot, label)
  if (!existsSync(absQ)) {
    errors.push(`Quarantine file not found: ${label}`)
    return out
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(absQ, 'utf8'))
  } catch (err) {
    errors.push(`Invalid JSON in ${label}: ${err instanceof Error ? err.message : String(err)}`)
    return out
  }
  if (!isRecord(parsed)) {
    errors.push(`${label}: root must be an object { version: 2, maxQuarantinedCases, entries }`)
    return out
  }
  const isV2 = parsed.version === 2
  if (!isV2) errors.push(`${label}: schema version must be 2 (per-case quarantine); whole-file v1 schema is forbidden`)
  const capError = `${label}: maxQuarantinedCases must be a non-negative integer`
  if (isCount(parsed.maxQuarantinedCases)) out.maxQuarantinedCases = parsed.maxQuarantinedCases
  else if (isCount(parsed.maxQuarantined)) {
    out.maxQuarantinedCases = parsed.maxQuarantined
    if (isV2) errors.push(capError)
  } else errors.push(capError)
  if (isCount(parsed.maxKernelVerdictQuarantinedCases)) {
    out.maxKernelVerdictQuarantinedCases = parsed.maxKernelVerdictQuarantinedCases
  } else if (parsed.maxKernelVerdictQuarantinedCases !== undefined) {
    errors.push(`${label}: maxKernelVerdictQuarantinedCases must be a non-negative integer`)
  }

  const prevSnapshots = isV2 ? loadQuarantineBaseline(input, absQ, errors) : []
  for (const key of ['maxQuarantinedCases', 'maxKernelVerdictQuarantinedCases'] as const) {
    const cap = out[key]
    // AUTO-QUARANTINE: b: the case cap may rise to the operator's pure-tooling ceiling, never above a larger baseline.
    const floor = key === 'maxQuarantinedCases' ? TOOLING_QUARANTINE_MAX_CASES : 0
    const grown = cap === null || !isV2 ? undefined : prevSnapshots.find(p => p[key] !== null && cap > Math.max(p[key] ?? cap, floor))
    if (!grown) continue
    const what = key === 'maxQuarantinedCases' ? 'quarantine cap' : 'kernel verdict quarantine cap'
    errors.push(`${label}: ${what} grew (${cap} > ${grown[key]} on ${grown.label}); ${key} may only decrease`)
  }

  if (!Array.isArray(parsed.entries)) {
    errors.push(`${label}: entries must be an array`)
    return out
  }
  const entries = parsed.entries as unknown[]
  out.totalQuarantinedCases = entries.length
  // AUTO-QUARANTINE: b: every entry (manual or auto) is a pure tooling suite and counts against the cap.
  const isPureToolingTest = pureToolingClassifier(testsDir.kind === 'repo' ? repoRoot : dirname(testsDir.abs))
  const caps = { maxCases: out.maxQuarantinedCases, maxKernelVerdictCases: out.maxKernelVerdictQuarantinedCases }
  errors.push(...toolingQuarantineErrors(entries, { label, ...caps, isPureToolingTest }))
  const autoCtx = { label, nowMs: input.nowMs, isKernelTest }
  for (const e of entries) if (isAutoQuarantineEntry(e)) errors.push(...autoQuarantineErrors(e as JsonRecord, autoCtx))
  const todayValid = isValidIsoDate(today)
  if (!todayValid) errors.push(`Invalid --now date '${today}' (expected YYYY-MM-DD)`)
  const seenCaseKeys = new Set<string>()
  const triageList = [...VALID_QUARANTINE_TRIAGE_CLASSES].join(', ')
  const kindList = [...VALID_QUARANTINE_ASSERTION_KINDS].join(', ')
  const noVerdict = 'cannot be quarantined; only non-verdict/prose assertions may be quarantined'

  for (let i = 0; i < entries.length; i += 1) {
    const e = entries[i]
    if (!e || typeof e !== 'object') {
      errors.push(`${label}: entries[${i}] must be an object`)
      continue
    }
    const r = e as JsonRecord
    const [file, testName, assertionLocation, ownerStream] = [r.file, r.testName, r.assertionLocation, r.ownerStream].map(str)
    const [reason, expires, triageClass, assertionKind] = [r.reason, r.expires, r.triageClass, r.assertionKind].map(str)
    const owner = ownerStream || str(r.owner)
    const at = `${label}: entries[${i}] (${file || 'unknown'})`
    const caseLabel = `${file}${testName ? ` :: ${testName}` : ''}`

    if (!file) errors.push(`${label}: entries[${i}].file must be a non-empty string`)
    if (!testName) errors.push(`${at} missing required non-empty 'testName' (whole-file quarantine is forbidden)`)
    if (r.assertionLocation !== undefined && !assertionLocation) {
      errors.push(`${at} invalid 'assertionLocation' (must be non-empty string if provided)`)
    }
    if (r.triageClass !== undefined && !VALID_QUARANTINE_TRIAGE_CLASSES.has(triageClass as QuarantineTriageClass)) {
      errors.push(`${at} invalid 'triageClass' '${String(r.triageClass)}' (expected one of: ${triageList})`)
    }
    if (r.assertionKind !== undefined && !VALID_QUARANTINE_ASSERTION_KINDS.has(assertionKind as QuarantineAssertionKind)) {
      errors.push(`${at} invalid 'assertionKind' '${String(r.assertionKind)}' (expected one of: ${kindList})`)
    }
    if (!owner) errors.push(`${at} missing required non-empty 'owner' ('ownerStream')`)
    else if (!ownerStream && isV2) errors.push(`${at} must use 'ownerStream' instead of legacy 'owner'`)
    if (!reason) errors.push(`${at} missing required non-empty 'reason'`)

    const expiresValid = isValidIsoDate(expires)
    if (!expiresValid) errors.push(`${at} invalid 'expires' date '${expires}' (expected YYYY-MM-DD)`)
    else {
      if (!out.earliestExpiry || expires < out.earliestExpiry) out.earliestExpiry = expires
      if (todayValid && expires < today) {
        errors.push(`${label}: expired quarantine entry ${caseLabel} (owner=${owner}, expires=${expires} < today=${today})`)
      }
    }

    const caseKey = `${file}\0${testName}`
    for (const prev of file && testName && expiresValid ? prevSnapshots : []) {
      const prevExpires = prev.entriesByKey.get(caseKey)?.expires ?? ''
      if (isValidIsoDate(prevExpires) && expires > prevExpires) {
        errors.push(
          `${label}: quarantine expiry extended for ${file} :: ${testName} (${prevExpires} -> ${expires} vs ${prev.label}); ` +
            'quarantine expiries may never increase',
        )
        break
      }
    }
    if (!file) continue

    const kernelSuite = `${label}: kernel/critical suite ${caseLabel}`
    if (isCoreGateInvariantTestFile(file)) {
      errors.push(`${label}: core gate invariant suite ${file} cannot be quarantined`)
    } else if (isKernelTest(file)) {
      out.kernelQuarantinedCases += 1
      const days = expiresValid && todayValid ? diffCalendarDays(expires, today) : 0
      if (days > MAX_KERNEL_QUARANTINE_DAYS) {
        errors.push(`${kernelSuite} expires in ${days}d > max ${MAX_KERNEL_QUARANTINE_DAYS}d (expires=${expires}, today=${today})`)
      }
      if (owner && isGenericTriageOwner(owner)) {
        errors.push(
          `${kernelSuite} forbids generic triage owner '${owner}'; assign a concrete ownerStream (e.g. triage-kernel-<slug>)`,
        )
      } else if (owner && backlogCheckActive && !isLiveBacklogOwner(owner, backlogRows)) {
        errors.push(`${kernelSuite} ownerStream '${owner}' does not resolve to a live (ready/active) row in ${backlogRel}`)
      }
      if (isExplicitVerdictQuarantineEntry({ testName, assertionKind })) {
        errors.push(`${label}: kernel/critical verdict assertion ${caseLabel} ${noVerdict}`)
      }
      if (backlogCheckActive && !triageClass) errors.push(`${kernelSuite} missing required 'triageClass'`)
      if (isKernelVerdictTriageClass(triageClass)) {
        out.kernelVerdictQuarantinedCases += 1
        const existedPreviously = prevSnapshots.some(s => s.entriesByKey.has(caseKey))
        if (forbidKernelVerdicts || (prevSnapshots.length > 0 && !existedPreviously)) {
          errors.push(`${label}: kernel/critical verdict assertion ${caseLabel} (triageClass=${triageClass}) ${noVerdict}`)
        }
      }
    }

    const excludedRow = input.excluded.get(file)
    if (excludedRow) {
      errors.push(`${label}: ${file} is already categorized in EXCLUDE_TESTS (${excludedRow.tier}); remove from quarantine`)
    }
    if (!input.discovered.has(file)) {
      const testsDirLabel = testsDir.kind === 'repo' ? 'tests' : testsDir.arg
      errors.push(`${label}: stale quarantine entry ${file} does not exist under ${testsDirLabel}`)
    }
    if (!testName) continue
    if (seenCaseKeys.has(caseKey)) {
      errors.push(`${label}: duplicate quarantine entry for ${file} :: ${testName}`)
      continue
    }
    seenCaseKeys.add(caseKey)
    const byName = out.quarantinedByFile.get(file) ?? new Map<string, QuarantinedCase>()
    out.quarantinedByFile.set(file, byName)
    byName.set(testName, {
      file,
      testName,
      assertionLocation: assertionLocation || undefined,
      ownerStream: owner,
      reason,
      expires,
      triageClass: triageClass || undefined,
      assertionKind: assertionKind || undefined,
      auto: isAutoQuarantineEntry(e),
    })
  }

  const verdictCap = out.maxKernelVerdictQuarantinedCases
  const verdictCases = out.kernelVerdictQuarantinedCases
  if (verdictCap !== null && verdictCases > verdictCap) {
    errors.push(
      `${label}: kernel verdict quarantine cap exceeded (${verdictCases} > maxKernelVerdictQuarantinedCases=${verdictCap}); ` +
        'retire existing verdict debt instead of adding new entries',
    )
  } else if (backlogCheckActive && verdictCases > 0 && verdictCap === null) {
    errors.push(
      `${label}: missing required monotone cap 'maxKernelVerdictQuarantinedCases' for ${verdictCases} ` +
        'legacy kernel verdict quarantine entries',
    )
  }
  return out
}
