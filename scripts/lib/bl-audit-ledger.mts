/**
 * The Bitter-Lesson audit ledger (`{ subdirs: { <subdir>: { lastAuditedSha, auditedAt } } }`) and the audit candidates
 * `scripts/next-council-gate.mjs` ranks from it (`AUTO_BL_AUDIT`): `src/server/<subdir>` clusters whose debt counts
 * (bl-audit-debt.mts, asked through bl-debt-ask.mts) are above the thresholds and whose audit is missing or stale. Git and
 * JSON only: the counts are given, never scanned here.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { atomicWriteJsonSync } from './atomic-json.mts'
import { askBlDebt, type BlDebtRow } from './bl-debt-ask.mts'

export const BL_AUDIT_LEDGER_SCHEMA = 'kovo.bl-audit-ledger/v1'
export const BL_AUDIT_THRESHOLDS = Object.freeze({
  minRegexHits: 250,
  minLoc: 10_000,
  /** Non-test commits touching the cluster since `lastAuditedSha` that make an audit stale. */
  staleCommits: 50,
})
/**
 * `AUTO_BL_AUDIT` route: the persistent Research rooms are retired (`DECISION: RETIRE-RESEARCH-ROOMS`);
 * `@coordinator` spawns a fresh ephemeral Gemini subagent per audit synthesis and kills it on completion.
 */
export const BL_AUDIT_ROUTE = '@coordinator'
/** `src/server/<subdir>` clusters eligible for `AUTO_BL_AUDIT`; unlisted dirs are never routed. */
const BL_AUDIT_ROUTABLE_SUBDIRS: ReadonlySet<string> = new Set([
  ...['discovery', 'boundary', 'engine', 'orchestration', 'verify'],
  ...['core', 'protocol', 'kernel', 'runtime', 'remediation'],
])
export interface BlAuditEntry {
  lastAuditedSha: string
  auditedAt: string
}
export interface BlAuditLedger {
  schema: string
  subdirs: Record<string, BlAuditEntry>
}
export interface BlClusterScan {
  subdir: string
  files: number
  loc: number
  regexHits: number
  wordlistSets: number
}
export interface BlAuditCandidate extends BlClusterScan {
  /** Audit route handle (always `BL_AUDIT_ROUTE`); field name kept for JSON-shape compatibility. */
  researchRoom: string
  lastAuditedSha: string | null
  auditedAt: string | null
  /** `null` when never audited; otherwise non-test commits since `lastAuditedSha`. */
  commitsSinceAudit: number | null
  reason: 'never_audited' | 'stale_audit' | 'audit_sha_unreachable'
}

const failWith = (message: string, exitCode: number) =>
  Object.assign(new Error(message), { exitCode })
const isRecord = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const byKey = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)

/** Per-`<root>/<subdir>` totals of the scanned `rows`; a missing root yields no clusters. */
export function clusterBlDebt(root: string, rows: readonly BlDebtRow[]): BlClusterScan[] {
  if (!existsSync(root)) return []
  const dirs = readdirSync(root, { withFileTypes: true }).filter(e => e.isDirectory())
  const byDir = new Map<string, BlClusterScan>(
    dirs.map(d => [d.name, { subdir: d.name, files: 0, loc: 0, regexHits: 0, wordlistSets: 0 }]),
  )
  for (const f of rows) {
    const slash = f.file.indexOf('/')
    const c = slash < 0 ? undefined : byDir.get(f.file.slice(0, slash))
    if (!c) continue
    c.files += 1
    c.loc += f.loc
    c.regexHits += f.regexHits
    c.wordlistSets += f.wordlistSets
  }
  return [...byDir.values()].sort((a, b) => byKey(a.subdir, b.subdir))
}

export function loadBlAuditLedger(path: string): BlAuditLedger {
  if (!existsSync(path)) return { schema: BL_AUDIT_LEDGER_SCHEMA, subdirs: {} }
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw failWith(`bl-audit ledger ${path} is corrupt (${(err as Error).message})`, 2)
  }
  if (!isRecord(raw) || !isRecord(raw.subdirs))
    throw failWith(`bl-audit ledger ${path}: expected { subdirs: {...} }`, 2)
  const subdirs: Record<string, BlAuditEntry> = {}
  for (const [k, v] of Object.entries(raw.subdirs)) {
    if (!isRecord(v) || typeof v.lastAuditedSha !== 'string' || typeof v.auditedAt !== 'string')
      throw failWith(`bl-audit ledger ${path}: malformed entry for '${k}'`, 2)
    subdirs[k] = { lastAuditedSha: v.lastAuditedSha, auditedAt: v.auditedAt }
  }
  return { schema: BL_AUDIT_LEDGER_SCHEMA, subdirs }
}

const git = (repo: string, args: string[]) =>
  execFileSync('git', ['-C', repo, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()

/** Non-test, non-merge commits touching `src/server/<subdir>` since `sha`. Throws when unreachable. */
export function commitsSinceAudit(repo: string, subdir: string, sha: string): number {
  const out = git(repo, [
    ...['rev-list', '--no-merges', `${sha}..HEAD`, '--', `src/server/${subdir}`],
    ...[':(exclude,glob)**/*.test.ts', ':(exclude,glob)**/__tests__/**'],
  ])
  return out ? out.split('\n').length : 0
}

/** Mark `subdir` audited at `sha` (default: repo HEAD). Returns the written entry. */
export function recordBlAudit(o: {
  ledgerPath: string
  repo: string
  subdir: string
  sha?: string
  now: string
}): { recorded: string } & BlAuditEntry & { ledger: string } {
  const subdir = o.subdir.trim()
  if (!/^[A-Za-z0-9_.-]+$/.test(subdir) || subdir.startsWith('.'))
    throw failWith(`--record-bl-audit: invalid subdir '${o.subdir}'`, 1)
  let sha = o.sha
  if (sha === undefined) {
    try {
      sha = git(o.repo, ['rev-parse', 'HEAD'])
    } catch (err) {
      throw failWith(`--record-bl-audit: cannot resolve HEAD (${(err as Error).message})`, 2)
    }
  }
  if (!/^[0-9a-f]{7,64}$/i.test(sha))
    throw failWith(`--sha: expected a commit sha, got '${sha}'`, 1)
  const ledger = loadBlAuditLedger(o.ledgerPath)
  const entry = { lastAuditedSha: sha, auditedAt: o.now }
  ledger.subdirs[subdir] = entry
  mkdirSync(dirname(o.ledgerPath), { recursive: true })
  atomicWriteJsonSync(o.ledgerPath, ledger)
  return { recorded: subdir, ...entry, ledger: o.ledgerPath }
}

/**
 * Ranked (regex hits, then LOC) routable hotspots that are never audited or stale. An unreachable
 * `lastAuditedSha` counts as stale (fail toward auditing) and is surfaced via `probeErrors`.
 */
export function collectBlAuditCandidates(o: {
  repo: string
  root: string
  ledgerPath: string
  probeErrors: string[]
}): BlAuditCandidate[] {
  const t = BL_AUDIT_THRESHOLDS
  const ledger = loadBlAuditLedger(o.ledgerPath)
  // A missing scan root (e.g. the gate run outside the repo) is surfaced, never an empty clean bill.
  if (!existsSync(o.root)) {
    o.probeErrors.push(`bl_audit_root_missing:${o.root}`)
    return []
  }
  const debt = askBlDebt(o.repo, o.root)
  if (debt.kind === 'no_verdict') {
    o.probeErrors.push(`bl_audit_no_verdict:${debt.cause}:${debt.reason}`)
    return []
  }
  const out: BlAuditCandidate[] = []
  for (const c of clusterBlDebt(o.root, debt.value)) {
    if (!BL_AUDIT_ROUTABLE_SUBDIRS.has(c.subdir)) continue
    if (c.regexHits < t.minRegexHits && c.loc < t.minLoc) continue
    const prior = ledger.subdirs[c.subdir]
    const base = {
      ...c,
      researchRoom: BL_AUDIT_ROUTE,
      lastAuditedSha: prior?.lastAuditedSha ?? null,
      auditedAt: prior?.auditedAt ?? null,
    }
    if (!prior) {
      out.push({ ...base, commitsSinceAudit: null, reason: 'never_audited' })
      continue
    }
    let commits: number
    try {
      commits = commitsSinceAudit(o.repo, c.subdir, prior.lastAuditedSha)
    } catch {
      o.probeErrors.push(`bl_audit_sha_unreachable:${c.subdir}`)
      out.push({ ...base, commitsSinceAudit: null, reason: 'audit_sha_unreachable' })
      continue
    }
    if (commits >= t.staleCommits)
      out.push({ ...base, commitsSinceAudit: commits, reason: 'stale_audit' })
  }
  return out.sort(
    (a, b) => b.regexHits - a.regexHits || b.loc - a.loc || (a.subdir < b.subdir ? -1 : 1),
  )
}

/** `AUTO_BL_AUDIT` routing for a full council pipeline: the top candidate when headroom allows, else null. */
export function autoBlAudit(
  candidates: BlAuditCandidate[],
  headroomPct: number | null | undefined,
  minHeadroomPct: number,
): {
  recommendedCluster: string
  researchRoom: string
  blAuditCandidates: BlAuditCandidate[]
} | null {
  const [top] = candidates
  if (!top || headroomPct === null || headroomPct === undefined || headroomPct < minHeadroomPct)
    return null
  return {
    recommendedCluster: top.subdir,
    researchRoom: top.researchRoom,
    blAuditCandidates: candidates,
  }
}
