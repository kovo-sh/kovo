/**
 * `$0` Bitter-Lesson subsystem debt scanner + audit ledger for `scripts/next-council-gate.mjs`
 * (`AUTO_BL_AUDIT`). Scans each `src/server/<subdir>` cluster (non-test `.ts` files, LOC,
 * regex-heuristic line hits), routes routable clusters to `BL_AUDIT_ROUTE`, and compares against
 * `bl-audit-ledger.json` (`{ subdirs: { <subdir>: { lastAuditedSha, auditedAt } } }`).
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { atomicWriteJsonSync } from './atomic-json.mts'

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
/**
 * Heuristic-debt line signal: named regex consts, dynamic RegExp, and regex literals -- a `/` in expression
 * position (line start or after an operator/opener), so path strings (`'a/b/'`), `//` comments and division never count.
 */
const HEURISTIC_LINE =
  /_RE\b|new RegExp|(?:^|[=(,:!&|?{};[]|\breturn)\s*\/(?![/*])(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\n[])+\/[dgimsuy]*/
/** Test files never count toward a cluster's debt (same exclusions as `commitsSinceAudit`). */
const isTestPath = (name: string) => name.endsWith('.test.ts') || name === '__tests__'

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

function walkTs(dir: string, acc: string[]): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (isTestPath(e.name)) continue
    if (e.isDirectory()) walkTs(p, acc)
    else if (e.isFile() && e.name.endsWith('.ts')) acc.push(p)
  }
  return acc
}

/** Per-`<root>/<subdir>` debt scan; a missing root yields no clusters. */
export function scanBlDebt(root: string): BlClusterScan[] {
  if (!existsSync(root)) return []
  const dirs = readdirSync(root, { withFileTypes: true }).filter(e => e.isDirectory())
  return dirs
    .map(d => {
      const files = walkTs(join(root, d.name), [])
      let loc = 0
      let regexHits = 0
      for (const f of files) {
        const lines = readFileSync(f, 'utf8').split('\n')
        loc += lines.length
        for (const l of lines) if (HEURISTIC_LINE.test(l)) regexHits += 1
      }
      return { subdir: d.name, files: files.length, loc, regexHits }
    })
    .sort((a, b) => (a.subdir < b.subdir ? -1 : a.subdir > b.subdir ? 1 : 0))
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
  if (!existsSync(o.root)) o.probeErrors.push(`bl_audit_root_missing:${o.root}`)
  const out: BlAuditCandidate[] = []
  for (const c of scanBlDebt(o.root)) {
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
