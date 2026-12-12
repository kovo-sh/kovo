/**
 * FLAKY-TESTS rule c: auto-quarantine of FLAKY test cases in tests/QUARANTINE.json.
 *
 *   planAutoQuarantine()   pure: add one per-case entry per FLAKY hit's failing case (ownerStream = the fix
 *                          worker's stream, `expires` = the calendar day of `autoQuarantine.expiresAt` = +24h, ledger
 *                          ref). Skips (with a reason) kernel / critical suites, hits with no named case and cases
 *                          already quarantined.
 *   commitAutoQuarantine() git plumbing (temp index, no worktree): one commit on top of the landing tip that only
 *                          rewrites tests/QUARANTINE.json; merge-batch lands that commit instead of the bare tip.
 *
 * The run-fast-tests.sh validator for auto entries (TTL, expiry fails the gate, kernel exempt) lives with the other
 * quarantine rules in scripts/test-tiers.ts (autoQuarantineErrors); the TTL lives here so this module (and its tests)
 * stay off test-tiers.ts, which path-references kernel suites and so sits in every kernel pre-enqueue closure. Auto entries never count against
 * the manual `maxQuarantinedCases` (still 0): they are bounded by one entry per FLAKY case and the 24h expiry. Any
 * entry at all blocks a release (scripts/check-release-quarantine.mts).
 */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'

/** FLAKY-TESTS rule c: merge-batch auto-quarantine lifetime (operator decision: +24h, then the entry fails the gate). */
export const AUTO_QUARANTINE_TTL_MS = 24 * 60 * 60 * 1000 // kovo-cap: physical:OPERATOR_FLAKY_QUARANTINE_TTL_24H

/** `autoQuarantine` block of a merge-batch auto (flaky) QUARANTINE.json entry (validated by scripts/test-tiers.ts). */
export interface AutoQuarantineMeta {
  readonly kind: 'flaky'
  readonly quarantinedAt: string
  readonly expiresAt: string
  readonly ledgerRef: string
}

export const QUARANTINE_REL = 'tests/QUARANTINE.json'
export interface QuarantineEntry {
  readonly file: string
  readonly testName: string
  readonly ownerStream: string
  readonly reason: string
  readonly expires: string
  readonly autoQuarantine?: AutoQuarantineMeta
  readonly [k: string]: unknown
}
export interface QuarantineDoc {
  readonly version: number
  readonly maxQuarantinedCases: number
  readonly entries: readonly QuarantineEntry[]
  readonly [k: string]: unknown
}
export interface AutoQuarantineHit {
  readonly test: string
  readonly cases: readonly string[]
  readonly baseSha: string
  readonly fails: number
  readonly runs: number
  readonly ownerStream: string
  readonly ledgerRef: string
}

export function planAutoQuarantine(
  doc: QuarantineDoc,
  hits: readonly AutoQuarantineHit[],
  ctx: { readonly nowMs: number; readonly isKernelTest: (file: string) => boolean },
): { doc: QuarantineDoc; added: QuarantineEntry[]; skipped: { test: string; reason: string }[] } {
  const entries = [...doc.entries]
  const added: QuarantineEntry[] = []
  const skipped: { test: string; reason: string }[] = []
  const has = (file: string, testName: string) =>
    entries.some(e => e.file === file && e.testName === testName)
  const quarantinedAt = new Date(ctx.nowMs).toISOString()
  const expiresAt = new Date(ctx.nowMs + AUTO_QUARANTINE_TTL_MS).toISOString()
  for (const h of hits) {
    if (ctx.isKernelTest(h.test)) {
      skipped.push({ test: h.test, reason: 'kernel-exempt' })
      continue
    }
    const fresh = h.cases.filter(c => !has(h.test, c))
    if (!h.cases.length) {
      skipped.push({ test: h.test, reason: 'no-case-named' })
      continue
    }
    if (!fresh.length) {
      skipped.push({ test: h.test, reason: 'already-quarantined' })
      continue
    }
    for (const testName of fresh) {
      const e: QuarantineEntry = {
        file: h.test,
        testName,
        ownerStream: h.ownerStream,
        reason: `auto-quarantine: FLAKY ${h.fails}/${h.runs} base re-runs on ${h.baseSha.slice(0, 12)} (merge-batch)`,
        expires: expiresAt.slice(0, 10),
        autoQuarantine: { kind: 'flaky', quarantinedAt, expiresAt, ledgerRef: h.ledgerRef },
      }
      entries.push(e)
      added.push(e)
    }
  }
  return { doc: { ...doc, entries }, added, skipped }
}

const git = (repo: string, args: string[], env: NodeJS.ProcessEnv, input?: string) => {
  const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env, input, maxBuffer: 16 << 20 })
  if (r.status !== 0)
    throw new Error(`git ${args[0]} failed (rc=${r.status}): ${(r.stderr || '').trim()}`)
  return r.stdout.trim()
}

export function readQuarantineAt(repo: string, sha: string): QuarantineDoc {
  return JSON.parse(git(repo, ['show', `${sha}:${QUARANTINE_REL}`], process.env)) as QuarantineDoc
}

/** One commit on `parent` whose only change is tests/QUARANTINE.json = `doc`. Returns the new commit sha. */
export function commitAutoQuarantine(
  repo: string,
  parent: string,
  doc: QuarantineDoc,
  message: string,
  identityEnv: NodeJS.ProcessEnv,
): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-auto-quarantine-'))
  try {
    const env = { ...process.env, ...identityEnv, GIT_INDEX_FILE: join(dir, 'index') }
    git(repo, ['read-tree', parent], env)
    const blob = git(
      repo,
      ['hash-object', '-w', '--stdin'],
      env,
      `${JSON.stringify(doc, null, 2)}\n`,
    )
    git(repo, ['update-index', '--add', '--cacheinfo', `100644,${blob},${QUARANTINE_REL}`], env)
    const tree = git(repo, ['write-tree'], env)
    return git(repo, ['commit-tree', tree, '-p', parent, '-m', message], env)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
