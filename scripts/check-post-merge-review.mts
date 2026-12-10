#!/usr/bin/env node
/**
 * check-post-merge-review — backstop over the post-merge Opus review ledger (scripts/lib/post-merge-review.mts).
 *
 *   node scripts/check-post-merge-review.mts --list-open [--json]       open findings, review errors, pending reviews
 *   node scripts/check-post-merge-review.mts --fail-on-open [--json]    exit 1 while any P0 is `open` (or the ledger
 *                                                                       has an unparsable line: fail closed)
 *   node scripts/check-post-merge-review.mts --close <id> --by <sha>    close a finding with its fix-forward commit
 *                                                                       (`--by` must resolve to a commit in --root)
 *   node scripts/check-post-merge-review.mts --dispatch-open [--json]   claim + dispatch a fix-forward worker for every
 *                                                                       unowned open P0 (scripts/lib/post-merge-p0-
 *                                                                       dispatch.mts; same path the review child runs)
 * Options: --state-dir <dir> (default KOVO_GATE_STATE_DIR or ~/.config/kovo), --ledger <file>, --root <repo> (cwd).
 * scripts/verify-flip-gates.sh runs `--fail-on-open --json` next to check-kernel-review --fail-on-pending, so
 * default-ON flips and releases fail closed until every post-merge P0 is closed.
 * Exit: 0 ok, 1 open P0 / malformed ledger / close rejected / P0 left unowned, 2 usage error.
 * The dispatch module is imported lazily: the flip-gate backstop modes stay dependency-free.
 */
import { spawnSync } from 'node:child_process'
import { realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  type FoldedFinding,
  closeFinding,
  foldLedger,
  isOpenP0,
  ledgerPath,
  readLedger,
  resolveStateDir,
} from './lib/post-merge-review-ledger.mts'

const TAG = 'check-post-merge-review'
const SHA_RE = /^[0-9a-f]{7,64}$/

interface Opts {
  mode: 'list' | 'fail' | 'close' | 'dispatch' | 'help'
  json: boolean
  stateDir: string
  ledger: string
  root: string
  id: string
  by: string
}

export function parseArgs(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Opts {
  const o: Opts = {
    mode: 'help',
    json: false,
    stateDir: resolveStateDir(env),
    ledger: '',
    root: process.cwd(),
    id: '',
    by: '',
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!
    const val = (): string => {
      const v = argv[++i]
      if (!v || v.startsWith('--')) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--list-open') o.mode = 'list'
    else if (a === '--fail-on-open') o.mode = 'fail'
    else if (a === '--dispatch-open') o.mode = 'dispatch'
    else if (a === '--close') [o.mode, o.id] = ['close', val()]
    else if (a === '--by') o.by = val()
    else if (a === '--json') o.json = true
    else if (a === '--state-dir') o.stateDir = resolve(val())
    else if (a === '--ledger') o.ledger = resolve(val())
    else if (a === '--root') o.root = resolve(val())
    else if (a === '-h' || a === '--help') o.mode = 'help'
    else throw new Error(`unknown argument: ${a}`)
  }
  if (o.mode === 'close' && !o.by) throw new Error('--close requires --by <fix-forward sha>')
  if (o.mode === 'dispatch' && o.ledger)
    throw new Error('--dispatch-open uses --state-dir, not --ledger')
  o.ledger ||= ledgerPath(o.stateDir)
  return o
}

const brief = (f: FoldedFinding) => ({
  id: f.id,
  severity: f.severity,
  ruleId: f.ruleId,
  branch: f.branch,
  file: f.file,
  line: f.line,
  edge: f.edge,
  proof: f.proof,
  head: f.head,
  ts: f.ts,
})

/** Scan the ledger: open findings (P0 first), review errors, still-pending reviews. */
export function scanLedger(file: string) {
  const { records, malformed } = readLedger(file)
  const { findings, reviews } = foldLedger(records)
  const open = findings.filter(f => f.status === 'open')
  open.sort((a, b) => a.severity.localeCompare(b.severity))
  const openP0 = open.filter(isOpenP0)
  return {
    ok: openP0.length === 0 && malformed === 0,
    ledger: file,
    malformed,
    openP0Count: openP0.length,
    openP0: openP0.map(brief),
    open: open.map(brief),
    closedCount: findings.filter(f => f.status === 'closed').length,
    reviewErrors: reviews.filter(r => r.state === 'error'),
    pending: reviews.filter(r => r.state === 'pending'),
  }
}

function resolveCommit(root: string, sha: string): string {
  if (!SHA_RE.test(sha)) return ''
  const r = spawnSync('git', ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`], {
    cwd: root,
    encoding: 'utf8',
  })
  return r.status === 0 ? r.stdout.trim() : ''
}

/** Claim + dispatch every open P0 (already-owned ones are reported, never re-dispatched). */
async function dispatchOpen(o: Opts, env: NodeJS.ProcessEnv): Promise<number> {
  const { dispatchOpenP0s } = await import('./lib/post-merge-p0-dispatch.mts')
  const { findings } = foldLedger(readLedger(o.ledger).records)
  const say = (m: string) => process.stderr.write(`${m}\n`)
  const outcomes = await dispatchOpenP0s(
    { repo: o.root, stateDir: o.stateDir, findings: findings.filter(isOpenP0) },
    { env, say },
  )
  if (o.json) process.stdout.write(`${JSON.stringify({ ok: true, outcomes })}\n`)
  else
    for (const r of outcomes)
      process.stdout.write(`${r.status.toUpperCase()} ${r.id} ${r.stream}\n`)
  return outcomes.some(r => r.status === 'error') ? 1 : 0
}

export async function main(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  const out = (s: string) => process.stdout.write(`${s}\n`)
  const err = (s: string) => process.stderr.write(`${TAG}: ${s}\n`)
  let o: Opts
  try {
    o = parseArgs(argv, env)
  } catch (e) {
    err((e as Error).message)
    return 2
  }
  if (o.mode === 'help') {
    out(
      'usage: check-post-merge-review.mts --list-open | --fail-on-open | --dispatch-open ' +
        '| --close <id> --by <sha> [--json]',
    )
    return argv.length ? 0 : 2
  }
  if (o.mode === 'close') {
    const by = resolveCommit(o.root, o.by)
    if (!by) {
      err(`--by ${o.by} does not resolve to a commit in ${o.root}`)
      return 1
    }
    try {
      const f = closeFinding(o.ledger, o.id, by)
      out(o.json ? JSON.stringify({ ok: true, closed: brief(f), by }) : `closed ${f.id} by ${by}`)
      return 0
    } catch (e) {
      err((e as Error).message)
      return 1
    }
  }
  if (o.mode === 'dispatch') return dispatchOpen(o, env)
  const scan = scanLedger(o.ledger)
  if (o.json) out(JSON.stringify(scan))
  else {
    for (const f of scan.open)
      out(
        `OPEN ${f.severity} ${f.id} ${f.ruleId} branch=${f.branch ?? 'unattributed'} ${f.file}:${f.line ?? '-'}`,
      )
    for (const r of scan.reviewErrors)
      out(`REVIEW_ERROR ${r.reviewId} ${r.base.slice(0, 8)}..${r.head.slice(0, 8)}: ${r.reason}`)
    for (const r of scan.pending) out(`PENDING ${r.reviewId} started ${r.startedAt ?? '-'}`)
    if (scan.malformed)
      err(`${scan.malformed} unparsable ledger line(s) in ${scan.ledger} (fails closed)`)
    out(
      `${TAG}: ${scan.openP0Count} open P0, ${scan.open.length} open total, ${scan.closedCount} closed`,
    )
  }
  return o.mode === 'fail' && !scan.ok ? 1 : 0
}

const isMain = (): boolean => {
  try {
    return (
      !!process.argv[1] &&
      realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
    )
  } catch {
    return false
  }
}
if (isMain()) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(`${TAG}: fatal: ${(err as Error)?.stack ?? err}\n`)
      process.exitCode = 1
    },
  )
}
