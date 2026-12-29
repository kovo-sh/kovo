#!/usr/bin/env node
/**
 * The newest `main` commit that could be released, and what blocks the current one (FASTER-RELEASES a).
 *
 * A release needs two checks to pass at once: no open kernel post-review at the commit (`check-kernel-review.ts
 * --fail-on-pending`) and a clean post-merge review ledger (`check-post-merge-review.mts --fail-on-open`). Nobody looked
 * until a release was asked for, so 22 ids piled up unseen (2026-12-29). This reads both authorities for the `main` tip
 * and never decides anything itself: a release still runs the two checks.
 *
 * `releaseBlockers`: every reason the tip fails them, plus `unreviewed_head` (no range review row for this tip yet: a
 * landing publishes the tip a moment before it ledgers the review, and that gap must not read as clean).
 * `nextReadiness`: the record after one evaluation. `newest` moves only to a tip without blockers and otherwise keeps the
 * last one, with the time it was first seen releasable.
 *
 * The record `<gate state>/release-readiness.json` is written by the standing consumer's one watcher
 * (`startReleaseReadinessWatch`). Every change of the answer writes the ledger: a landing ledgers its range review or
 * skip, a review its verdict, a P0 its close. So the watch on that one file sees them all, with no timer, and its child
 * process costs a landing nothing. `merge-queue-daemon.mjs --status` prints the record; the stall watchdog reads its open
 * kernel ids.
 *
 *   node scripts/lib/release-readiness.mts [--json] [--root <repo>] [--state-dir <dir>]   evaluate now, write nothing
 *   ... --record                                                                          evaluate now and write
 * Exit: 0 evaluated (blocked or not), 1 fault, 2 usage.
 */
import { type ChildProcess, spawn } from 'node:child_process'
import { watch } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { scanLedger } from '../check-post-merge-review.mts'
import { writeFileAtomic } from './atomic-write.mts'
import { readFileTextOrNull } from './file-lock.mts'
import { gateGitProbe, gateGitRead } from './gate-git.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { type PostReviewScanResult, scanPostReviewWindow } from './kernel-post-review-scan.ts'
import { assertNever } from './merge-infra-verdict.mts'
import {
  type LedgerRecord,
  ledgerPath,
  readLedger,
  resolveStateDir,
} from './post-merge-review-ledger.mts'

export const RELEASE_READINESS_FILE = 'release-readiness.json'
const SCHEMA = 'kovo.release-readiness/v1'
/** Operator decision FASTER-RELEASES a: no releasable commit for a day is worth an alarm. */
const STALE_MS = 24 * 60 * 60_000

/** One reason the tip cannot be released now. */
export type ReleaseBlocker =
  /** `since`: when its pending commit was made. */
  | {
      readonly kind: 'kernel_review'
      readonly id: string
      readonly commit: string
      readonly since: string
    }
  | { readonly kind: 'post_merge_p0'; readonly id: string }
  | { readonly kind: 'review_error'; readonly id: string }
  | { readonly kind: 'review_pending'; readonly id: string }
  | { readonly kind: 'ledger_malformed'; readonly lines: number }
  | { readonly kind: 'kernel_scan_failed'; readonly detail: string }
  | { readonly kind: 'unreviewed_head'; readonly sha: string }

interface Releasable {
  readonly sha: string
  /** When this sha was first seen releasable. */
  readonly at: string
}
export interface ReleaseReadiness {
  readonly schema: typeof SCHEMA
  readonly checkedAt: string
  readonly main: string
  readonly blockers: readonly ReleaseBlocker[]
  /** The newest tip ever seen without a blocker (`main` itself while `blockers` is empty); null: none yet. */
  readonly newest: Releasable | null
}

/** Every blocker of `main`, from the two release checks' own scans. Pure. */
export function releaseBlockers(o: {
  readonly main: string
  readonly kernel: Pick<PostReviewScanResult, 'open' | 'violations'>
  readonly ledger: Pick<
    ReturnType<typeof scanLedger>,
    'openP0' | 'reviewErrors' | 'pending' | 'malformed'
  >
  readonly records: readonly LedgerRecord[]
}): ReleaseBlocker[] {
  const covered = o.records.some(
    r => 'reviewId' in r && r.reviewId.startsWith('rv-') && 'head' in r && r.head === o.main,
  )
  return [
    ...o.kernel.violations.map(detail => ({ kind: 'kernel_scan_failed', detail }) as const),
    ...o.kernel.open.map(
      e =>
        ({
          kind: 'kernel_review',
          id: e.reviewId,
          commit: e.commit,
          since: e.committedAt,
        }) as const,
    ),
    ...o.ledger.openP0.map(f => ({ kind: 'post_merge_p0', id: f.id }) as const),
    ...o.ledger.reviewErrors.map(r => ({ kind: 'review_error', id: r.reviewId }) as const),
    ...o.ledger.pending.map(r => ({ kind: 'review_pending', id: r.reviewId }) as const),
    ...(o.ledger.malformed > 0
      ? [{ kind: 'ledger_malformed', lines: o.ledger.malformed } as const]
      : []),
    ...(covered ? [] : [{ kind: 'unreviewed_head', sha: o.main } as const]),
  ]
}

/** The record after evaluating `main` at `now`. Pure. */
export function nextReadiness(
  prev: ReleaseReadiness | null,
  main: string,
  blockers: readonly ReleaseBlocker[],
  now: string,
): ReleaseReadiness {
  const last = prev?.newest ?? null
  const newest = blockers.length > 0 || last?.sha === main ? last : { sha: main, at: now }
  return { schema: SCHEMA, checkedAt: now, main, blockers, newest }
}

/** The recorded evaluation; null when there is none, or one no reader can use (the next evaluation rewrites it). */
export function readReleaseReadiness(stateDir: string): ReleaseReadiness | null {
  const text = readFileTextOrNull(join(stateDir, RELEASE_READINESS_FILE))
  if (text === null) return null
  try {
    const v = JSON.parse(text) as ReleaseReadiness | null
    return v?.schema === SCHEMA ? v : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

/** Evaluate `repo`'s `main` tip now. Throws when `main` cannot be read or moved during the scan (its landing re-runs). */
export function evaluateReleaseReadiness(repo: string, stateDir: string): ReleaseReadiness {
  const tip = () => gateGitRead(repo, ['rev-parse', '--verify', 'refs/heads/main^{commit}']).trim()
  const main = tip()
  // The kernel scan reads HEAD, as the release preflight does in its own checkout.
  if (gateGitRead(repo, ['rev-parse', '--verify', 'HEAD^{commit}']).trim() !== main)
    throw new Error(`${repo} is not on main`)
  const file = ledgerPath(stateDir)
  const read = readLedger(file)
  const blockers = releaseBlockers({
    main,
    kernel: scanPostReviewWindow({ rootDir: repo }),
    ledger: scanLedger(file, read),
    records: read.records,
  })
  if (tip() !== main) throw new Error('main moved during the evaluation')
  return nextReadiness(readReleaseReadiness(stateDir), main, blockers, new Date().toISOString())
}

const ago = (iso: string, nowMs: number): string => {
  const min = Math.max(0, Math.round((nowMs - Date.parse(iso)) / 60_000))
  if (!Number.isFinite(min)) return '?'
  return min < 60 ? `${min}m` : `${Math.floor(min / 60)}h${min % 60}m`
}

/** `kernel_review=2(oldest=5h1m r305-a,r305-b) post_merge_p0=pmr-1`, one part per kind present. */
function blockerText(blockers: readonly ReleaseBlocker[], nowMs: number): string {
  const text = (kind: ReleaseBlocker['kind'], of: readonly ReleaseBlocker[]): string => {
    const names = of.map(b => {
      switch (b.kind) {
        case 'kernel_review':
        case 'post_merge_p0':
        case 'review_error':
        case 'review_pending':
          return b.id
        case 'ledger_malformed':
          return `${b.lines} line(s)`
        case 'kernel_scan_failed':
          return b.detail
        case 'unreviewed_head':
          return b.sha.slice(0, 10)
        default:
          return assertNever(b)
      }
    })
    const since = of.flatMap(b => (b.kind === 'kernel_review' ? [b.since] : [])).sort()[0]
    const oldest = since === undefined ? '' : `oldest=${ago(since, nowMs)} `
    return `${kind}=${of.length}(${oldest}${names.join(',')})`
  }
  return [...Map.groupBy(blockers, b => b.kind)].map(([k, of]) => text(k, of)).join(' ')
}

/** Commits on main's first-parent line after `sha`, or null when git cannot say. */
function behindMain(repo: string, sha: string): number | null {
  const r = gateGitProbe(repo, ['rev-list', '--count', '--first-parent', `${sha}..refs/heads/main`])
  return r.ok ? Number(r.stdout.trim()) : null
}

/** The one `--status` line. `STALE`: the tip is blocked and the last releasable one is over a day old. */
export function releaseReadinessLine(
  r: ReleaseReadiness | null,
  repo: string,
  nowMs: number,
): string {
  const label = '  release_ready:       '
  if (r === null) return `${label}- (never evaluated)`
  const { newest, blockers } = r
  const behind = newest === null ? null : behindMain(repo, newest.sha)
  const last =
    newest === null
      ? 'newest=-'
      : `newest=${newest.sha.slice(0, 10)} seen=${ago(newest.at, nowMs)}_ago behind=${behind ?? '?'}`
  const stale = blockers.length > 0 && newest !== null && nowMs - Date.parse(newest.at) >= STALE_MS
  const now =
    blockers.length === 0 ? 'now=releasable' : `now=blocked ${blockerText(blockers, nowMs)}`
  return `${label}${stale ? 'STALE ' : ''}${last} ${now} checked=${ago(r.checkedAt, nowMs)}_ago`
}

export interface ReleaseReadinessWatch {
  stop(): void
}

/**
 * The standing consumer's watcher: one `--record` child at start and after every ledger write, never two at once (a
 * write during a run starts one more after it). A watch or child fault is logged; the record then shows its age.
 */
export function startReleaseReadinessWatch(o: {
  readonly repo: string
  readonly stateDir: string
  readonly log: (line: string) => void
  readonly spawnChild: typeof spawn
}): ReleaseReadinessWatch {
  const fault = (what: string, err: unknown) =>
    o.log(`RELEASE_READINESS_FAULT ${what}: ${err instanceof Error ? err.message : String(err)}`)
  const ledger = basename(ledgerPath(o.stateDir))
  let running: ChildProcess | null = null
  let again = false
  let stopped = false
  const run = () => {
    if (stopped) return
    if (running !== null) {
      again = true
      return
    }
    again = false
    const args = [fileURLToPath(import.meta.url), '--record']
    args.push('--root', o.repo, '--state-dir', o.stateDir)
    const done = () => {
      running = null
      if (again) run()
    }
    try {
      const child = o.spawnChild(process.execPath, args, {
        cwd: o.repo,
        env: ensureKovoTmpEnv(),
        stdio: ['ignore', 'ignore', 'pipe'],
      })
      running = child
      let err = ''
      child.stderr?.on('data', (d: Buffer) => (err += d.toString()))
      child.on('error', e => {
        fault('child', e)
        done()
      })
      child.on('close', code => {
        if (code !== 0) fault(`child exit=${code}`, err.trim().split('\n').at(-1) ?? '')
        done()
      })
    } catch (err) {
      fault('spawn', err)
    }
  }
  // The directory, not the file: the ledger may not exist yet.
  let watcher: ReturnType<typeof watch> | null = null
  try {
    watcher = watch(o.stateDir, (_event, name) => {
      if (name === ledger) run()
    })
    watcher.on('error', e => fault('watch', e))
    watcher.unref()
  } catch (err) {
    fault('watch', err)
  }
  run()
  return {
    stop() {
      stopped = true
      watcher?.close()
    },
  }
}

export function main(argv: readonly string[]): number {
  let flags: { json: boolean; record: boolean; root: string; 'state-dir': string }
  try {
    const options = {
      json: { type: 'boolean', default: false },
      record: { type: 'boolean', default: false },
      root: { type: 'string', default: process.cwd() },
      'state-dir': { type: 'string', default: resolveStateDir(process.env) },
    } as const
    flags = parseArgs({ args: [...argv], options, strict: true }).values
  } catch (err) {
    process.stderr.write(
      `release-readiness: ${(err as Error).message}\nusage: node scripts/lib/release-readiness.mts ` +
        '[--json] [--record] [--root <repo>] [--state-dir <dir>]\n',
    )
    return 2
  }
  const [repo, stateDir] = [resolve(flags.root), resolve(flags['state-dir'])]
  try {
    const r = evaluateReleaseReadiness(repo, stateDir)
    if (flags.record)
      writeFileAtomic(join(stateDir, RELEASE_READINESS_FILE), `${JSON.stringify(r)}\n`, 0o644)
    const behind = r.newest === null ? null : behindMain(repo, r.newest.sha)
    process.stdout.write(
      flags.json
        ? `${JSON.stringify({ ...r, releasable: r.blockers.length === 0, behind })}\n`
        : `${releaseReadinessLine(r, repo, Date.now()).trim()}\n`,
    )
    return 0
  } catch (err) {
    process.stderr.write(`release-readiness: ${(err as Error).message}\n`)
    return 1
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = main(process.argv.slice(2))
