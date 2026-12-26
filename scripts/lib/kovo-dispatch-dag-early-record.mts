/**
 * The durable record of an early-started `--dag` branch (kovo-dispatch-dag-early-start.mts), kept as git refs beside the
 * branch so it outlives the dispatcher and keeps the start commits from being collected:
 *   - `refs/kovo/early-start/<branch>/base`: the start base, one commit made for this branch only (main plus the
 *     unlanded upstream heads; its message names them). The worker branches from exactly this commit.
 *   - `refs/kovo/early-start/<branch>/landed`: main when the last upstream landed (absent until then).
 * Both are written before the worker runs and removed only once the branch was replayed onto main. What keeps upstream
 * code off main meanwhile is unlanded-upstream-guard.mts, whose patch record is written here too.
 * `agents/*` branches are never pushed to a remote, so neither are these refs.
 */
import { spawnSync } from 'node:child_process'
import { rmSync } from 'node:fs'
import type { Git } from './kovo-dispatch-dag-early-replay.mts'
import { STREAM_BRANCH_PREFIX } from './merge-train-stream-key.mts'
import { recordUpstreamPatches } from './unlanded-upstream-guard.mts'

const ROOT = 'refs/kovo/early-start/'
const BASE = '/base'
const LANDED = '/landed'
const NO_REF = '0'.repeat(40)
const SUBJECT = 'early start of '
const IDENT = ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']

/** One upstream head the branch was started on. */
export interface RecordedUpstream {
  readonly id: string
  readonly branch: string
  readonly sha: string
}
export interface EarlyStartRecord {
  readonly startBase: string
  readonly upstreams: readonly RecordedUpstream[]
  /** main when the last upstream landed; null = not known to have landed. */
  readonly landedMain: string | null
}
export type EarlyStartRead =
  | { readonly kind: 'none' }
  | { readonly kind: 'record'; readonly record: EarlyStartRecord }
  | { readonly kind: 'unreadable'; readonly why: string }

/** Plain git as the `{ code, stdout, stderr }` port (a run without an exit status is never git's own 0 / 1). */
export const plainGit: Git = (cwd, args) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  const stderr = (r.stderr ?? '').trim() || (r.error?.message ?? '')
  return { code: r.status ?? 128, stdout: (r.stdout ?? '').trim(), stderr }
}

/** `ref`'s commit, or null when it does not resolve. */
export function commitOf(git: Git, repoRoot: string, ref: string): string | null {
  const r = git(repoRoot, ['rev-parse', '--verify', '-q', '--end-of-options', `${ref}^{commit}`])
  return r.code === 0 && r.stdout ? r.stdout : null
}

type Written =
  | { readonly kind: 'recorded'; readonly startBase: string }
  | { readonly kind: 'failed'; readonly why: string }

/** Record `branch` as started from `composed` (replacing the record of a deleted branch) and return its start base. */
export function writeEarlyStart(
  git: Git,
  repoRoot: string,
  at: { branch: string; composed: string; upstreams: readonly RecordedUpstream[] },
): Written {
  const { branch, composed } = at
  const upstreams = at.upstreams.map(({ id, branch: b, sha }) => ({ id, branch: b, sha }))
  const message = `${SUBJECT}${branch}\n\n${JSON.stringify({ branch, upstreams })}`
  const args = ['commit-tree', `${composed}^{tree}`, '-p', composed, '-m', message]
  const made = git(repoRoot, [...IDENT, ...args])
  if (made.code !== 0 || !made.stdout) return { kind: 'failed', why: `commit-tree: ${made.stderr}` }
  const patches = recordUpstreamPatches(repoRoot, { branch, startBase: made.stdout, upstreams })
  if (patches.kind === 'inconclusive') return { kind: 'failed', why: patches.detail }
  const cleared = clearEarlyStart(git, repoRoot, branch)
  if (cleared !== null) return { kind: 'failed', why: cleared }
  const ref = `${ROOT}${branch}${BASE}`
  const set = git(repoRoot, ['update-ref', ref, made.stdout, NO_REF])
  if (set.code !== 0) return { kind: 'failed', why: `update-ref: ${set.stderr}` }
  return { kind: 'recorded', startBase: made.stdout }
}

/** Add main as of the last upstream landing. null = done, else git's reason. */
export function markUpstreamsLanded(
  git: Git,
  repoRoot: string,
  branch: string,
  main: string,
): string | null {
  const r = git(repoRoot, ['update-ref', `${ROOT}${branch}${LANDED}`, main])
  return r.code === 0 ? null : r.stderr || `exit ${r.code}`
}

/** Remove `branch`'s record. null = gone, else git's reason. */
export function clearEarlyStart(git: Git, repoRoot: string, branch: string): string | null {
  for (const part of [LANDED, BASE]) {
    const ref = `${ROOT}${branch}${part}`
    let r = git(repoRoot, ['update-ref', '-d', ref])
    if (r.code !== 0) {
      // git refuses to delete a ref whose file it cannot parse: remove the file, then any packed value.
      const file = git(repoRoot, ['rev-parse', '--path-format=absolute', '--git-path', ref])
      if (file.code === 0 && file.stdout) rmSync(file.stdout, { force: true })
      r = git(repoRoot, ['update-ref', '-d', ref])
    }
    if (r.code !== 0) return `update-ref -d: ${r.stderr || `exit ${r.code}`}`
  }
  return null
}

export function readEarlyStart(git: Git, repoRoot: string, branch: string): EarlyStartRead {
  const own = `${ROOT}${branch}`
  const names = [`${own}${BASE}`, `${own}${LANDED}`]
  // The object type makes git open each object: a missing one is an error. A broken ref is only a warning on stderr.
  const format = '--format=%(refname) %(objectname) %(objecttype)'
  const r = git(repoRoot, ['for-each-ref', format, ...names])
  if (r.code !== 0 || r.stderr) return { kind: 'unreadable', why: r.stderr || `exit ${r.code}` }
  const rows = new Map(
    r.stdout
      .split('\n')
      .filter(Boolean)
      .map(l => l.split(' '))
      .map(([ref, sha, type]) => [ref, { sha: sha!, type }]),
  )
  if (rows.size === 0) return { kind: 'none' }
  const base = rows.get(names[0])
  const landed = rows.get(names[1])
  if (base?.type !== 'commit' || (landed && landed.type !== 'commit'))
    return { kind: 'unreadable', why: 'the record names no start base commit' }
  const body = git(repoRoot, ['show', '-s', '--format=%b', base.sha])
  if (body.code !== 0) return { kind: 'unreadable', why: body.stderr || `exit ${body.code}` }
  const upstreams = parseUpstreams(body.stdout, branch)
  if (!upstreams) return { kind: 'unreadable', why: 'the start base names no upstreams' }
  const landedMain = landed?.sha ?? null
  return { kind: 'record', record: { startBase: base.sha, upstreams, landedMain } }
}

function parseUpstreams(body: string, branch: string): RecordedUpstream[] | null {
  let raw: { branch?: unknown; upstreams?: unknown } | null
  try {
    raw = JSON.parse(body)
  } catch {
    return null // the caller refuses it as unreadable
  }
  if (!raw || raw.branch !== branch || !Array.isArray(raw.upstreams)) return null
  const ok = raw.upstreams.every(u =>
    ['id', 'branch', 'sha'].every(k => typeof u?.[k] === 'string'),
  )
  return ok && raw.upstreams.length ? raw.upstreams : null
}

/** `message` without the lines a start base's message put there, also when a squash indented or prefixed them. */
export function withoutStartMessage(message: string): string {
  const marks = (line: string) =>
    line.includes(`${SUBJECT}${STREAM_BRANCH_PREFIX}`) ||
    (line.includes('{"branch":') && line.includes('"upstreams":['))
  const lines = message.split('\n')
  return lines.some(marks)
    ? lines
        .filter(l => !marks(l))
        .join('\n')
        .trim()
    : message
}
