/**
 * The static `## Deliverable Check` rules (cutover-manifest-check.mts) evaluated for a script that may have no parser.
 * Run through pool-op.mts by dispatch-requires-preflight.mts and deliverable-rules-ask.mts.
 */
import { spawnSync } from 'node:child_process'
import {
  type DeliverableManifest,
  evaluateMustExist,
  type MustExistRule,
  type SourceSnapshot,
  staticRulesHoldOn,
} from './cutover-manifest-check.mts'
import type { RequiresPreflight } from './dispatch-requires-preflight.mts'
import { poolOpMain } from './pool-op-main.mts'

/** Do these rules hold in the tree of commit `sha`? */
export interface RequiresQuestion {
  readonly kind: 'must_exist'
  readonly sha: string
  readonly rules: readonly MustExistRule[]
}
/** Does every static rule of `manifest` hold in the working tree? */
export interface HoldsQuestion {
  readonly kind: 'holds'
  readonly manifest: DeliverableManifest
}

// kovo-cap: physical: `git cat-file --batch` stdout buffer for the required files at one SHA.
const GIT_BLOB_BUFFER_BYTES = 256 << 20
/** Regular-file texts of `paths` at commit `sha`, read in ONE `git cat-file --batch` round trip. */
function gitCommitSnapshot(
  repoRoot: string,
  sha: string,
  paths: readonly string[],
): SourceSnapshot {
  const files = new Map<string, string>()
  const wanted = [...new Set(paths)]
  if (wanted.length > 0) {
    const verify = spawnSync('git', [
      '-C',
      repoRoot,
      'rev-parse',
      '--verify',
      '--quiet',
      `${sha}^{commit}`,
    ])
    if (verify.status !== 0) throw new Error(`base ${sha} is not a commit in ${repoRoot}`)
    const specs = wanted.map(path => `${sha}:${path}`)
    const r = spawnSync('git', ['-C', repoRoot, 'cat-file', '--batch'], {
      input: `${specs.join('\n')}\n`,
      maxBuffer: GIT_BLOB_BUFFER_BYTES,
    })
    if (r.status !== 0) {
      const detail = r.error?.message ?? r.stderr.toString('utf8').trim()
      throw new Error(`git cat-file --batch failed in ${repoRoot}: ${detail}`)
    }
    const buf = r.stdout
    let at = 0
    for (const [i, spec] of specs.entries()) {
      const eol = buf.indexOf(0x0a, at)
      if (eol < 0) throw new Error(`git cat-file --batch: truncated output at ${spec}`)
      const header = buf.toString('utf8', at, eol)
      at = eol + 1
      if (header === `${spec} missing` || header === `${spec} ambiguous`) continue
      const [, type, sizeText] = header.split(' ')
      const size = Number(sizeText)
      if (!type || !Number.isSafeInteger(size) || size < 0 || at + size > buf.length)
        throw new Error(`git cat-file --batch: unexpected header "${header}" for ${spec}`)
      if (type === 'blob') files.set(wanted[i]!, buf.toString('utf8', at, at + size))
      at += size + 1
    }
  }
  return { hasFile: path => files.has(path), readFile: path => files.get(path) ?? null }
}

export function requiresAtCommit(root: string, q: RequiresQuestion): RequiresPreflight {
  let snapshot: SourceSnapshot
  try {
    snapshot = gitCommitSnapshot(
      root,
      q.sha,
      q.rules.map(r => (r.kind === 'file' ? r.path : r.file)),
    )
  } catch (err) {
    return { kind: 'unreadable', message: err instanceof Error ? err.message : String(err) }
  }
  const failures = evaluateMustExist(q.rules, snapshot)
  return failures.length ? { kind: 'missing', failures } : { kind: 'ok' }
}

poolOpMain(import.meta.url, (root: string, q: RequiresQuestion | HoldsQuestion) =>
  q.kind === 'holds' ? staticRulesHoldOn(q.manifest, root) : requiresAtCommit(root, q),
)
