/**
 * Append-only `plans/*.md` ledger conflicts: the plans rule of the ONE train conflict resolver
 * (merge-train-manifest-conflict.mts `resolveManifestConflict`). Two branches that each append a section to the same
 * ledger conflict at the insertion point; the fix by hand is always "keep both". A conflicted ledger resolves only
 * when EVERY conflict hunk is a pure insertion on both sides relative to the merge base (git's own three-way
 * `merge-file --diff3`: the hunk's base section is empty, so neither side changed or deleted a base line inside it);
 * each hunk becomes ours, a blank line, then theirs. Any hunk with base lines, a missing stage (add/add,
 * modify/delete), a file without a trailing newline, or text colliding with the marker lines stays a conflict.
 * A `git merge-file` run that named no verdict (spawn failure, signal, error exit) is an `infra_fault` the caller
 * retries, never a conflict refusal of the branch.
 */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { trainGitEnv } from './merge-batch-landing.mts'
import { stageText } from './merge-train-conflict-stages.mts'
import {
  assertNever,
  type ChildExit,
  childVerdict,
  closeExit,
  type FaultOutcome,
  faultOutcome,
  foldInfraVerdict,
} from './merge-infra-verdict.mts'

type Env = Record<string, string | undefined>

/** A direct `plans/<name>.md` ledger (not nested). */
export function isPlansLedgerPath(path: string): boolean {
  const name = path.startsWith('plans/') ? path.slice('plans/'.length) : ''
  return name.endsWith('.md') && name.length > '.md'.length && !name.includes('/')
}

/** `merged`: every hunk kept-both; else the refusal (`violation`) or a merge-file run without a verdict (`infra_fault`). */
type AppendMerge =
  | { readonly kind: 'merged'; readonly text: string; readonly hunks: number }
  | FaultOutcome

const refuse = (note: string): FaultOutcome => ({ kind: 'violation', note })

// Wider than any markdown rule line so a ledger's own text never parses as a marker (collisions fail closed below).
const MARKER_WIDTH = 64
const [OURS, BASE, SEP, THEIRS] = ['<', '|', '=', '>'].map(ch => ch.repeat(MARKER_WIDTH)) as [
  string,
  string,
  string,
  string,
]

function gitOut(cwd: string, args: readonly string[], env: Env) {
  return spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv({ ...env, ...trainGitEnv(env) }),
    maxBuffer: 64 << 20,
  })
}

/** Replace every diff3 conflict hunk of `merged` by ours + blank line + theirs; any base line in a hunk refuses. */
function keepBothSides(merged: string): AppendMerge {
  const out: string[] = []
  let hunks = 0
  let part: 'none' | 'ours' | 'base' | 'theirs' = 'none'
  let ours: string[] = []
  let theirs: string[] = []
  for (const line of merged.split('\n')) {
    const marker = line.slice(0, MARKER_WIDTH)
    if (part === 'none' && marker === OURS) [part, ours, theirs] = ['ours', [], []]
    else if (part === 'ours' && marker === BASE) part = 'base'
    else if (part === 'base' && line === SEP) part = 'theirs'
    else if (part === 'theirs' && marker === THEIRS) {
      out.push(...ours, '', ...theirs)
      hunks++
      part = 'none'
    } else if (part === 'base')
      return refuse(`conflict hunk ${hunks + 1} changes or deletes a base line`)
    else (part === 'ours' ? ours : part === 'theirs' ? theirs : out).push(line)
  }
  if (part !== 'none') return refuse('unterminated conflict hunk')
  return hunks > 0 ? { kind: 'merged', text: out.join('\n'), hunks } : refuse('no conflict hunk')
}

/** Three-way merge of a ledger's stage texts through `git merge-file --diff3`, every conflict hunk kept-both. */
function mergeAppendOnly(sides: readonly [string, string, string], env: Env): AppendMerge {
  if (sides.some(s => s !== '' && !s.endsWith('\n')))
    return refuse('a side lacks a trailing newline')
  if (sides.some(s => [OURS, BASE, SEP, THEIRS].some(m => s.includes(m))))
    return refuse('text collides with the conflict marker lines')
  const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-plans-merge-'))
  try {
    const [base, ours, theirs] = (['base', 'ours', 'theirs'] as const).map((n, i) => {
      writeFileSync(join(dir, n), sides[i]!)
      return n
    })
    const labels = ['-L', 'ours', '-L', 'base', '-L', 'theirs']
    const args = ['merge-file', '-p', '--diff3', `--marker-size=${MARKER_WIDTH}`, ...labels]
    const r = gitOut(dir, [...args, ours!, base!, theirs!], env)
    const exit: ChildExit = r.error
      ? { kind: 'spawn_error', message: r.error.message }
      : closeExit(r.status, r.signal, '')
    // exit: 0 clean, 1..127 conflict count, other = error (no verdict); a clean re-merge contradicts the index (refuse)
    const read = childVerdict(exit, 'git merge-file', code =>
      code === 0 ? refuse('clean re-merge contradicts the index') : code <= 127 ? r.stdout : null,
    )
    return foldInfraVerdict<string | FaultOutcome, AppendMerge>(read, {
      conclusive: v => (typeof v === 'string' ? keepBothSides(v) : v),
      inconclusive: (fault, detail) => faultOutcome(fault, `${detail}: ${r.stderr?.trim() ?? ''}`),
    })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/**
 * Resolve every conflicted ledger `paths` in the in-progress merge in `wt` (written + staged), logging
 * `PLANS_APPEND_RESOLVED path=<p> hunks=<n>` per file. Returns null on success, else why it stopped (the caller resets
 * the merge): a `violation` is the conflict refusal, an `infra_fault` (merge-file named no verdict) is retried.
 */
export function resolvePlansAppend(
  wt: string,
  paths: readonly string[],
  env: Env,
): FaultOutcome | null {
  for (const path of paths) {
    const m = mergeAppendOnly(
      [stageText(wt, 1, path, env), stageText(wt, 2, path, env), stageText(wt, 3, path, env)],
      env,
    )
    switch (m.kind) {
      case 'violation':
        return refuse(`${path}: not an append-only ledger conflict (${m.note})`)
      case 'infra_fault':
        return faultOutcome(m.fault, `${path}: ${m.detail}`)
      case 'merged':
        break
      default:
        return assertNever(m)
    }
    writeFileSync(join(wt, path), m.text)
    if (gitOut(wt, ['add', '--', path], env).status !== 0) return refuse(`${path}: git add failed`)
    process.stderr.write(`PLANS_APPEND_RESOLVED path=${path} hunks=${m.hunks}\n`)
  }
  return null
}
