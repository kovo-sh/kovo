/**
 * Base-relative baseline ratchet (shared by the count-ratchet gate scripts).
 *
 * A committed ratchet baseline may never be RAISED relative to the merge base (`KOVO_GATE_BASE_REF`): otherwise a
 * branch could add new hits and raise its own allowance in the same diff, and the per-file ratchet would pass.
 * Callers parse `<baseRef>:<baselineRel>` with their own baseline parser and diff it against the branch's committed
 * baseline with a per-ratchet comparator; `raisedCountTables` is the shared conserved-mass comparator for
 * `metric -> key -> count` tables (keys resolve through the move ledger, so recorded file moves keep their mass).
 *
 * Scope: enforced only when the scan root is inside a git work tree (the gate checkout). A non-git scan root
 * (hermetic tmp fixture) has no base commit to compare against and is skipped; a base ref that does not resolve
 * inside a git checkout, a git fault (never read as "absent" / "not a checkout"), or an unparsable base baseline,
 * fails closed (exit 2).
 */
import { existsSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { blobAt, trainGit } from './merge-infra-git.mts'
import { MergeInfraFault } from './merge-train-thrown-fail.mts'
import { evaluateAliasedCountBaseline, EMPTY_MOVE_LEDGER } from './path-aliases.ts'
import type { PathMoveLedger } from './path-aliases.ts'

const GATE_BASE_REF_ENV = 'KOVO_GATE_BASE_REF'

type BaseBaselineLoad<T> =
  | { readonly kind: 'ok'; readonly baseline: T }
  | { readonly kind: 'absent' }
  | { readonly kind: 'not-a-checkout' }
  | { readonly kind: 'error'; readonly message: string }

/** No `.git` entry at `dir` or any ancestor: git has no checkout to discover there (a filesystem fact, not git's exit). */
function noGitAncestor(dir: string): boolean {
  for (let d = resolve(dir); ; d = dirname(d)) {
    if (existsSync(join(d, '.git'))) return false
    if (dirname(d) === d) return true
  }
}

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

/**
 * Read and parse `<baseRef>:<baselineRel>` (`absent` when the base predates the baseline; `error` fails closed). Git
 * runs through merge-infra-git, so only git's own answers are verdicts. One `rev-parse --is-inside-work-tree --verify
 * --quiet <baseRef>^{commit}` answers both probes: git prints the work-tree line before resolving the ref, so
 * `not-a-checkout` = a first line of `false` (exit 0 or 1), or a non-zero exit without a work-tree line where no `.git`
 * exists at all; a `true` line with exit 1 = the base ref does not resolve; `absent` = an `ls-tree` listing that
 * exited 0 without the blob (`blobAt`). Any other git end (missing object, killed child, stale lock) is `error`,
 * never a skip.
 */
function loadBaseBaseline<T>(
  root: string,
  baseRef: string,
  baselineRel: string,
  parse: (text: string, label: string) => T,
): BaseBaselineLoad<T> {
  const env = process.env
  const probe = trainGit(
    root,
    ['rev-parse', '--is-inside-work-tree', '--verify', '--quiet', `${baseRef}^{commit}`],
    env,
  )
  const probeFailed = (why: string): BaseBaselineLoad<T> => ({
    kind: 'error',
    message: `git rev-parse --is-inside-work-tree failed: ${why}`,
  })
  if (probe.kind === 'fault') return probeFailed(probe.detail)
  const [workTree = '', commit = ''] = probe.stdout.split('\n').map(line => line.trim())
  const answered =
    (probe.code === 0 || probe.code === 1) && (workTree === 'true' || workTree === 'false')
  if (!answered) {
    if (probe.code !== 0 && noGitAncestor(root)) return { kind: 'not-a-checkout' }
    return probeFailed(`exited ${probe.code}: ${probe.stderr.trim()}`)
  }
  if (workTree === 'false') return { kind: 'not-a-checkout' }
  if (probe.code === 1)
    return {
      kind: 'error',
      message: `${GATE_BASE_REF_ENV} ${baseRef} does not resolve to a commit`,
    }
  if (commit === '') return probeFailed(`exited 0 without resolving ${baseRef}`)
  const rel = baselineRel.split('\\').join('/')
  let text: string | null
  try {
    text = blobAt(root, commit, rel, env)
  } catch (err) {
    return { kind: 'error', message: `git read ${baseRef}:${rel} failed: ${errText(err)}` }
  }
  if (text === null) return { kind: 'absent' }
  try {
    return { kind: 'ok', baseline: parse(text, `${baseRef}:${baselineRel}`) }
  } catch (err) {
    return { kind: 'error', message: errText(err) }
  }
}

/** `metric -> key -> count` table (a missing key has allowance 0). */
export type RatchetCountTable = Readonly<Record<string, Readonly<Record<string, number>>>>

/**
 * Conserved-mass comparison of two count tables: one reason per (metric, ledger-linked key group) whose candidate
 * allowance exceeds the base allowance. Keys that are not ledger paths form singleton groups (plain per-key rule).
 */
export function raisedCountTables(
  base: RatchetCountTable,
  candidate: RatchetCountTable,
  ledger: PathMoveLedger = EMPTY_MOVE_LEDGER,
): string[] {
  const raised: string[] = []
  for (const metric of Object.keys(candidate).sort()) {
    for (const v of evaluateAliasedCountBaseline(
      candidate[metric] ?? {},
      base[metric] ?? {},
      ledger,
    )) {
      raised.push(`${metric} ${v.group.join(' + ')} ${v.allowed} -> ${v.actual}`)
    }
  }
  return raised
}

export interface BaseRatchetGateInput<T> {
  readonly root: string
  /** Repo-relative path of the committed baseline. */
  readonly baselineRel: string
  /** The branch's committed baseline (null when missing on the branch). */
  readonly candidate: T | null
  readonly parse: (text: string, label: string) => T
  /**
   * One human-readable reason per allowance the candidate raises (or ratchet entry it drops) vs the base. `baseRef`
   * is the resolved base ref (e.g. for a `baseRef..HEAD` commit-trailer read). A `MergeInfraFault` throw (a git fault
   * in such a read) names no verdict on the branch: exit 2 (inconclusive), like a faulted base read. Any other throw
   * propagates (fail closed).
   */
  readonly compare: (base: T, candidate: T, baseRef: string) => string[]
  /** Defaults to `process.env.KOVO_GATE_BASE_REF`; empty / unset disables the comparison. */
  readonly baseRef?: string
}

export interface BaseRatchetGateResult {
  /**
   * 0 = pass / not applicable, 1 = a branch-caused violation (baseline raised above base, or deleted on the branch),
   * 2 = base ref / baseline IO error (no verdict on the branch: STATIC_CHECK_EXITS reads it as inconclusive).
   */
  readonly exitCode: 0 | 1 | 2
  readonly messages: readonly string[]
}

/** Gate step: fail when the branch's committed baseline exceeds the base ref's baseline anywhere. */
export function enforceBaseRatchet<T>(input: BaseRatchetGateInput<T>): BaseRatchetGateResult {
  const baseRef = (input.baseRef ?? process.env[GATE_BASE_REF_ENV] ?? '').trim()
  if (!baseRef) return { exitCode: 0, messages: [] }
  const base = loadBaseBaseline(input.root, baseRef, input.baselineRel, input.parse)
  switch (base.kind) {
    case 'absent':
    case 'not-a-checkout':
      return { exitCode: 0, messages: [] }
    case 'error':
      return { exitCode: 2, messages: [base.message] }
    case 'ok': {
      if (input.candidate === null) {
        const deleted = `baseline ${input.baselineRel} exists at ${baseRef} but was deleted on this branch; the ratchet cannot be removed`
        // The branch removed the ratchet: a verdict on the branch (exit 1, FAIL), never an inconclusive exit 2.
        return { exitCode: 1, messages: [deleted] }
      }
      let raised: string[]
      try {
        raised = input.compare(base.baseline, input.candidate, baseRef)
      } catch (err) {
        if (!(err instanceof MergeInfraFault)) throw err
        return {
          exitCode: 2,
          messages: [
            `base-relative compare vs ${baseRef} hit a git fault (${err.fault}): ${err.message}`,
          ],
        }
      }
      if (raised.length === 0) return { exitCode: 0, messages: [] }
      return {
        exitCode: 1,
        messages: [
          ...raised.map(r => `baseline raised above ${baseRef}: ${r}`),
          `FAIL (${input.baselineRel} only moves down relative to the base ref; fix the new hits, do not raise the allowance)`,
        ],
      }
    }
    default: {
      const never: never = base
      throw new Error(`unhandled base baseline load ${JSON.stringify(never)}`)
    }
  }
}
