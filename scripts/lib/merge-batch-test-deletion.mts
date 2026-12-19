/**
 * SYSTEMATIC-HATCHET deletion-only verdict, computed by the ONE lane classifier (merge-batch-docs-lane.mts
 * `classifyDocsLane`) and carried on its `code` decision: a code head never takes the priority-blind docs fast lane.
 * A ticket whose diff is recomputed from git (never a trailer) as a pure test cut is `passed` after a mini gate passes
 * on its head:
 *   - shape: every `<merge-base>..HEAD` path is a `tests/**\/*.test.ts` file, deleted or modified, and each modified
 *     file is its base with only whole top-level statements or test-call statements removed
 *     (test-hatchet.mts `isDeletionOnlyEdit`);
 *   - rules: every touched file, as it is at the merge base, passes the codemod's refusals (test-hatchet.mts
 *     `hatchetRefusal`: pure tooling, no gate static check in reach);
 *   - mini gate (one shared wall clock, the registered `remoteGateWallMs` budget): the gate's fast-test inventory
 *     (`run-fast-tests.sh --check-only`: quarantine validation, orphan and accounting checks), the remaining cases of
 *     every modified file plus every suite naming a touched file (pins), through the gate's own runner, and every
 *     gate static check whose inputs include `tests/` (`staticChecksReadingTests`).
 * Anything else is `none` (not a pure test cut) or `refused` (an edited kept case, a refusal, a mini-gate failure, an
 * infra fault); every verdict rides the normal priority lane, whose full gate reports through the normal failure ledger.
 */
import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import ts from 'typescript-v6'
import { resolveMergeGateHangBudget } from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import {
  closureOf,
  gateStaticCheckScripts,
  hatchetRefusal,
  isDeletionOnlyEdit,
} from '../test-hatchet.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { foldInfraVerdict, type InfraVerdict } from './merge-infra-verdict.mts'
import { gateStaticSpecs } from './pre-enqueue-static-ratchets.mts'
import { specId, type StaticCheckSpec } from './static-check-specs.mts'
import { importGraphSession, type ImportGraphSession } from './test-impact.ts'

type Env = NodeJS.ProcessEnv

/** The deletion-only verdict: `none` = not a pure test cut (no note), `refused` = a cut whose checks failed. */
export type TestDeletionVerdict =
  | { readonly kind: 'none' }
  | { readonly kind: 'refused'; readonly reason: string }
  | { readonly kind: 'passed'; readonly miniGate: readonly string[] }

const TEST_FILE_RE = /^tests\/.+\.test\.ts$/
const QUARANTINE = 'tests/QUARANTINE.json'
const RUNNER = 'scripts/run-fast-tests.sh'
/** A `tests` path literal (`'tests'`, `'tests/x.json'`, `'../tests/helpers/y.ts'`): a check that reads the tree. */
const TESTS_PATH_RE = /^(?:\.\.?\/)*tests(?:\/|$)/

const git = (cwd: string, args: string[]): SpawnSyncReturns<string> =>
  spawnSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 64 << 20 })

/** The `base..HEAD` deletion-only shape of checkout `wt` (`none` when any path is not a deleted/modified test). */
function deletionShape(
  wt: string,
  base: string,
):
  | { readonly kind: 'none' }
  | { readonly kind: 'refused'; readonly reason: string }
  | {
      readonly kind: 'cut'
      readonly paths: readonly string[]
      readonly modified: readonly string[]
    } {
  const diff = git(wt, ['diff', '--name-status', '--no-renames', '-z', base, 'HEAD'])
  if (diff.status !== 0) return { kind: 'refused', reason: 'diff_unreadable' }
  const words = diff.stdout.split('\0').filter(Boolean)
  if (words.length === 0) return { kind: 'none' }
  const paths: string[] = []
  const modified: string[] = []
  for (let i = 0; i + 1 < words.length; i += 2) {
    const [status, path] = [words[i]!, words[i + 1]!]
    if (!TEST_FILE_RE.test(path) || (status !== 'D' && status !== 'M')) return { kind: 'none' }
    paths.push(path)
    if (status === 'M') modified.push(path)
  }
  for (const path of modified) {
    const before = git(wt, ['show', `${base}:${path}`])
    if (before.status !== 0) return { kind: 'refused', reason: `base_unreadable:${path}` }
    if (!isDeletionOnlyEdit(path, before.stdout, readFileSync(join(wt, path), 'utf8')))
      return { kind: 'none' }
  }
  return { kind: 'cut', paths, modified }
}

/**
 * Why step `label` did not pass (`null` = exit 0): a non-zero exit is `label:exit_<code>:<last output line>`, a spawn
 * failure / timeout / kill / infra exit is `label:<fault>:<detail>` (never read as a ran-and-failed exit).
 */
function stepFault(label: string, r: SpawnSyncReturns<string>): string | null {
  return foldInfraVerdict(
    syncGateVerdict(r, label, code => ({ code })),
    {
      conclusive: ({ code }) => {
        if (code === 0) return null
        const tail = `${r.stdout ?? ''}\n${r.stderr ?? ''}`.trim().split('\n').slice(-1)[0] ?? ''
        return `${label}:exit_${code}:${tail}`
      },
      inconclusive: (fault, detail) => `${label}:${fault}:${detail}`,
    },
  )
}

/** Codemod refusals on the merge-base copies of `paths` (restored in `wt`, then `wt` is reset to its HEAD). */
function baseRefusal(wt: string, base: string, paths: readonly string[]): string | null {
  const restore = stepFault('base_checkout', git(wt, ['checkout', base, '--', ...paths]))
  try {
    if (restore) return restore
    const ctx = { graphs: importGraphSession(), checks: gateStaticCheckScripts(wt) }
    for (const p of paths) {
      const why = hatchetRefusal(wt, p, ctx)
      if (why) return why
    }
    return null
  } finally {
    const reset = stepFault('reset', git(wt, ['reset', '--quiet', '--hard', 'HEAD']))
    if (reset) throw new Error(`reset to the ticket head failed: ${reset}`)
  }
}

/** Whether a source text names a `tests` path in any string literal. */
function namesTestsPath(file: string, text: string): boolean {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false)
  let hit = false
  const visit = (n: ts.Node): void => {
    if (hit) return
    if (ts.isStringLiteralLike(n) && TESTS_PATH_RE.test(n.text)) hit = true
    else ts.forEachChild(n, visit)
  }
  visit(sf)
  return hit
}

/**
 * The gate static checks whose inputs include `tests/` or exports tests use: a check that reads the diff (`--base`:
 * every changed path is a test here) or whose closure reaches a `tests/` file or names a `tests` path.
 */
function staticChecksReadingTests(
  root: string,
  specs: readonly StaticCheckSpec[],
  graphs: ImportGraphSession,
): StaticCheckSpec[] {
  const memo = new Map<string, boolean>()
  const reads = (f: string): boolean => {
    let v = memo.get(f)
    if (v === undefined) {
      const abs = join(root, f)
      v =
        f.startsWith('tests/') ||
        (/\.[cm]?[jt]sx?$/.test(f) &&
          existsSync(abs) &&
          namesTestsPath(f, readFileSync(abs, 'utf8')))
      memo.set(f, v)
    }
    return v
  }
  return specs.filter(
    s => s.args.includes('--base') || [...closureOf(root, s.script, graphs)].some(reads),
  )
}

/** Runs the deletion-only lane on ticket checkout `wt` (HEAD = the ticket head) against `mainSha`. */
export function testDeletionVerdict(input: {
  readonly wt: string
  readonly mainSha: string
  readonly env: Env
}): TestDeletionVerdict {
  const { wt, env } = input
  const mb = git(wt, ['merge-base', input.mainSha, 'HEAD'])
  if (mb.status !== 0) return { kind: 'refused', reason: 'merge_base_unresolvable' }
  const base = mb.stdout.trim()
  const shape = deletionShape(wt, base)
  if (shape.kind !== 'cut') return shape
  const refusal = baseRefusal(wt, base, shape.paths)
  if (refusal) return { kind: 'refused', reason: refusal }
  return miniGate(wt, base, shape.paths, shape.modified, env)
}

function miniGate(
  wt: string,
  base: string,
  paths: readonly string[],
  modified: readonly string[],
  env: Env,
): TestDeletionVerdict {
  const deadline = Date.now() + resolveMergeGateHangBudget('remoteGateWallMs', env)
  const gateEnv = { ...env, KOVO_GATE_BASE_REF: base }
  const run = (cmd: string, args: string[], extra: Env = {}, timeout?: number) =>
    spawnSync(cmd, args, {
      cwd: wt,
      env: { ...gateEnv, ...extra },
      encoding: 'utf8',
      maxBuffer: 64 << 20,
      timeout: Math.max(1, Math.min(timeout ?? Infinity, deadline - Date.now())),
    })
  const specs = gateStaticSpecs(wt, base, run)
  if (specs.kind === 'inconclusive')
    return { kind: 'refused', reason: `static_specs:${specs.fault}:${specs.detail}` }
  const checks = staticChecksReadingTests(wt, specs.value, importGraphSession())
  const grep = git(wt, [
    'grep',
    '-l',
    '-F',
    ...paths.flatMap(p => ['-e', basename(p)]),
    '--',
    'tests',
  ])
  // git grep exits 1 on no match: an empty list of namers, not a fault.
  const namers: InfraVerdict<string> = syncGateVerdict(grep, 'grep', code =>
    code === 0 || code === 1 ? grep.stdout : null,
  )
  if (namers.kind === 'inconclusive')
    return { kind: 'refused', reason: `grep:${namers.fault}:${namers.detail}` }
  const suites = [
    ...new Set([...modified, ...namers.value.split('\n').filter(f => TEST_FILE_RE.test(f))]),
  ].sort()
  const scratch = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-test-deletion-'))
  try {
    const steps: [string, () => SpawnSyncReturns<string>][] = [
      [
        'inventory',
        () => run('bash', [RUNNER, '--check-only', '--json', '--quarantine', QUARANTINE]),
      ],
    ]
    if (suites.length > 0) {
      const list = join(scratch, 'suites')
      writeFileSync(list, `${suites.join('\n')}\n`)
      steps.push([
        'suites',
        () =>
          run('bash', [RUNNER, '--suites-only', '--quarantine', QUARANTINE, '--files-from', list]),
      ])
    }
    if (checks.length > 0) {
      const tsv = join(scratch, 'specs.tsv')
      writeFileSync(
        tsv,
        checks.map(s => `${[s.label, 'node', s.script, ...s.args].join('\t')}\n`).join(''),
      )
      steps.push([
        'static',
        () => run(process.execPath, ['scripts/run-static-checks.ts', '--specs', tsv]),
      ])
    }
    for (const [label, step] of steps) {
      const why = stepFault(label, step())
      if (why) return { kind: 'refused', reason: `mini_gate:${why}` }
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
  return {
    kind: 'passed',
    miniGate: ['inventory', ...suites, ...checks.map(specId)],
  }
}
