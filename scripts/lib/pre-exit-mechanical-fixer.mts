/**
 * Pre-exit mechanical fixer (VEL-NEXT-MULTIPLIERS a): deterministic, LLM-free repairs of an implement worktree that
 * dispatch-worker / dispatch-codex run right after the worker's commit and before teardown / pull-back.
 *
 *   1. Ticket-prefixed test names: a test file the branch's own commits ADDED in `base..HEAD` (not one a merge of main
 *      brought along) whose basename carries a sprint-ticket prefix
 *      (`ticketPrefixOf`: `<1-4 letters><digits>[letter]-`, e.g. `v8-`; `kernel-<ticket>-` too; the in-flight
 *      `ACTIVE_WAVE_TICKET_PREFIXES` waves are kept) is `git mv`-renamed to the prefix-free name and folded into HEAD
 *      when that is safe (target free, no other tracked file references the old name, HEAD amendable); otherwise the
 *      exact rename is reported.
 *      A file the job brief's `## Deliverable Check` pins (a `must_exist` file / anchor, or an `exit_commands` argv
 *      argument) is never moved and yields no action: the brief lives outside the repo, so `git grep` cannot see that
 *      reference, and a rename request would make the host deliverable gate fail.
 *   2. Summaries of the worktree's own `check-unwired.ts --json` and `check-contract-change.ts --json` (exact unwired
 *      export keys / missing `Contract-change:` IDs) plus a focused micro-repair brief for the caller.
 *
 * Amends only ever touch an unpublished HEAD: the tree is clean, HEAD is not reachable from `base`, and no
 * `refs/remotes/*` contains it. Every skipped repair is reported with its exact reason (never silently dropped).
 */
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { basename, join, posix } from 'node:path'
import { parseDeliverableCheck } from './cutover-manifest-check.mts'
import { childVerdict, closeExit, type ChildExit } from './merge-infra-verdict.mts'

export const PRE_EXIT_MECH_FIX_TAG = 'PRE_EXIT_MECH_FIX'

export type PreExitCheckName = 'test-rename' | 'check-unwired' | 'check-contract-change'

export type PreExitMechAction =
  | { kind: 'test_renamed'; from: string; to: string; toSha: string }
  | { kind: 'test_rename_needed'; from: string; to: string; reason: string }
  | { kind: 'unwired_exports'; keys: string[]; detail: string }
  | { kind: 'contract_change_missing'; ids: string[]; detail: string }
  | { kind: 'check_failed'; check: PreExitCheckName; detail: string }

export interface PreExitMechanicalResult {
  base: string
  headBefore: string
  headAfter: string
  actions: PreExitMechAction[]
  /** Focused brief for ONE in-worktree micro-repair turn, or null when nothing needs an LLM. */
  repairBrief: string | null
  durationMs: number
}

/** Git env that would retarget `git -C <worktree>` at another repository. */
const GIT_LOCATION_ENV = [
  'GIT_DIR',
  'GIT_WORK_TREE',
  'GIT_INDEX_FILE',
  'GIT_COMMON_DIR',
  'GIT_PREFIX',
]
const SPAWN_MAX_BUFFER_BYTES = 64 << 20
const DETAIL_TAIL_LINES = 12
const TEST_FILE_RE = /^tests\/[^/]+\.test\.m?ts$/
const KERNEL_TEST_PREFIX = 'kernel-'
const TICKET_PREFIX_RE = /^([a-z]{1,4}\d+[a-z]?)-/
/** `<letters><digits>` stems that are vocabulary, not tickets. */
const NON_TICKET_PREFIXES: ReadonlySet<string> = new Set(['e2e'])
/** In-flight wave prefixes whose suites still land under the prefix until their consolidation wave renames them. */
const ACTIVE_WAVE_TICKET_PREFIXES: readonly string[] = ['t2', 'v10', 'v11']

/** Sprint-ticket prefix of a test file basename (`tests/v8-foo.test.ts` -> `v8`), or null. */
function ticketPrefixOf(file: string): string | null {
  const m = TICKET_PREFIX_RE.exec(basename(file))
  return m && !NON_TICKET_PREFIXES.has(m[1]!) ? m[1]! : null
}

type Run = {
  code: number | null
  signal: string | null
  stdout: string
  stderr: string
  error: string | null
}

function run(cmd: string, args: string[], cwd: string): Run {
  const env = { ...process.env }
  for (const k of GIT_LOCATION_ENV) delete env[k]
  const r = spawnSync(cmd, args, { cwd, env, encoding: 'utf8', maxBuffer: SPAWN_MAX_BUFFER_BYTES })
  return {
    code: r.status,
    signal: r.signal,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? '',
    error: r.error ? r.error.message : null,
  }
}

const git = (wt: string, args: string[]): Run =>
  run('git', ['-C', wt, '-c', 'gc.auto=0', ...args], wt)
const runExit = (r: Run): ChildExit =>
  r.error !== null ? { kind: 'spawn_error', message: r.error } : closeExit(r.code, r.signal, '')
const tail = (r: Run): string =>
  [r.error, r.stderr.trim(), r.stdout.trim()]
    .filter(Boolean)
    .join('\n')
    .split('\n')
    .slice(-DETAIL_TAIL_LINES)
    .join('\n')

function gitOk(wt: string, args: string[]): string {
  const r = git(wt, args)
  if (r.code !== 0) throw new Error(`git ${args.join(' ')} failed (exit ${r.code}): ${tail(r)}`)
  return r.stdout.trim()
}

const headSha = (wt: string): string => gitOk(wt, ['rev-parse', '--verify', 'HEAD^{commit}'])

/** Files in HEAD that the branch's own commits since `base` added. One that came in with a merge (of main) is not its own. */
function addedFiles(wt: string, base: string, pathspec: string): string[] {
  const added = (args: readonly string[]) =>
    gitOk(wt, [
      ...args,
      '--name-only',
      '--no-renames',
      '--diff-filter=A',
      `${base}..HEAD`,
      '--',
      pathspec,
    ])
      .split('\n')
      .filter(Boolean)
  const own = new Set(added(['log', '--first-parent', '--no-merges', '--format=']))
  return added(['diff']).filter(f => own.has(f))
}

/** Why HEAD may not be amended (dirty tree, HEAD already in base, or published to a remote), or null. */
function amendBlocker(wt: string, base: string): string | null {
  const status = git(wt, ['status', '--porcelain', '--untracked-files=no'])
  if (status.code !== 0) return `git status failed: ${tail(status)}`
  if (status.stdout.trim()) return 'worktree has uncommitted tracked changes'
  const inBase = git(wt, ['merge-base', '--is-ancestor', 'HEAD', base])
  if (inBase.code === 0) return `HEAD is already reachable from base ${base.slice(0, 12)}`
  if (inBase.code !== 1) return `git merge-base failed: ${tail(inBase)}`
  const remotes = git(wt, [
    'for-each-ref',
    '--contains',
    'HEAD',
    '--format=%(refname)',
    'refs/remotes',
  ])
  if (remotes.code !== 0) return `git for-each-ref failed: ${tail(remotes)}`
  const published = remotes.stdout.trim().split('\n').filter(Boolean)
  return published.length ? `HEAD is published (${published.join(', ')})` : null
}

function amendHead(wt: string): Run {
  return git(wt, [
    '-c',
    'core.hooksPath=/dev/null',
    'commit',
    '--amend',
    '--no-edit',
    '--no-verify',
    '--quiet',
  ])
}

/** Prefix-free name for a ticket-prefixed test file (`tests/c65-foo.test.ts` -> `tests/foo.test.ts`), or null. */
function ticketTestRename(file: string): string | null {
  const name = basename(file)
  const kernel = name.startsWith(KERNEL_TEST_PREFIX) ? KERNEL_TEST_PREFIX : ''
  const rest = name.slice(kernel.length)
  const prefix = ticketPrefixOf(rest)
  if (!prefix || (ACTIVE_WAVE_TICKET_PREFIXES as readonly string[]).includes(prefix)) return null
  return posix.join(posix.dirname(file), `${kernel}${rest.slice(prefix.length + 1)}`)
}

/**
 * Repo-relative paths a brief's `## Deliverable Check` pins (parsed by check-cutover-manifest's own parser):
 * `must_exist` rule files and every `exit_commands` argv argument resolved against the rule's `cwd`. An absent or
 * invalid manifest pins nothing (the host deliverable gate reports the invalid one).
 */
export function deliverablePinnedPaths(brief: string): ReadonlySet<string> {
  const parsed = parseDeliverableCheck(brief)
  if (parsed.kind !== 'present') return new Set()
  const pinned = new Set<string>()
  for (const rule of parsed.manifest.must_exist)
    pinned.add(rule.kind === 'file' ? rule.path : rule.file)
  for (const rule of parsed.manifest.exit_commands) {
    for (const arg of rule.cmd) pinned.add(posix.normalize(posix.join(rule.cwd, arg)))
  }
  return pinned
}

function renameTicketTests(
  wt: string,
  base: string,
  pinned: ReadonlySet<string>,
): PreExitMechAction[] {
  const actions: PreExitMechAction[] = []
  for (const from of addedFiles(wt, base, 'tests/').filter(f => TEST_FILE_RE.test(f))) {
    // A Deliverable-Check-pinned test keeps its name: no action, so no repair line can ask for a rename the
    // host deliverable gate would then fail as DELIVERABLE_MISSING.
    if (pinned.has(from)) continue
    const to = ticketTestRename(from)
    if (!to) continue
    const needed = (reason: string) =>
      actions.push({ kind: 'test_rename_needed', from, to, reason })
    if (ticketPrefixOf(basename(to))) {
      needed(
        `renamed basename ${basename(to)} still carries a ticket prefix; pick a contract/domain name`,
      )
      continue
    }
    if (existsSync(join(wt, to))) {
      needed(`${to} already exists; pick another contract/domain name`)
      continue
    }
    const stem = basename(from).replace(/\.m?ts$/, '')
    const refs = git(wt, ['grep', '-l', '-F', '-e', stem, '--', '.', `:(exclude)${from}`])
    // git grep: 0 = matches, 1 = no matches; anything else (error, signal, spawn) names no verdict.
    const grep = childVerdict(runExit(refs), `git grep ${stem}`, code =>
      code === 0 ? refs.stdout.trim().split('\n') : code === 1 ? [] : null,
    )
    if (grep.kind === 'inconclusive') {
      actions.push({
        kind: 'check_failed',
        check: 'test-rename',
        detail: `${grep.detail} (${grep.fault}): ${tail(refs)}`,
      })
      continue
    }
    if (grep.value.length) {
      needed(`referenced by ${grep.value.join(', ')}; update those references with the rename`)
      continue
    }
    const blocked = amendBlocker(wt, base)
    if (blocked) {
      needed(blocked)
      continue
    }
    const mv = git(wt, ['mv', from, to])
    if (mv.code !== 0) {
      needed(`git mv failed: ${tail(mv)}`)
      continue
    }
    const amended = amendHead(wt)
    if (amended.code !== 0) {
      const back = git(wt, ['mv', to, from])
      needed(
        `amend failed: ${tail(amended)}${back.code === 0 ? '' : ` (restore failed: ${tail(back)})`}`,
      )
      continue
    }
    actions.push({ kind: 'test_renamed', from, to, toSha: headSha(wt) })
  }
  return actions
}

type JsonCheck<T> = { ok: true; json: T } | { ok: false; action: PreExitMechAction }

/** Run one of the worktree's own check scripts with `--json` (its exit code is the verdict the JSON carries). */
function runJsonCheck<T>(
  wt: string,
  check: PreExitCheckName,
  script: string,
  args: string[],
): JsonCheck<T> {
  const failed = (detail: string): JsonCheck<T> => ({
    ok: false,
    action: { kind: 'check_failed', check, detail },
  })
  if (!existsSync(join(wt, script))) return failed(`${script} missing in worktree`)
  const r = run(process.execPath, [script, '--json', '--root', wt, ...args], wt)
  try {
    return { ok: true, json: JSON.parse(r.stdout) as T }
  } catch (err) {
    return failed(
      `exit ${r.code}, unparseable --json output (${(err as Error).message}): ${tail(r)}`,
    )
  }
}

type UnwiredJson = {
  ok?: boolean
  newUnwiredExports?: Array<{ key: string }>
  newCycles?: string[]
}

function unwiredSummary(wt: string): PreExitMechAction | null {
  const out = runJsonCheck<UnwiredJson>(wt, 'check-unwired', 'scripts/check-unwired.ts', [])
  if (!out.ok) return out.action
  if (out.json.ok === true) return null
  const keys = (out.json.newUnwiredExports ?? []).map(f => f.key)
  const cycles = out.json.newCycles ?? []
  const detail = cycles.length
    ? `new import cycles: ${cycles.join(' | ')}`
    : keys.length
      ? ''
      : 'non-export failure'
  return { kind: 'unwired_exports', keys, detail }
}

type ContractJson = {
  ok?: boolean
  error?: string
  committed?: { ok?: boolean; missingTrailerIds?: string[]; parity?: { reason?: string | null } }
}

function contractChangeSummary(wt: string, base: string): PreExitMechAction | null {
  const out = runJsonCheck<ContractJson>(
    wt,
    'check-contract-change',
    'scripts/check-contract-change.ts',
    ['--base', base],
  )
  if (!out.ok) return out.action
  if (out.json.ok === true) return null
  const committed = out.json.committed
  if (!committed)
    return {
      kind: 'check_failed',
      check: 'check-contract-change',
      detail: out.json.error ?? 'no committed result',
    }
  if (committed.ok !== false) return null // only the advisory uncommitted half failed
  return {
    kind: 'contract_change_missing',
    ids: committed.missingTrailerIds ?? [],
    detail: committed.parity?.reason ?? '',
  }
}

function assertNever(x: never): never {
  throw new Error(`unhandled pre-exit action ${JSON.stringify(x)}`)
}

/** One brief line per action that needs an LLM edit; null when the mechanical pass left nothing. */
function repairLine(a: PreExitMechAction): string | null {
  switch (a.kind) {
    case 'test_renamed':
      return null
    case 'test_rename_needed':
      return `- Rename ${a.from} -> ${a.to} (${a.reason}).`
    case 'unwired_exports':
      return `- check-unwired fails: ${a.keys.length ? `wire or un-export ${a.keys.join(', ')}` : a.detail}.`
    case 'contract_change_missing':
      return `- check-contract-change fails: ${a.ids.length ? `add \`Contract-change: <ID>\` trailers for ${a.ids.join(', ')}` : a.detail}.`
    case 'check_failed':
      return null // infra / tooling: not something a repair turn can fix
    default:
      return assertNever(a)
  }
}

/** Run every mechanical pre-exit fix + summary over `base..HEAD` in `worktree` (sync, `<5s` on a warm checkout). */
export function runPreExitMechanicalFixer({
  worktree,
  base,
  pinned,
}: {
  worktree: string
  base: string
  /** Paths the brief's `## Deliverable Check` pins (`deliverablePinnedPaths`): never renamed. */
  pinned: ReadonlySet<string>
}): PreExitMechanicalResult {
  const t0 = Date.now()
  const headBefore = headSha(worktree)
  const actions: PreExitMechAction[] = [...renameTicketTests(worktree, base, pinned)]
  for (const step of [
    () => unwiredSummary(worktree),
    () => contractChangeSummary(worktree, base),
  ]) {
    const a = step()
    if (a) actions.push(a)
  }
  const brief = actions.map(repairLine).filter((l): l is string => l !== null)
  return {
    base,
    headBefore,
    headAfter: headSha(worktree),
    actions,
    repairBrief: brief.length
      ? ['Pre-exit micro-repair (one focused turn, then commit and exit):', ...brief].join('\n')
      : null,
    durationMs: Date.now() - t0,
  }
}

function actionFields(a: PreExitMechAction): string {
  switch (a.kind) {
    case 'test_renamed':
      return `from=${a.from} to=${a.to} head=${a.toSha.slice(0, 12)}`
    case 'test_rename_needed':
      return `from=${a.from} to=${a.to} reason=${JSON.stringify(a.reason)}`
    case 'unwired_exports':
      return `count=${a.keys.length} keys=${a.keys.join(',') || '-'}${a.detail ? ` detail=${JSON.stringify(a.detail)}` : ''}`
    case 'contract_change_missing':
      return `ids=${a.ids.join(',') || '-'}${a.detail ? ` detail=${JSON.stringify(a.detail)}` : ''}`
    case 'check_failed':
      return `check=${a.check} detail=${JSON.stringify(a.detail)}`
    default:
      return assertNever(a)
  }
}

/** `PRE_EXIT_MECH_FIX action=<kind> ...` telemetry lines (+ the indented micro-repair brief when one is needed). */
export function formatPreExitMechanicalFix(r: PreExitMechanicalResult): string[] {
  const span = `base=${r.base.slice(0, 12)} head=${r.headAfter.slice(0, 12)} dur=${r.durationMs}ms`
  if (r.actions.length === 0) return [`${PRE_EXIT_MECH_FIX_TAG} action=none ${span}`]
  const lines = r.actions.map(a => `${PRE_EXIT_MECH_FIX_TAG} action=${a.kind} ${actionFields(a)}`)
  lines.push(`${PRE_EXIT_MECH_FIX_TAG} action=summary actions=${r.actions.length} ${span}`)
  if (r.repairBrief) {
    lines.push(
      `${PRE_EXIT_MECH_FIX_TAG} action=repair_brief`,
      ...r.repairBrief.split('\n').map(l => `  ${l}`),
    )
  }
  return lines
}

/** Run the fixer and format its telemetry; a fixer fault becomes one `action=error` line, never a crash of the caller. */
export function preExitMechanicalLines(
  worktree: string,
  base: string,
  pinned: ReadonlySet<string>,
): string[] {
  try {
    return formatPreExitMechanicalFix(runPreExitMechanicalFixer({ worktree, base, pinned }))
  } catch (err) {
    return [
      `${PRE_EXIT_MECH_FIX_TAG} action=error detail=${JSON.stringify(err instanceof Error ? err.message : String(err))}`,
    ]
  }
}
