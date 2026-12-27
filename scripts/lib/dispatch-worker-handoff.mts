/**
 * dispatch-worker handoff and auto-fallback: the `.kovo-handoff.json` record (builder, path, atomic writer) and the
 * single-job OpenCode self-heal of `scripts/dispatch-worker.mjs` (which re-exports the public names).
 *
 * Auto-fallback (`--auto-fallback opencode` / `KOVO_DISPATCH_AUTO_FALLBACK=opencode`, default none): on a GENUINE
 * exit-42 stop of the standard tier (safety_stops / refusal / downgrade / fallback credit, never a persistent transient
 * error) the handoff is written as usual, then opencode (`KOVO_DISPATCH_OPENCODE_BIN`) runs ONCE on the preserved
 * worktree, under the same memory cap, with a neutral handoff note. A verified clean result (implement: new commit +
 * clean tree; review/research: text result, tree untouched) exits 0 `status=clean-fallback fallback=opencode`;
 * anything else exits 42 as before. Per job only.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  accessSync,
  constants as fsConstants,
  mkdirSync,
  renameSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { OUT_OF_REPO_HANDOFF_MODES } from './dispatch-ops-mode.mjs'
import {
  type DispatchOutcome,
  HANDOFF_FILENAME,
  handoffOutcomeFields,
} from './dispatch-outcome.mts'
import {
  AUTO_FALLBACK_ENV,
  AUTO_FALLBACKS,
  type DispatchOptions,
  DispatchUsageError,
  type Env,
  NEXT_TIER,
  READ_ONLY_MODES,
  RESEARCH_HANDOFF_DIRNAME,
  TERTIARY_TIER,
} from './dispatch-worker-options.mts'

/** `git -C <cwd> <args>` -> trimmed stdout, or null on a non-zero exit. */
export type GitOut = (cwd: string, args: string[]) => string | null

/** The default GitOut: a real git child, 5 s limit. */
export function gitOut(cwd: string, args: string[]): string | null {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', timeout: 5000 })
  return r.status === 0 ? r.stdout.trim() : null
}

/** The `.kovo-handoff.json` record. */
export interface HandoffRecord {
  readonly reason: string
  readonly [field: string]: unknown
}

/** Build the `.kovo-handoff.json` record (v2 `stopKind` fields from `outcome` when given). */
export function buildHandoffRecord({
  reason,
  outcome = null,
  detectedModels = [],
  subagentModels = [],
  safetyStops = 0,
  fallbackCredit = null,
  tier,
  worktree,
  mode,
  expectedModel,
  fallback,
  claudeExitCode = null,
  prompt,
  promptFile,
  now = new Date(),
}: {
  reason: string
  outcome?: Readonly<DispatchOutcome> | null
  detectedModels?: readonly string[]
  subagentModels?: readonly string[]
  safetyStops?: number
  fallbackCredit?: unknown
  tier: string
  worktree: string
  mode: string
  expectedModel: string
  fallback: string
  claudeExitCode?: number | null
  prompt?: string | undefined
  promptFile?: string | undefined
  now?: Date
}): HandoffRecord {
  const record: Record<string, unknown> & { reason: string } = {
    ...(outcome ? handoffOutcomeFields(outcome) : {}),
    reason,
    detectedModels: [...detectedModels],
    safetyStops,
    fallbackCredit: fallbackCredit ?? null,
    tier,
    worktree,
    nextTier: NEXT_TIER,
    tertiaryTier: TERTIARY_TIER,
    mode,
    expectedModel,
    fallback,
    claudeExitCode,
    createdAt: now.toISOString(),
  }
  if (subagentModels.length > 0) record.subagentModels = [...subagentModels]
  if (promptFile !== undefined) record.promptFile = resolve(promptFile)
  if (typeof prompt === 'string')
    record.promptSha256 = createHash('sha256').update(prompt).digest('hex')
  return record
}

/**
 * Where a dispatch writes its handoff record. Writer modes: `<worktree>/.kovo-handoff.json`
 * (the escalated tier resumes on that preserved worktree). `research` / `ops`: a unique file OUTSIDE
 * the repo so a read-only dispatch against a main checkout never dirties a tracked tree.
 */
export function resolveHandoffPath({
  mode,
  worktree,
  env = process.env,
  now = Date.now(),
  pid = process.pid,
}: {
  mode: string
  worktree: string
  env?: Env
  now?: number
  pid?: number
}): string {
  if (!OUT_OF_REPO_HANDOFF_MODES.includes(mode)) return join(worktree, HANDOFF_FILENAME)
  const dir =
    env?.KOVO_DISPATCH_RESEARCH_HANDOFF_DIR?.trim() || join(tmpdir(), RESEARCH_HANDOFF_DIRNAME)
  return join(resolve(dir), `${basename(worktree)}-${now}-${pid}${HANDOFF_FILENAME}`)
}

/** Atomically write the handoff record (default `<worktree>/.kovo-handoff.json`); never touches other files. */
export function writeHandoff(
  worktree: string,
  record: Readonly<Record<string, unknown>>,
  target: string = join(worktree, HANDOFF_FILENAME),
): string {
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 })
  const tmp = `${target}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(record, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
  renameSync(tmp, target)
  return target
}

/** `--auto-fallback` wins over `$KOVO_DISPATCH_AUTO_FALLBACK`; default `none`. Invalid env fails fast (usage error). */
export function resolveAutoFallback(
  opts: { readonly autoFallback?: string | undefined } | undefined,
  env: Env = process.env,
): string {
  if (opts?.autoFallback !== undefined) return opts.autoFallback
  const raw = env?.[AUTO_FALLBACK_ENV]?.trim()
  if (!raw) return 'none'
  if (!AUTO_FALLBACKS.includes(raw)) {
    throw new DispatchUsageError(
      `invalid ${AUTO_FALLBACK_ENV} "${raw}" (expected one of: ${AUTO_FALLBACKS.join(', ')})`,
    )
  }
  return raw
}

/**
 * Why auto-fallback does / does not apply to this dispatch (pure). It only ever covers the
 * standard Opus tier with the plain exit-42 handoff ladder: security-adjacent never runs claude,
 * and `--fallback opencode` already runs opencode unconditionally.
 */
export function autoFallbackApplicability(
  opts: Pick<DispatchOptions, 'autoFallback' | 'tier' | 'fallback'>,
): { mode: string; applies: boolean; why: string } {
  const mode = opts.autoFallback ?? 'none'
  if (mode === 'none') return { mode, applies: false, why: 'disabled' }
  if (opts.tier !== 'standard')
    return { mode, applies: false, why: `not-applicable:tier=${opts.tier}` }
  if (opts.fallback !== 'handoff')
    return { mode, applies: false, why: `superseded:--fallback ${opts.fallback}` }
  return { mode, applies: true, why: 'genuine-exit-42-stop-only' }
}

/** Resolve `bin` to an executable path (explicit path, or a `$PATH` lookup); null when unavailable. */
export function resolveExecutable(bin: unknown, env: Env = process.env): string | null {
  if (typeof bin !== 'string' || !bin) return null
  const isExec = (p: string): boolean => {
    try {
      accessSync(p, fsConstants.X_OK)
      return statSync(p).isFile()
    } catch {
      return false
    }
  }
  if (bin.includes('/')) return isExec(resolve(bin)) ? resolve(bin) : null
  for (const dir of String(env?.PATH ?? '').split(':')) {
    if (dir && isExec(join(dir, bin))) return join(dir, bin)
  }
  return null
}

/** Neutral systems-engineering handoff note prepended to the original prompt (no raw reason text, no secrets). */
export function buildAutoFallbackPrompt(
  prompt: string,
  { mode = 'implement', stopClass = 'safety-stop' }: { mode?: string; stopClass?: string } = {},
): string {
  const writer = !READ_ONLY_MODES.includes(mode)
  const note = [
    'HANDOFF NOTE (dispatch-worker auto-fallback, single job):',
    `- The previous worker session on this same worktree stopped before finishing (stop class: ${stopClass}).`,
    writer
      ? '- The worktree is preserved as-is. Inspect `git status` and `git log` first, keep any ' +
        'useful work, and finish the task below within the same file lease.'
      : '- Complete the read-only task below and report findings as text only.',
    writer
      ? `- Finish by committing on the current branch (do not push, do not touch main). Leave no ` +
        `uncommitted changes and never commit ${HANDOFF_FILENAME}.`
      : '- Do not modify, stage, or commit anything.',
    '',
    '--- original task ---',
    '',
  ].join('\n')
  return `${note}\n${prompt}`
}

/** `git status --porcelain` lines minus the coordination-only handoff record (null when not a git tree). */
export function gitDirtyLines(worktree: string, git: GitOut = gitOut): string[] | null {
  const out = git(worktree, ['status', '--porcelain', '--untracked-files=all'])
  if (out === null) return null
  return out.split('\n').filter(l => l && !l.endsWith(` ${HANDOFF_FILENAME}`))
}

/**
 * Fail-closed acceptance of an auto-fallback run that exited 0 (pure over the `git` seam).
 * implement: HEAD advanced past `beforeHead`, tree clean, handoff record never committed.
 * review/research: HEAD + dirty set unchanged and a non-empty text result.
 */
export function verifyAutoFallbackOutcome({
  mode,
  worktree,
  beforeHead,
  beforeDirty,
  resultText,
  git = gitOut,
}: {
  mode: string
  worktree: string
  beforeHead: string | null
  beforeDirty: readonly string[] | null
  resultText: string | null | undefined
  git?: GitOut
}): { ok: boolean; why: string; head: string | null } {
  const head = git(worktree, ['rev-parse', 'HEAD'])
  const dirty = gitDirtyLines(worktree, git)
  if (READ_ONLY_MODES.includes(mode)) {
    if (head !== beforeHead) return { ok: false, why: 'read-only-head-moved', head }
    if (JSON.stringify(dirty) !== JSON.stringify(beforeDirty))
      return { ok: false, why: 'read-only-tree-mutated', head }
    if (!String(resultText ?? '').trim()) return { ok: false, why: 'empty-result', head }
    return { ok: true, why: 'clean-result', head }
  }
  if (!head || dirty === null) return { ok: false, why: 'not-a-git-worktree', head }
  if (head === beforeHead) return { ok: false, why: 'no-new-commit', head }
  if (dirty.length > 0) return { ok: false, why: `dirty-tree:${dirty.length}`, head }
  if (beforeHead) {
    const names = git(worktree, ['diff', '--name-only', beforeHead, head])
    if (names === null) return { ok: false, why: 'diff-unavailable', head }
    if (names.split('\n').some(n => basename(n) === HANDOFF_FILENAME))
      return { ok: false, why: 'handoff-record-committed', head }
  }
  return { ok: true, why: 'clean-commit', head }
}
