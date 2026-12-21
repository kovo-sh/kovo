#!/usr/bin/env node
/**
 * Train-owned generated JSONs: the composed batch tip's final normalization (merge-batch.mjs `buildTip`, after every
 * branch merged). A branch is never rejected for editing a train-owned generated file; the train rebuilds it.
 *
 * Every GENERATED_JSON_REGISTRY row whose `resolution.baseReset` is not `none` and that the batch selects (`git diff
 * base tip`: the row's own file, or for a `derived` row any of its registry `inputs` through
 * merge-train-manifest-conflict.mts `regenTriggeredBy`, so a moved source or a deleted / renamed test rebuilds a row
 * the branch never edited) is reset to the base copy in a detached worktree of the tip (`withDetachedWorktree`), then:
 *   - `derived`: a regen row runs its generator on the merged tree (`runGeneratedJsonRegen`: the post-job offload
 *     routing, never inline). The fast-test timing seed is never a train-owned row here (`baseReset: 'none'`): a batch
 *     that adds, deletes or renames a test leaves it untouched (its measured refresh is its one writer).
 *   - `shrink-only-ratchet`: the batch's own sanctioned adds (array records carrying a non-empty `owner` + `ticket`
 *     and a current `YYYY-MM-DD` `expires`: check-unwired's `--allow-add-with-ticket` contract, plus every scalar
 *     member equal to such a record's `key`) are carried onto the base copy, then the row's generator prunes it.
 *     A new `ticketedAdditions` record also needs an `Allow-unwired-ticket: <ticket>` trailer in base..tip
 *     (unwired-ticket-gate.mts); without one it is never carried, so the merged-tree check fails on the branch.
 *     When the host fence (ratchet-regen-fence.mts `fenceRatchetRegen`) sees a new key or
 *     raised count (e.g. base-grandfathered entries the generator re-emits), the regen's shrink-only subset is kept if
 *     it adds nothing over base and the row's own check passes on it, so the batch's prunes still land.
 *     `growth_refused` (the ratchet's own fence: the generator ran and exited RATCHET_REFUSAL_EXIT, or the host fence
 *     found no admissible subset, or the subset's check failed) keeps the reset copy, so the merged-tree gate's own check
 *     fails on the real regression and the eject / bisect path attributes it to the branch
 *     (`GENERATED_RESET_RATCHET_REFUSED` on stderr). Any other generator failure is an `infra_fault`, never blame.
 *
 * Selection runs on each row's train scope (merge-train-regen-scope.mts): the kernel manifest only when the batch
 * touches the kernel trees, its generator, the move ledger, or a file the base manifest lists, never on any other
 * `src/server/**` edit. Every changed file is folded into the tip (merge-train-inline-timings.mts `foldBlobsIntoTip`): a `train`
 * merge-commit tip is re-issued carrying them all (never a separate `chore(merge-train): regen generated JSONs`
 * commit); only a `branch` tip (fast-forward, CLI) gets that ONE commit on top; rows that rebuild unchanged cost
 * nothing, and no new commit when the result equals the composed tip. A regen offload refused for capacity
 * (`pick: pool_saturated`) waits for placement (post-job-capacity-wait.mts) before it can fault. Fail closed as an
 * `infra_fault` (`GeneratedTip`): a git / worktree
 * failure, an unplaced offload, a generator that never exited by itself (spawn error, signal, timeout) or exited with
 * any other status, unreadable generator output, or a file tracked on only one side. The tip stays unnormalized,
 * `GENERATED_RESET_FAILED path=… reason=…` goes to the `--status` dispatch-rejection ledger (and stderr), and
 * merge-batch settles the group as a retriable infra fault (merge-infra-verdict `infraFaults`), never a branch reject.
 *
 * CLI: node scripts/lib/merge-train-generated-reset.mts --repo <repo> --base <sha> --tip <sha> [--branch <name>]...
 *   (the tip is treated as a `branch` tip: never re-issued) prints the (possibly new) tip sha; exit 0, or the fault table's `setup` exit (INFRA_FAULT_EXIT, tip printed
 *   unchanged) on an infra fault.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { appendDispatchRejection } from './dispatch-rejection-ledger.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import { blobAt, gitOut } from './merge-infra-git.mts'
import {
  exitStatus,
  faultOutcome,
  foldInfraVerdict,
  gateVerdict,
  outcomeExitCode,
  verdictExitsReading,
} from './merge-infra-verdict.mts'
import {
  type GeneratedJsonRegen,
  generatedJsonRegenCommands,
  regenTriggeredBy,
  type RowToolOutcome,
  runGeneratedJsonCheck,
  runGeneratedJsonRegen,
  trackedRegenRows,
  withDetachedWorktree,
} from './merge-train-manifest-conflict.mts'
import { foldBlobsIntoTip, type TipOwner } from './merge-train-inline-timings.mts'
import {
  GENERATED_JSON_REGISTRY,
  KERNEL_MANIFEST_PATH,
  type RegistryRow,
} from './merge-train-regen-registry.mts'
import { trainTriggerRows } from './merge-train-regen-scope.mts'
import {
  allowedUnwiredTickets,
  TICKETED_ADDITIONS_FIELD,
  ticketAuthorized,
} from './unwired-ticket-gate.mts'
import {
  type FencedRatchetRegen,
  fenceRatchetRegen,
  ratchetCopyDefect,
  recordRatchetGrowth,
} from './ratchet-regen-fence.mts'

type Env = Record<string, string | undefined>
export const GENERATED_RESET_SUBJECT = 'chore(merge-train): regen generated JSONs'
export const GENERATED_RESET_FAILED_TAG = 'GENERATED_RESET_FAILED'

/**
 * The shrink-only generators' growth-refusal exit (check-unwired / check-bl-heuristic-ratchet `--write-baseline`: 1 =
 * ran to completion and refused to raise the baseline). Every other non-zero status is not the fence's verdict.
 */
const RATCHET_REFUSAL_EXIT = 1

/**
 * One row's reset in the worktree: rebuilt; `growth_refused` (the ratchet's own fence: reset copy kept, the branch's
 * regression); or `infra_fault` (the generator never produced a verdict: fail closed, never the branch's growth).
 */
type RowReset =
  | { readonly kind: 'rebuilt' }
  | { readonly kind: 'growth_refused'; readonly reason: string }
  | { readonly kind: 'infra_fault'; readonly reason: string }

/** normalizeGeneratedTip's result: the (possibly new) tip, or an infra fault with the composed tip unnormalized. */
export type GeneratedTip =
  | { readonly kind: 'normalized'; readonly tip: string }
  | { readonly kind: 'infra_fault'; readonly tip: string; readonly line: string }

type Ctx = {
  readonly repo: string
  readonly base: string
  readonly tip: string
  readonly branches: readonly string[]
  readonly env: Env
  readonly tipOwner: TipOwner
}

const say = (line: string) => void process.stderr.write(`${line}\n`)

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/

/** check-unwired's `--allow-add-with-ticket` metadata contract: owner + ticket + an unexpired YYYY-MM-DD `expires`. */
function sanctioned(el: unknown, today: string): el is Record<string, unknown> & { key: string } {
  return (
    isRecord(el) &&
    nonEmpty(el.key) &&
    nonEmpty(el.owner) &&
    nonEmpty(el.ticket) &&
    typeof el.expires === 'string' &&
    ISO_DATE.test(el.expires) &&
    el.expires >= today
  )
}

/**
 * A carried array in the ratchet generator's own order (check-unwired `--write-baseline`): records by `key`
 * (`localeCompare`), scalars by code unit. The carried copy is then byte-stable whatever order the batch's branches
 * appended in, and a `growth_refused` row (the carried copy kept as is) never churns from an unsorted append.
 */
function sortedLikeGenerator(els: readonly unknown[]): unknown[] {
  const keyOf = (el: unknown) => (isRecord(el) && typeof el.key === 'string' ? el.key : null)
  if (els.every(el => keyOf(el) !== null))
    return [...els].sort((a, b) => keyOf(a)!.localeCompare(keyOf(b)!))
  if (els.every(el => typeof el === 'string')) return [...(els as string[])].sort()
  return [...els]
}

/**
 * `baseText` plus the batch's sanctioned adds from `tipText` (see the module doc): per top-level array, tip records
 * absent from base by `key`, then tip scalar members equal to a carried key and absent from base. A new
 * `ticketedAdditions` record is carried only when an `Allow-unwired-ticket` trailer in base..tip names its ticket
 * (`allowed()`, read lazily; unwired-ticket-gate.mts): the list is shrink-only otherwise. Throws on non-JSON.
 */
function carryTicketedAdds(
  baseText: string,
  tipText: string,
  today: string,
  allowed: () => ReadonlySet<string>,
): string {
  const base: unknown = JSON.parse(baseText)
  const tip: unknown = JSON.parse(tipText)
  if (!isRecord(base) || !isRecord(tip)) return baseText
  const out: Record<string, unknown> = { ...base }
  const carried = new Set<string>()
  const arrays = Object.entries(tip).filter((e): e is [string, unknown[]] => Array.isArray(e[1]))
  for (const [field, els] of arrays) {
    const had = Array.isArray(base[field]) ? (base[field] as unknown[]) : []
    const keys = new Set(had.filter(isRecord).map(e => e.key))
    const fresh = els.filter(el => sanctioned(el, today) && !keys.has(el.key))
    const refused =
      field === TICKETED_ADDITIONS_FIELD && fresh.length
        ? fresh.filter(el => !ticketAuthorized(el as { ticket?: unknown }, allowed()))
        : []
    for (const el of refused)
      say(
        `GENERATED_RESET_TICKET_REFUSED field=${field} key=${(el as { key: string }).key} ` +
          `ticket=${String((el as { ticket?: unknown }).ticket)} (no Allow-unwired-ticket trailer in base..tip)`,
      )
    const adds = fresh.filter(el => !refused.includes(el))
    for (const el of adds) carried.add((el as { key: string }).key)
    if (adds.length) out[field] = sortedLikeGenerator([...had, ...adds])
  }
  for (const [field, els] of arrays) {
    const had = Array.isArray(out[field]) ? (out[field] as unknown[]) : []
    const adds = els.filter(el => typeof el === 'string' && carried.has(el) && !had.includes(el))
    if (adds.length) out[field] = sortedLikeGenerator([...had, ...adds])
  }
  return carried.size ? `${JSON.stringify(out, null, 2)}\n` : baseText
}

/** The row's regen spec (env overrides applied): its generator and its own check. */
function spec(row: RegistryRow, env: Env): GeneratedJsonRegen {
  const s = generatedJsonRegenCommands(env).find(r => r.path === row.path)
  if (s === undefined) throw new Error(`${row.path}: registry row has no generator`)
  return s
}

/** Run the row's generator (env override applied) on `wt` through the post-job offload routing. */
function regen(row: RegistryRow, wt: string, env: Env) {
  return runGeneratedJsonRegen(spec(row, env), wt, env, say)
}

/**
 * The host fence on a `passed` shrink-only regen (ratchet-regen-fence.mts `fenceRatchetRegen`): growth keeps the shrink-only subset when it adds nothing over `baseText` and the row's
 * own check passes on `wt` (the batch's prunes land, base-grandfathered entries the generator re-emits stay out);
 * else `refused` keeps `pre`. A check that never produced a verdict (unplaced, spawn error, timeout, kill, or a
 * gateVerdict fault status: 75 = no attested remote rc, 126 / 127 = not run) is an `infra_fault`, never the branch's growth.
 */
function fenceReset(
  c: Ctx,
  wt: string,
  row: RegistryRow,
  pre: string,
  baseText: string,
  refused: (reason: string) => RowReset,
): RowReset {
  const file = join(wt, row.path)
  let v: FencedRatchetRegen<Exclude<RowToolOutcome, { readonly kind: 'passed' }>>
  try {
    v = fenceRatchetRegen(file, pre, baseText, () =>
      runGeneratedJsonCheck(spec(row, c.env), wt, c.env, say),
    )
  } catch (err) {
    return {
      kind: 'infra_fault',
      reason: `unreadable generator output: ${(err as Error)?.message ?? err}`,
    }
  }
  switch (v.kind) {
    case 'shrink-only':
      return { kind: 'rebuilt' }
    case 'shrink-subset': {
      const fenced = v.growth.join('; ').replace(/\s+/g, ' ').replaceAll('"', "'")
      say(`GENERATED_RESET_SHRINK_SUBSET path=${row.path} fenced="${fenced}"`)
      return { kind: 'rebuilt' }
    }
    case 'growth':
      break
    default: {
      const never: never = v
      return { kind: 'infra_fault', reason: `unknown fence verdict ${JSON.stringify(never)}` }
    }
  }
  const rec = {
    where: 'merge-train',
    branch: c.branches.join(','),
    file: row.path,
    growth: v.growth,
  } as const
  const check = v.subsetCheck
  if (check === null) return refused(recordRatchetGrowth(c.env, rec, say))
  if (check.kind === 'unplaced')
    return { kind: 'infra_fault', reason: `subset check: ${check.detail}` }
  // The ONE shell-status verdict map (gateVerdict): 75 / 126 / 127 (e.g. a remote run with no attested rc) name no verdict.
  return foldInfraVerdict(
    gateVerdict(
      exitStatus(check.exit),
      `${row.path} check`,
      verdictExitsReading([RATCHET_REFUSAL_EXIT], () => check.detail),
    ),
    {
      conclusive: detail =>
        refused(
          `${recordRatchetGrowth(c.env, rec, say)} (shrink-only subset check failed: ${detail})`,
        ),
      inconclusive: (fault, detail) => ({
        kind: 'infra_fault',
        reason: `${fault}: ${detail}: ${check.detail}`,
      }),
    },
  )
}

/** Reset one row in `wt` to `baseText` and rebuild it (see the module doc). */
function resetRow(
  c: Ctx,
  wt: string,
  row: RegistryRow,
  baseText: string,
  tipText: string,
): RowReset {
  const file = join(wt, row.path)
  const res = row.resolution
  switch (res.baseReset) {
    case 'none':
      return { kind: 'rebuilt' }
    case 'derived': {
      writeFileSync(file, baseText)
      const out = regen(row, wt, c.env)
      return out.kind === 'passed'
        ? { kind: 'rebuilt' }
        : { kind: 'infra_fault', reason: out.detail }
    }
    case 'shrink-only-ratchet': {
      let tickets: ReadonlySet<string> | null = null
      const allowed = () => (tickets ??= allowedUnwiredTickets(c.repo, c.base, c.tip, c.env))
      const today = new Date().toISOString().slice(0, 10)
      const carried = carryTicketedAdds(baseText, tipText, today, allowed)
      // A carried copy its own codec rejects is discarded, never a fault: the regen starts from the base copy.
      const defect = carried === baseText ? null : ratchetCopyDefect(carried)
      if (defect !== null)
        say(`GENERATED_RESET_CARRY_DISCARDED path=${row.path} reason="${oneLine(defect)}"`)
      const pre = defect === null ? carried : baseText
      writeFileSync(file, pre)
      const out = regen(row, wt, c.env)
      const refused = (reason: string): RowReset => {
        writeFileSync(file, pre)
        return { kind: 'growth_refused', reason }
      }
      switch (out.kind) {
        case 'unplaced':
          return { kind: 'infra_fault', reason: out.detail }
        case 'failed': {
          // Only the fence's own exit is a verdict; 75 / 126 / 127, spawn error, timeout, kill or any other exit is not.
          const fence = verdictExitsReading([RATCHET_REFUSAL_EXIT], () => out.detail)
          return foldInfraVerdict(gateVerdict(exitStatus(out.exit), row.path, fence), {
            conclusive: refused,
            inconclusive: (fault, detail) => ({
              kind: 'infra_fault',
              reason: `${fault}: ${detail}: ${out.detail}`,
            }),
          })
        }
        case 'passed':
          break
        default: {
          const never: never = out
          return { kind: 'infra_fault', reason: `unknown regen outcome ${JSON.stringify(never)}` }
        }
      }
      return fenceReset(c, wt, row, pre, baseText, refused)
    }
    default: {
      const never: never = res
      return { kind: 'infra_fault', reason: `unknown baseReset ${JSON.stringify(never)}` }
    }
  }
}

/**
 * The inputs whose change selects `row` beside its own path: a `derived` row is rebuilt from the merged tree, so an
 * input change (a moved source, a deleted / renamed test) makes the base copy stale too. A `shrink-only-ratchet` row
 * is selected by its own-path edit only: its check reports growth, which a reset cannot repair.
 */
function selectionInputs(row: RegistryRow): readonly string[] {
  const res = row.resolution
  switch (res.baseReset) {
    case 'derived':
      return res.inputs
    case 'shrink-only-ratchet':
    case 'none':
      return []
    default: {
      const never: never = res
      throw new Error(`unknown baseReset ${JSON.stringify(never)}`)
    }
  }
}

/**
 * The tree paths a `derived` row's rebuild runs from the tip: the default generator's repo-relative operands (an
 * operator `envKey` override runs as given, so it names none).
 */
function generatorTreePaths(row: RegistryRow, env: Env): readonly string[] {
  const res = row.resolution
  if (res.kind !== 'regen' && res.kind !== 'union-regen') return []
  if (env[res.regen.envKey]) return []
  return res.regen.argv.slice(1).filter(a => !a.startsWith('-') && !isAbsolute(a))
}

/** Every line of a reason kept on the one ledger line (a tool's stderr tail follows its exit). */
const oneLine = (text: string) =>
  text
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
    .join(' | ')

/** The one-line generated-reset failure (merge-train dispatch-rejection ledger + perf digest). */
export const formatGeneratedResetFailedLine = (path: string, reason: string): string =>
  `${GENERATED_RESET_FAILED_TAG} path=${path} reason=${oneLine(reason)}`

/** Fail closed: the composed tip stays as is; the reason is printed and ledgered for `merge-queue-daemon --status`. */
function failed(c: Ctx, path: string, reason: string): GeneratedTip {
  const line = formatGeneratedResetFailedLine(path, reason)
  say(line)
  const dir = resolveKovoStatePath('gate', c.env as NodeJS.ProcessEnv)
  const code = appendDispatchRejection(dir, {
    ts: new Date().toISOString(),
    stream: c.branches.join(','),
    streams: [...c.branches],
    reason: line,
    file: path,
    where: 'merge-train',
    tip: c.tip,
  })
  if (code !== null) say(`GENERATED_RESET_LEDGER_WRITE_FAILED dir=${dir} error=${code}`)
  return { kind: 'infra_fault', tip: c.tip, line }
}

/** Reset + rebuild every touched row in a worktree of the tip; the new tip sha (or `c.tip` when nothing changed). */
function normalizeIn(c: Ctx, wt: string, rows: readonly RegistryRow[]): GeneratedTip {
  const copies = rows.map(
    r => [r, blobAt(c.repo, c.base, r.path, c.env), blobAt(c.repo, c.tip, r.path, c.env)] as const,
  )
  for (const [r, b, t] of copies)
    if (b === null || t === null)
      return failed(c, r.path, `tracked only at ${b === null ? 'tip' : 'base'}`)
  linkWorktreeDeps(c.repo, wt)
  const refusedRows: string[] = []
  for (const [r, b, t] of copies) {
    const out = resetRow(c, wt, r, b!, t!)
    if (out.kind === 'infra_fault') return failed(c, r.path, out.reason)
    if (out.kind === 'growth_refused') {
      refusedRows.push(r.path)
      say(`GENERATED_RESET_RATCHET_REFUSED path=${r.path} reason=${oneLine(out.reason)}`)
    }
  }
  const paths = rows.map(r => r.path)
  const files = copies.flatMap(([r, , t]) => {
    const text = readFileSync(join(wt, r.path), 'utf8')
    return text === t ? [] : [{ path: r.path, text }]
  })
  if (files.length === 0) return { kind: 'normalized', tip: c.tip }
  const kept = refusedRows.length
    ? `\nRatchet refused (reset copy kept): ${refusedRows.join(', ')}`
    : ''
  return foldRebuilt(
    c,
    files,
    `Reset to ${c.base.slice(0, 12)} and rebuilt: ${paths.join(', ')}${kept}`,
  )
}

/**
 * The rebuilt files folded into the composed tip (merge-train-inline-timings.mts `foldBlobsIntoTip`): a `train` merge
 * commit is re-issued carrying them (zero extra commits), any other tip gets one regen commit on top.
 */
function foldRebuilt(
  c: Ctx,
  files: readonly { readonly path: string; readonly text: string }[],
  body: string,
): GeneratedTip {
  const commit = { subject: GENERATED_RESET_SUBJECT, body }
  const sha = foldBlobsIntoTip(gitOut, { ...c, owner: c.tipOwner }, files, commit)
  const names = files.map(f => f.path).join(',')
  say(`GENERATED_RESET ${sha} base=${c.base.slice(0, 12)} files=${names} inline=${c.tipOwner}`)
  return { kind: 'normalized', tip: sha }
}

/**
 * merge-batch buildTip's final pass over the composed `tip` of `branches` on `base`: the tip with every train-owned
 * generated JSON the batch edited reset to base and rebuilt (folded into the tip), `tip` itself when nothing changed,
 * or an `infra_fault` (ledgered; `tip` unnormalized) the caller settles as a retriable infra fault. `env` carries
 * the train's commit identity.
 */
export function normalizeGeneratedTip(opts: {
  readonly repo: string
  readonly base: string
  readonly tip: string
  readonly branches: readonly { readonly name: string }[]
  readonly env: Env
  readonly tipOwner: TipOwner
}): GeneratedTip {
  const c: Ctx = { ...opts, branches: opts.branches.map(b => b.name) }
  const unchanged: GeneratedTip = { kind: 'normalized', tip: c.tip }
  if (c.tip === c.base) return unchanged
  const owned = GENERATED_JSON_REGISTRY.filter(r => r.resolution.baseReset !== 'none')
  let triggers: readonly {
    readonly row: RegistryRow
    readonly path: string
    readonly inputs: readonly string[]
  }[]
  try {
    const rows = owned.map(r => ({ row: r, path: r.path, inputs: selectionInputs(r) }))
    triggers = trainTriggerRows(rows, path => blobAt(c.repo, c.base, path, c.env))
  } catch (err) {
    return failed(
      c,
      KERNEL_MANIFEST_PATH,
      `unreadable base manifest: ${(err as Error)?.message ?? err}`,
    )
  }
  const specs = [...new Set(triggers.flatMap(r => [r.path, ...r.inputs]))]
  let changed: readonly string[]
  try {
    const diff = gitOut(c.repo, ['diff', '--name-only', '-z', c.base, c.tip, '--', ...specs], c.env)
    changed = diff.split('\0').filter(Boolean)
  } catch (err) {
    return failed(c, '-', `git diff failed: ${(err as Error)?.message ?? err}`)
  }
  const hit = triggers.filter(r => changed.some(p => regenTriggeredBy(r, p)))
  if (hit.length === 0) return unchanged
  let tracked: readonly (typeof hit)[number][]
  try {
    tracked = trackedRegenRows(c.repo, c.tip, hit, c.env)
  } catch (err) {
    return failed(c, '-', (err as Error)?.message ?? String(err))
  }
  // A row selected only by an input has nothing to rebuild when the tip does not track the row's file or its
  // generator (a tree that never adopted it); an own-path edit keeps the row so normalizeIn fails closed on a file
  // tracked on one side only.
  let rebuildable: readonly (typeof hit)[number][]
  try {
    const needs = tracked.map(r => ({ r, paths: generatorTreePaths(r.row, c.env) }))
    const wanted = [...new Set(needs.flatMap(n => n.paths))].map(path => ({ path }))
    const present = new Set(
      wanted.length ? trackedRegenRows(c.repo, c.tip, wanted, c.env).map(x => x.path) : [],
    )
    rebuildable = needs.filter(n => n.paths.every(p => present.has(p))).map(n => n.r)
  } catch (err) {
    return failed(c, '-', (err as Error)?.message ?? String(err))
  }
  const rows = hit.filter(r => rebuildable.includes(r) || changed.includes(r.path)).map(r => r.row)
  if (rows.length === 0) return unchanged
  return withDetachedWorktree(
    c.repo,
    c.tip,
    c.env,
    wt => {
      try {
        return normalizeIn(c, wt, rows)
      } catch (err) {
        return failed(c, rows.map(r => r.path).join(','), (err as Error)?.message ?? String(err))
      }
    },
    err => failed(c, rows.map(r => r.path).join(','), err),
  )
}

function main(argv: readonly string[]): number {
  const branches: string[] = []
  const flags = new Map<string, string>()
  for (let i = 0; i < argv.length; i += 2) {
    if (argv[i] === '--branch') branches.push(argv[i + 1] ?? '')
    else flags.set(argv[i]!, argv[i + 1] ?? '')
  }
  const need = (k: string) => {
    const v = flags.get(k)
    if (!v)
      throw new Error(
        `usage: merge-train-generated-reset.mts --repo <r> --base <sha> --tip <sha> (missing ${k})`,
      )
    return v
  }
  const out = normalizeGeneratedTip({
    repo: resolve(need('--repo')),
    base: need('--base'),
    tip: need('--tip'),
    branches: branches.map(name => ({ name })),
    env: process.env,
    tipOwner: 'branch',
  })
  process.stdout.write(`${out.tip}\n`)
  return out.kind === 'normalized' ? 0 : outcomeExitCode(faultOutcome('setup', out.line))
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    process.exit(main(process.argv.slice(2)))
  } catch (err) {
    process.stderr.write(`merge-train-generated-reset: ${(err as Error).message}\n`)
    process.exit(1)
  }
}
