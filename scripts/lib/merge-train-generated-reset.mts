#!/usr/bin/env node
/**
 * Train-owned generated JSONs: the composed batch tip's final normalization (merge-batch-build-tip.mts `buildTip`, after every
 * branch merged). A branch is never rejected for editing a train-owned generated file; the train rebuilds it.
 *
 * Every GENERATED_JSON_REGISTRY row whose `resolution.baseReset` is not `none` and that the batch selects (`git diff
 * base tip`: the row's own file, or for a `derived` row any of its registry `inputs` through
 * merge-train-manifest-conflict.mts `regenTriggeredBy`, so a moved source or a deleted / renamed test rebuilds a row
 * the branch never edited) is reset to the base copy in a detached worktree of the tip (`withDetachedWorktree`), then:
 *   - `derived`: a regen row runs its generator on the merged tree (`runGeneratedJsonRegen`: the post-job offload
 *     routing, never inline). The fast-test timing seed is never a train-owned row here (`baseReset: 'none'`): a batch
 *     that adds, deletes or renames a test leaves it untouched (its measured refresh is its one writer).
 *   - `shrink-only-ratchet`: the reset copy is seeded, never the raw base copy: per key the tightest committed value
 *     across base and every member's committed changes (each member's copy read against its own fork point from base;
 *     ratchet-regen-fence.mts `seedShrinkOnlyCopy`), members' new keys carried as committed, so it is never looser than
 *     any member's committed version (`GENERATED_RESET_SEEDED` names the members). A new `ticketedAdditions` record
 *     also needs an `Allow-unwired-ticket: <ticket>` trailer in base..tip (unwired-ticket-gate.mts); without one it is
 *     never carried, so the merged-tree check fails on the branch. The row's generator then only prunes the seed: when
 *     the host fence (ratchet-regen-fence.mts `fenceRatchetRegen`, judged against the seed) sees a new key or raised
 *     count, the regen's shrink-only subset is kept if it adds nothing over the seed and the row's own check passes
 *     on it, so the batch's prunes still land. `growth_refused` (the ratchet's own fence: the generator ran and exited
 *     RATCHET_REFUSAL_EXIT, or the host fence found no admissible subset, or the subset's check failed) keeps the
 *     seeded copy, so the merged-tree gate's own check reports real growth over base and the eject / bisect path
 *     attributes it to the branch (one `GENERATED_RESET_RATCHET_REFUSED path=… kept=seeded rejected="…"` line per
 *     row on stderr). Any other generator failure is an `infra_fault`, never blame.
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
 *   (each `--branch` resolved in `<repo>`; the tip is treated as a `branch` tip: never re-issued) prints the (possibly new) tip sha; exit 0, or the fault table's `setup` exit (INFRA_FAULT_EXIT, tip printed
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
  type FaultOutcome,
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
  toolFail,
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
  type BaseTicketedRow,
  KEEP_UNWIRED_FIELD,
  TICKETED_ADDITIONS_FIELD,
  unauthorizedKeepUnwiredAdditions,
  unauthorizedTicketedAdditions,
} from './unwired-ticket-gate.mts'
import { expandKeyAliases, loadRepoMoveLedger, type PathMoveLedger } from './path-aliases.ts'
import {
  type CommittedCopy,
  type FencedRatchetRegen,
  fenceRatchetRegen,
  ratchetCopyDefect,
  recordRatchetGrowth,
  seedShrinkOnlyCopy,
} from './ratchet-regen-fence.mts'

type Env = Record<string, string | undefined>
export const GENERATED_RESET_SUBJECT = 'chore(merge-train): regen generated JSONs'
export const GENERATED_RESET_FAILED_TAG = 'GENERATED_RESET_FAILED'

/**
 * The shrink-only generators' growth-refusal exit (check-unwired `--write-baseline`: 1 =
 * ran to completion and refused to raise the baseline). Every other non-zero status is not the fence's verdict.
 */
const RATCHET_REFUSAL_EXIT = 1

/**
 * One row's reset in the worktree: rebuilt; `growth_refused` (the ratchet's own fence: seeded copy kept, the branch's
 * regression); or `infra_fault` (the generator never produced a verdict: fail closed, never the branch's growth).
 */
type RowReset =
  | { readonly kind: 'rebuilt' }
  | {
      readonly kind: 'growth_refused'
      readonly reason: string
      readonly rejected: readonly string[]
    }
  | { readonly kind: 'infra_fault'; readonly reason: string }

/** A batch member: its name and the committed head the train merged. */
type Member = { readonly name: string; readonly sha: string }

/**
 * normalizeGeneratedTip's result: the (possibly new) tip; a `branch_defect` (a deterministic property of the named
 * `culprits`' own commits, e.g. deleting a train-owned generated JSON: blame them, re-compose the rest); or an infra
 * fault with the composed tip unnormalized (retriable, nobody blamed).
 */
export type GeneratedTip =
  | { readonly kind: 'normalized'; readonly tip: string }
  | {
      readonly kind: 'branch_defect'
      readonly tip: string
      readonly line: string
      readonly culprits: readonly [string, ...string[]]
    }
  | { readonly kind: 'infra_fault'; readonly tip: string; readonly line: string }

type Ctx = {
  readonly repo: string
  readonly base: string
  readonly tip: string
  readonly branches: readonly string[]
  readonly members: readonly Member[]
  readonly env: Env
  readonly tipOwner: TipOwner
}

const say = (line: string) => void process.stderr.write(`${line}\n`)

/**
 * Every member's committed copy of `path` that differs from the copy at its fork point from `c.base` (the members that
 * changed the row). A member without the file is skipped; a copy that cannot seed (not JSON) is
 * skipped loudly (`GENERATED_RESET_SEED_SKIPPED`): it holds no committed value.
 */
function committedCopies(c: Ctx, path: string): CommittedCopy[] {
  return c.members.flatMap(m => {
    const head = blobAt(c.repo, m.sha, path, c.env)
    const fork = gitOut(c.repo, ['merge-base', c.base, m.sha], c.env).trim()
    const forkText = blobAt(c.repo, fork, path, c.env)
    if (head === null || head === forkText) return []
    const defect = ratchetCopyDefect(head) ?? (forkText === null ? null : jsonDefect(forkText))
    if (defect === null) return [{ label: m.name, fork: forkText, head }]
    say(`GENERATED_RESET_SEED_SKIPPED path=${path} branch=${m.name} reason="${oneLine(defect)}"`)
    return []
  })
}

const jsonDefect = (text: string): string | null => {
  try {
    JSON.parse(text)
    return null
  } catch (err) {
    return `fork copy not JSON (${(err as Error).message})`
  }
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
 * The host fence on a `passed` shrink-only regen (ratchet-regen-fence.mts `fenceRatchetRegen`, judged against the
 * seeded `pre`): growth keeps the shrink-only subset when it adds nothing over `pre` and the row's
 * own check passes on `wt` (the batch's prunes land, base-grandfathered entries the generator re-emits stay out);
 * else `refused` keeps `pre`. A check that never produced a verdict (unplaced, spawn error, timeout, kill, or a
 * gateVerdict fault status: 75 = no attested remote rc, 126 / 127 = not run) is an `infra_fault`, never the branch's growth.
 */
function fenceReset(
  c: Ctx,
  wt: string,
  row: RegistryRow,
  pre: string,
  refused: (reason: string, rejected: readonly string[]) => RowReset,
): RowReset {
  const file = join(wt, row.path)
  type Refusal = Exclude<RowToolOutcome, { readonly kind: 'passed' }>
  let v: FencedRatchetRegen<Refusal>
  try {
    // The seed is the ceiling: members' committed keys are in it, so the regen may only prune it.
    v = fenceRatchetRegen<Refusal>(file, pre, pre, () =>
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
  // `pre-regen: +k` and `base: +k` name one key (the fence judges against the seed twice).
  const rejected = [...new Set(v.growth.map(g => g.replace(/^[a-z-]+: /, '')))]
  const check = v.subsetCheck
  if (check === null) return refused(recordRatchetGrowth(c.env, rec, say), rejected)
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
          rejected,
        ),
      inconclusive: (fault, detail) => ({
        kind: 'infra_fault',
        reason: `${fault}: ${detail}: ${check.detail}`,
      }),
    },
  )
}

/** A ticket-gated row as the seed hands it to `admit` (any field may be missing or mistyped in a member's copy). */
type GatedRow = { readonly key?: unknown; readonly ticket?: unknown; readonly expires?: unknown }

const str = (v: unknown): string => (typeof v === 'string' ? v : '')

/**
 * check-unwired's own shrink-only ticket gate (unwired-ticket-gate.mts, raisedUnwiredBaseline) for one seeded
 * `ticketedAdditions` / `keepUnwired` row: newness and widening are read against base's rows through the move ledger's
 * key aliases, so a ledger-moved row (the regen re-keys it onto the new path) is never a new admission. `null` =
 * another field, or a row the gate admits; else the gate's refusal reasons.
 */
function ticketRefusal(
  field: string,
  row: GatedRow,
  baseRows: (field: string) => readonly GatedRow[],
  ledger: () => PathMoveLedger,
  allowed: () => ReadonlySet<string>,
): readonly string[] | null {
  if (field !== TICKETED_ADDITIONS_FIELD && field !== KEEP_UNWIRED_FIELD) return null
  const key = str(row.key)
  const aliased = (k: string): string[] => [k, ...expandKeyAliases(k, ledger())]
  const reasons =
    field === TICKETED_ADDITIONS_FIELD
      ? unauthorizedTicketedAdditions(
          [{ key, ticket: str(row.ticket), expires: str(row.expires) }],
          k => {
            const byKey = new Map(baseRows(field).map(r => [str(r.key), r] as const))
            const hit = aliased(k)
              .map(a => byKey.get(a))
              .find(r => r !== undefined)
            return hit === undefined
              ? undefined
              : ({ ticket: str(hit.ticket), expires: str(hit.expires) } satisfies BaseTicketedRow)
          },
          allowed,
        )
      : unauthorizedKeepUnwiredAdditions(
          [{ key, ticket: str(row.ticket) }],
          k => {
            const keys = new Set(baseRows(field).map(r => str(r.key)))
            return aliased(k).some(a => keys.has(a))
          },
          allowed,
        )
  return reasons.length ? reasons : null
}

/**
 * A shrink-only row's reset copy: `baseText` seeded with every member's committed changes (`seedShrinkOnlyCopy`). A
 * fresh `ticketedAdditions` or `keepUnwired` record (both shrink-only in check-unwired) is admitted by check-unwired's
 * own gate (`ticketRefusal`: alias-aware over the merged tree's move ledger in `wt`, an `Allow-unwired-ticket` trailer
 * in base..tip read lazily). Throws on a git fault, or a malformed ledger (an infra fault).
 */
function seededCopy(c: Ctx, wt: string, path: string, baseText: string): string {
  let tickets: ReadonlySet<string> | null = null
  const allowed = () => (tickets ??= allowedUnwiredTickets(c.repo, c.base, c.tip, c.env))
  let ledger: PathMoveLedger | null = null
  const moves = () => (ledger ??= loadRepoMoveLedger(wt))
  let baseDoc: Record<string, unknown> | null = null
  const baseRows = (field: string): readonly GatedRow[] => {
    baseDoc ??= JSON.parse(baseText) as Record<string, unknown>
    const rows = baseDoc[field]
    return Array.isArray(rows)
      ? rows.filter((r): r is GatedRow => typeof r === 'object' && r !== null)
      : []
  }
  const admit = (at: readonly string[], el: unknown): boolean => {
    if (at.length !== 1) return true
    const row: GatedRow = typeof el === 'object' && el !== null ? el : {}
    const refused = ticketRefusal(at[0]!, row, baseRows, moves, allowed)
    if (refused === null) return true
    say(
      `GENERATED_RESET_TICKET_REFUSED field=${at[0]} key=${String(row.key)} ` +
        `ticket=${String(row.ticket)} (no Allow-unwired-ticket trailer in base..tip): ${oneLine(refused.join('; '))}`,
    )
    return false
  }
  const copies = committedCopies(c, path)
  const seeded = seedShrinkOnlyCopy(baseText, copies, admit)
  if (seeded !== baseText)
    say(`GENERATED_RESET_SEEDED path=${path} from=${copies.map(m => m.label).join(',')}`)
  return seeded
}

/** A refused generator's outcome detail (its exit and growth report), one entry per line. */
const outputLines = (detail: string): string[] =>
  detail
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)

/** Reset one row in `wt` to `baseText` (a shrink-only row: its seeded copy) and rebuild it (see the module doc). */
function resetRow(c: Ctx, wt: string, row: RegistryRow, baseText: string): RowReset {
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
      const pre = seededCopy(c, wt, row.path, baseText)
      writeFileSync(file, pre)
      const out = regen(row, wt, c.env)
      // A refusal keeps the seeded copy (never the raw base copy): the merged-tree gate reports real growth.
      const refused = (reason: string, rejected: readonly string[]): RowReset => {
        writeFileSync(file, pre)
        return { kind: 'growth_refused', reason, rejected }
      }
      switch (out.kind) {
        case 'unplaced':
          return { kind: 'infra_fault', reason: out.detail }
        case 'failed': {
          // Only the fence's own exit is a verdict; 75 / 126 / 127, spawn error, timeout, kill or any other exit is not.
          const fence = verdictExitsReading([RATCHET_REFUSAL_EXIT], () => out.detail)
          return foldInfraVerdict(gateVerdict(exitStatus(out.exit), row.path, fence), {
            conclusive: detail => refused(detail, outputLines(out.detail)),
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
      return fenceReset(c, wt, row, pre, refused)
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

/** Print + ledger one GENERATED_RESET_FAILED line naming `streams` for `merge-queue-daemon --status`. */
function ledgerFailure(c: Ctx, path: string, reason: string, streams: readonly string[]): string {
  const line = formatGeneratedResetFailedLine(path, reason)
  say(line)
  const dir = resolveKovoStatePath('gate', c.env as NodeJS.ProcessEnv)
  const code = appendDispatchRejection(dir, {
    ts: new Date().toISOString(),
    stream: streams.join(','),
    streams: [...streams],
    reason: line,
    file: path,
    where: 'merge-train',
    tip: c.tip,
  })
  if (code !== null) say(`GENERATED_RESET_LEDGER_WRITE_FAILED dir=${dir} error=${code}`)
  return line
}

/** Fail closed: the composed tip stays as is; the reason is printed and ledgered, nobody blamed (retriable). */
function failed(c: Ctx, path: string, reason: string): GeneratedTip {
  return { kind: 'infra_fault', tip: c.tip, line: ledgerFailure(c, path, reason, c.branches) }
}

/**
 * A train-owned row tracked on one side only: the members whose own commits (vs their fork point from `c.base`) removed
 * the file (`tracked only at base`) or added it (`tracked only at tip`) own it deterministically, so they are blamed
 * and the rest re-compose without them. No such member (the one-sided copy came from elsewhere) stays an infra fault.
 */
function oneSided(c: Ctx, path: string, side: 'base' | 'tip'): GeneratedTip {
  const reason = `tracked only at ${side}`
  const culprits = c.members.flatMap(m => {
    const fork = gitOut(c.repo, ['merge-base', c.base, m.sha], c.env).trim()
    const atFork = blobAt(c.repo, fork, path, c.env) !== null
    const atHead = blobAt(c.repo, m.sha, path, c.env) !== null
    return (side === 'base' ? atFork && !atHead : !atFork && atHead) ? [m.name] : []
  })
  const [first, ...rest] = culprits
  if (first === undefined) return failed(c, path, reason)
  const verb = side === 'base' ? 'deletes' : 'adds'
  const line = ledgerFailure(c, path, `${reason}: ${culprits.join(',')} ${verb} it`, culprits)
  return { kind: 'branch_defect', tip: c.tip, line, culprits: [first, ...rest] }
}

/** Reset + rebuild every touched row in a worktree of the tip; the new tip sha (or `c.tip` when nothing changed). */
function normalizeIn(c: Ctx, wt: string, rows: readonly RegistryRow[]): GeneratedTip {
  const copies = rows.map(
    r => [r, blobAt(c.repo, c.base, r.path, c.env), blobAt(c.repo, c.tip, r.path, c.env)] as const,
  )
  for (const [r, b, t] of copies)
    if (b === null || t === null) return oneSided(c, r.path, b === null ? 'tip' : 'base')
  linkWorktreeDeps(c.repo, wt)
  const refusedRows: string[] = []
  for (const [r, b, t] of copies) {
    const out = resetRow(c, wt, r, b!)
    if (out.kind === 'infra_fault') return failed(c, r.path, out.reason)
    if (out.kind === 'growth_refused') {
      refusedRows.push(r.path)
      const rejected = oneLine(out.rejected.join('\n')).replaceAll('"', "'")
      say(
        `GENERATED_RESET_RATCHET_REFUSED path=${r.path} kept=seeded rejected="${rejected}" ` +
          `reason=${oneLine(out.reason)}`,
      )
    }
  }
  const paths = rows.map(r => r.path)
  const files = copies.flatMap(([r, , t]) => {
    const text = readFileSync(join(wt, r.path), 'utf8')
    return text === t ? [] : [{ path: r.path, text }]
  })
  if (files.length === 0) return { kind: 'normalized', tip: c.tip }
  const kept = refusedRows.length
    ? `\nRatchet refused (seeded copy kept): ${refusedRows.join(', ')}`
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
 * a `branch_defect` (ledgered) the caller blames on its culprits, or an `infra_fault` (ledgered; `tip` unnormalized) the
 * caller settles as a retriable infra fault. `env` carries
 * the train's commit identity.
 */
export function normalizeGeneratedTip(opts: {
  readonly repo: string
  readonly base: string
  readonly tip: string
  readonly branches: readonly Member[]
  readonly env: Env
  readonly tipOwner: TipOwner
}): GeneratedTip {
  const c: Ctx = { ...opts, branches: opts.branches.map(b => b.name), members: opts.branches }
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

/**
 * Are `files` of `tip` what the train's own rebuild gives for that tip (null)? Each must be a file the train regenerates,
 * and its row's own check must pass on the tip.
 */
export function rebuiltFilesFault(o: {
  readonly repo: string
  readonly tip: string
  readonly files: readonly string[]
  readonly env: Env
}): FaultOutcome | null {
  const { repo, tip, files, env } = o
  const rows = generatedJsonRegenCommands(env).filter(r => files.includes(r.path))
  const other = files.filter(f => !rows.some(r => r.path === f))
  if (other.length)
    return { kind: 'violation', note: `no generated file, and of no member: ${other.join(', ')}` }
  return withDetachedWorktree<FaultOutcome | null>(
    repo,
    tip,
    env,
    wt => {
      linkWorktreeDeps(repo, wt)
      for (const r of rows) {
        const fail = toolFail(runGeneratedJsonCheck(r, wt, env, say))
        if (fail) return fail
      }
      return null
    },
    err => faultOutcome('setup', err),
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
  const repo = resolve(need('--repo'))
  const out = normalizeGeneratedTip({
    repo,
    base: need('--base'),
    tip: need('--tip'),
    branches: branches.map(name => ({
      name,
      sha: gitOut(
        repo,
        ['rev-parse', '--verify', '--quiet', `${name}^{commit}`],
        process.env,
      ).trim(),
    })),
    env: process.env,
    tipOwner: 'branch',
  })
  process.stdout.write(`${out.tip}\n`)
  switch (out.kind) {
    case 'normalized':
      return 0
    case 'branch_defect':
      return 1 // the branch's own deterministic defect: a verdict, never a retriable fault
    case 'infra_fault':
      return outcomeExitCode(faultOutcome('setup', out.line))
    default: {
      const never: never = out
      throw new Error(`unknown generated reset ${JSON.stringify(never)}`)
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    process.exit(main(process.argv.slice(2)))
  } catch (err) {
    process.stderr.write(`merge-train-generated-reset: ${(err as Error).message}\n`)
    process.exit(1)
  }
}
