/**
 * Who leaves a red merge-batch gate that failed ONLY in typecheck and/or static checks (scripts/merge-batch.mjs,
 * acted on by merge-batch-solo-fanout `runBlameEjection`). One round per red gate, two attributions in order:
 *  - `line`: the gate log's cited lines name the owners (merge-batch-static-findings `lineOwnership`);
 *  - `rerun`: no line names them, so exactly the failed phases re-run on the base and on base + each member alone, in
 *    one pool placement (merge-batch-main-red-checks `rerunChecksAtCommits`), never on this host. A member is a culprit
 *    when a check passes on the base and fails with that member.
 * Fails closed (`kept`): an inconclusive run, a member that does not compose on the base, a check red on the base too,
 * no culprit (an interaction of several members), every member a culprit, a carried culprit. The first round then
 * attributes the failing tests as before; a later round settles that red re-gate like any failed group.
 * An attribution only decides who is re-gated with whom: a member settles on a gate, never on a check re-run.
 *
 * Telemetry: one `STATIC_ATTRIBUTED` line + ledger row per attributed round, one `STATIC_KEPT` line per kept one.
 */
import { existsSync, readFileSync } from 'node:fs'
import {
  attributeFailingTests,
  formatTestOwnershipLine,
  type GitRunner,
  type OwnedBranch,
  type TestOwnershipIo,
} from './merge-batch-blame.mts'
import type { StaticAttributedDecision } from './merge-batch-decision-ledger.mts'
import { failingTestFilesFromGateLog } from './merge-batch-main-red.mts'
import type { RerunChecksAtCommits } from './merge-batch-main-red-checks.mts'
import type { RedAttribution, StaticEjection } from './merge-batch-solo-fanout.mts'
import { lineOwnership } from './merge-batch-static-findings.mts'
import {
  type InfraVerdict,
  type MergeOutcome,
  assertNever,
  conclusive,
  inconclusive,
} from './merge-infra-verdict.mts'

/** One red gate: what it gated, on which base, and its log. */
export interface RedGate<B> {
  readonly baseSha: string
  readonly tip: string
  readonly group: readonly B[]
  readonly gateLog: string
}

/** The red gate of a merge-batch.mjs `test()` result; an infra fault named no verdict, so its log is not read. */
export function redGateOf<B>(res: {
  readonly baseSha: string
  readonly tip: string
  readonly group: readonly B[]
  readonly logPath: string
  readonly outcome: MergeOutcome
}): RedGate<B> {
  const { baseSha, tip, group, logPath, outcome } = res
  const read = outcome.kind === 'violation' && logPath !== '' && existsSync(logPath)
  return { baseSha, tip, group, gateLog: read ? readFileSync(logPath, 'utf8') : '' }
}

/** base + one member as a commit, from merge-batch-build-tip.mts `buildTip`: anything but a clean composition is no verdict. */
export async function composedTip(
  build: () => Promise<{
    readonly tip: string
    readonly generatedReset: { readonly kind: string }
    readonly conflicts: ReadonlyArray<{ readonly reason: string }>
    readonly faults: ReadonlyArray<{ readonly detail: string }>
  }>,
): Promise<InfraVerdict<string>> {
  try {
    const built = await build()
    const why = [...built.conflicts.map(c => c.reason), ...built.faults.map(f => f.detail)]
    const reset = built.generatedReset.kind
    if (reset === 'infra_fault' || reset === 'branch_defect') why.push(`generated reset: ${reset}`)
    return why.length ? inconclusive('setup', why.join('; ')) : conclusive(built.tip)
  } catch (err) {
    return inconclusive('setup', (err as Error).message)
  }
}

export interface StaticAttributionIo<B> {
  readonly git: GitRunner
  readonly repo: string
  /** base + this member alone, as a commit of `repo`. */
  readonly compose: (
    baseSha: string,
    member: B,
  ) => InfraVerdict<string> | Promise<InfraVerdict<string>>
  readonly rerun: RerunChecksAtCommits
  readonly say: (line: string) => void
  /** Decision-ledger sink (merge-batch-decision-ledger `static_attributed`). */
  readonly record: (decision: StaticAttributedDecision, baseSha: string) => void
}

type Rerun<B> =
  | {
      readonly kind: 'culprits'
      readonly culprits: readonly B[]
      readonly phases: readonly string[]
    }
  | { readonly kind: 'none'; readonly reason: string }

const none = (reason: string) => ({ kind: 'none', reason }) as const

/** The members whose own change turns a failed phase red: it passes on the base and fails on base + that member. */
async function rerunCulprits<B extends OwnedBranch>(
  red: RedGate<B>,
  phases: readonly string[],
  io: StaticAttributionIo<B>,
): Promise<Rerun<B>> {
  const { baseSha } = red
  const members = red.group.filter(m => !m.carry)
  if (members.length < 2) return none('a lone member settles on its own gate')
  const tips: Array<{ readonly member: B; readonly tip: string }> = []
  for (const member of members) {
    const tip = await io.compose(baseSha, member)
    if (tip.kind === 'inconclusive')
      return none(`${member.name} does not compose on the base: ${tip.detail}`)
    tips.push({ member, tip: tip.value })
  }
  const commits = [...new Set([baseSha, ...tips.map(t => t.tip)])]
  const ran = await io.rerun({ repo: io.repo, baseSha, commits, phases })
  if (ran.kind === 'inconclusive') return none(`inconclusive (${ran.fault}: ${ran.detail})`)
  const redAt = (commit: string, phase: string) => ran.value.get(commit)?.failing.get(phase)
  const clean = phases.filter(p => redAt(baseSha, p) === false)
  if (!clean.length) return none('no failed check passes on the base')
  const culprits = tips.filter(t => clean.some(p => redAt(t.tip, p) === true))
  if (!culprits.length) return none('no member fails a check alone')
  if (culprits.length === members.length) return none('every member fails a check alone')
  return {
    kind: 'culprits',
    culprits: culprits.map(t => t.member),
    phases: clean.filter(p => culprits.some(t => redAt(t.tip, p) === true)),
  }
}

/** The per-run attribution of merge-batch.mjs: `first` for the batch gate, `round` for each red re-gate after it. */
export function createStaticAttribution<B extends OwnedBranch>(io: StaticAttributionIo<B>) {
  async function round(
    red: RedGate<B>,
    n: number,
  ): Promise<StaticEjection<B> | { readonly kind: 'kept' }> {
    const batch = red.group.length
    const attributed = (
      by: StaticAttributedDecision['by'],
      members: readonly B[],
      phases: readonly string[],
    ) => {
      const branches = members.map(m => m.name)
      const at = `batch=${batch} round=${n} by=${by}`
      io.say(`STATIC_ATTRIBUTED ${at} branches=${branches.join(',')} phases=${phases.join(';')}`)
      io.record({ kind: 'static_attributed', batch, round: n, by, branches, phases }, red.baseSha)
    }
    const kept = (reason: string) => {
      io.say(`STATIC_KEPT batch=${batch} round=${n} reason=${reason}`)
      return { kind: 'kept' } as const
    }
    const line = lineOwnership(io.git, io.repo, red)
    switch (line.kind) {
      case 'not_static':
        // A batch gate red in another phase was never this module's: only a re-gate that turned so is worth a line.
        return n > 1 ? kept(line.reason) : { kind: 'kept' }
      case 'eject': {
        io.say(line.line)
        const { own, note, phases } = line
        attributed(
          'line',
          own.owners.map(o => o.member),
          phases,
        )
        return { kind: 'line', own, note }
      }
      case 'all_own':
      case 'unnamed': {
        const found = await rerunCulprits(red, line.phases, io)
        if (found.kind === 'none') return kept(`${line.reason}; check re-run: ${found.reason}`)
        attributed('rerun', found.culprits, found.phases)
        return { kind: 'rerun', culprits: found.culprits }
      }
      default:
        return assertNever(line)
    }
  }

  /** The batch gate: its static culprits, else the failing-test owner set (`BLAME_*` line). */
  async function first(
    red: RedGate<B>,
    baseRed: readonly string[],
    reach: TestOwnershipIo,
  ): Promise<RedAttribution<B>> {
    const found = await round(red, 1)
    if (found.kind !== 'kept') return found
    const failing = failingTestFilesFromGateLog(red.gateLog)
    const own = attributeFailingTests(io.git, io.repo, { ...red, failing, baseRed }, reach)
    io.say(formatTestOwnershipLine(own, red.group.length))
    const note = (_b: B, tests: readonly string[]) =>
      `ejected: owns failing ${tests.join(',')}; rest re-gated green`
    return { kind: 'tests', own, note }
  }
  return { first, round }
}
