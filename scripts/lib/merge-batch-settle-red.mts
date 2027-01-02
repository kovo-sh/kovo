/**
 * How merge-batch settles a red group (scripts/merge-batch.mjs): MAIN_RED / FLAKY / infra first, then the culprits a
 * triage model or the failing tests name, else priority split, solo fan-out with rolling groups, or binary split; plus
 * `solve`, the gate -> land / settle step every group goes through. After a landing check without a pass, the members
 * whose own change runs container tests settle before the others gate (`settleRefusedTip`).
 *
 * A group of queue claims that failed and named no culprit is not split here: its members go back to the queue, each to
 * gate alone (`putBack`), and the pass ends, so new changes gate beside them. Splitting in the pass is left to runs
 * without claims (there is no queue to go back to) and to the container members that must settle before the others.
 */
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { localGateState } from './merge-local-gate-state.mts'
import type { createBatchDecisionLedger, ShortRunOutcome } from './merge-batch-decision-ledger.mts'
import { testReachIn } from './merge-batch-flake-attribution.mts'
import type { createFlakyTracker } from './merge-batch-flaky.mts'
import { git } from './merge-batch-git.mts'
import type { GroupGate, GroupGates, ShortRun, TestGroup } from './merge-batch-group-gate.mts'
import type { Land, Split } from './merge-batch-land-group.mts'
import {
  type createMainRedClassifier,
  failingTestFilesFromGateLog,
  MAIN_RED_UNKNOWN,
  type MainRedVerdict,
} from './merge-batch-main-red.mts'
import {
  formatPiggybackEjectLine,
  type PiggybackSplit,
  splitPiggybacked,
} from './merge-batch-piggyback.mts'
import type { Preflight } from './merge-batch-preflight.mts'
import type {
  BatchOpts,
  FaultRow,
  Made,
  Member,
  RawBatchOpts,
  RunState,
  SetRow,
} from './merge-batch-run-state.mts'
import {
  batchFailuresNotIn,
  type createSmartTriage,
  newFailureIn,
} from './merge-batch-smart-triage.mts'
import {
  type FanoutSlot,
  runBinarySplit,
  runBlameEjection,
  runSoloFanout,
  settleSides,
} from './merge-batch-solo-fanout.mts'
import { type createStaticAttribution, redGateOf } from './merge-batch-static-attribution.mts'
import { gateFindings, lineOwnership } from './merge-batch-static-findings.mts'
import { NO_TOP_UP, type TopUp } from './merge-batch-top-up.mts'
import { assertNever, blameVerdict, foldInfraVerdict } from './merge-infra-verdict.mts'
import { branchNeedsDocker } from './merge-train-git-facts.mts'
import { type PoolBusy, POOL_HAS_ROOM } from './merge-train-pool-busy.mts'

type Riders = Extract<PiggybackSplit<Member>, { kind: 'eject' }>

export function createSettleRed(d: {
  readonly repo: string
  readonly opts: BatchOpts
  /** The caller's own options: a top-up replaces `priorities` / `opusReviewShas` on it and assigns into `opts.pins`. */
  readonly rawOpts: RawBatchOpts
  readonly deps: {
    readonly gate: object | undefined
    readonly poolBusy: PoolBusy | undefined
    readonly topUp: TopUp | undefined
    /** This tip never lands: the train drops what is stacked on it. */
    readonly tipRefused: ((tip: string) => void) | undefined
  }
  /** Read at use: `base` moves and rows settle while other groups' gates run. */
  readonly state: RunState
  readonly lockFile: string
  readonly remotePlacement: boolean
  readonly trainPoolBusy: PoolBusy
  readonly bisectHosts: () => Promise<readonly string[] | null>
  readonly soloHosts: () => Promise<readonly string[] | null>
  readonly now: () => number
  readonly say: (line: string) => void
  readonly set: SetRow
  readonly fault: FaultRow
  /** Settle the ticket of a member's final GATE_FAILED row now (merge-batch-run-state.mts). Never throws. */
  readonly settleFailed: (name: string) => void
  readonly mainRed: Made<typeof createMainRedClassifier>
  readonly flaky: Made<typeof createFlakyTracker>
  readonly ledger: Made<typeof createBatchDecisionLedger>
  readonly statics: Made<typeof createStaticAttribution<Member>>
  readonly smartTriage: Made<typeof createSmartTriage>
  readonly preflight: Preflight['preflight']
  readonly test: TestGroup
  readonly shortRun: GroupGates['shortRun']
  readonly regateOf: GroupGates['regateOf']
  readonly land: Land
  readonly isAncestor: (repo: string, a: string, b: string) => boolean
}) {
  const {
    repo,
    opts,
    rawOpts,
    deps,
    state,
    lockFile,
    remotePlacement,
    trainPoolBusy,
    bisectHosts,
    soloHosts,
    now,
    say,
    set,
    fault,
    settleFailed,
    mainRed,
    flaky,
    ledger,
    statics,
    smartTriage,
    preflight,
    test,
    shortRun,
    regateOf,
    land,
    isAncestor,
  } = d
  const gateFailedNote = (host: string, logPath: string) =>
    `gate failed${host ? ` @${host}` : ''}; log: ${logPath || '-'}`
  function fail(res: GroupGate, baseRedTests: readonly string[]): void {
    if (res.outcome.kind === 'infra_fault') {
      const detail =
        res.landingFault || res.outcome.detail || `remote gate unreachable (${res.host})`
      return fault(
        res.group,
        res.landingFault ? 'landing_check' : 'gate',
        res.outcome.fault,
        detail,
        { logPath: res.logPath },
      )
    }
    const note = res.landingFault || gateFailedNote(res.host, res.logPath)
    for (const b of res.group)
      set(b.name, 'GATE_FAILED', b.sha, note, res.logPath, null, baseRedTests)
  }
  /** What main says of a red gate; the flaky tests it names are noted. */
  async function askMain(red: Parameters<typeof redGateOf<Member>>[0]): Promise<MainRedVerdict> {
    // A lone ticket's type errors that no changed line explains may be main's own: ask it before the ticket is blamed.
    const typecheck =
      red.group.length === 1 && lineOwnership(git, repo, redGateOf(red)).kind === 'unnamed'
        ? 'rerun'
        : 'not_asked'
    const { baseSha, logPath } = red
    const verdict = await mainRed.classify({ baseSha, logPath, typecheck })
    if (verdict.flaky.length) flaky.note(verdict.flaky)
    return verdict
  }
  /** > 0 while members have to settle in this pass, because others of it wait for them (`settleRefusedTip`). */
  let settlingFirst = 0
  /**
   * A failed group that named nobody: back to the queue, where each member gates alone (GATE_ALONE; the claim reads it,
   * merge-train-batch-size.mts `soloReason`). False, nothing done: the run has to split the group itself. Origin's own
   * landings (`carry`) are no ticket: that group is split here, or the ticket could go back for the same red again.
   */
  function putBack(group: readonly Member[]): boolean {
    if (!rawOpts.trainQueueFile || opts.dryRun || settlingFirst || group.some(b => b.carry))
      return false
    say(`GROUP_PUT_BACK branches=${group.map(b => b.name).join(',')} (each gates alone)`)
    for (const b of group)
      set(b.name, 'GATE_ALONE', b.sha, 'its group failed and named no culprit; gates alone next')
    return true
  }
  /** Failed gate: all failing tests red on base too -> MAIN_RED; blame unknown (base re-run errored) -> GATE_UNAVAILABLE
   *  (bounded retry, never branch blame), and so is a flaky test whose reach nobody computed; else blame/`split`. */
  async function settleFail(
    res: GroupGate,
    retries: number,
    split: Split = soloFanout,
  ): Promise<void> {
    if (!res.group.length) return // test()'s empty result (conflicts / setup fault / NOOP): no outcome, members settled
    if (res.refused) return land(res, retries) // its landing check failed first: the landing step settles that
    const unavailable = res.outcome.kind === 'infra_fault'
    const red = unavailable ? null : await askMain(res)
    const regateFlaky = !!red?.flakyOnly && !res.landingFault && !res.flakyRegate
    // A red tip lands only as FLAKY_UNREACHABLE (below), which reuses its checks; no other end reads them.
    if (regateFlaky || red?.mainRed || red?.unknown) await res.checks?.stop()
    if (regateFlaky) {
      // FLAKY noise: lands ONLY on a passing re-gate
      say(`merge-batch: ${red.note}; re-gating once`)
      const again = await test(res.group, 'any', undefined, regateOf(res, 'flaky_regate'))
      if (!again.group.length) return
      return again.pass
        ? land({ ...again, flakyNote: 'FLAKY gate, re-gate passed' }, retries)
        : settleFail({ ...again, flakyRegate: true }, retries, split) // red again: normal blame / split
    }
    if (red?.mainRed) {
      for (const b of res.group) set(b.name, 'MAIN_RED', b.sha, red.note, res.logPath)
      return
    }
    if (red?.unknown)
      return void fault(res.group, 'gate', red.unknown, red.note, {
        logPath: res.logPath,
        mainRed: MAIN_RED_UNKNOWN,
      })
    if (!unavailable && !res.landingFault) {
      const flake = flaky.attributeUnreachable(res)
      switch (flake.kind) {
        case 'attributed': // FLAKY_UNREACHABLE: lands
          return land({ ...res, flakyNote: flake.note }, retries)
        case 'unanswered':
          // Nobody to blame and no test to split by: the group is retried whole, each head charged one `no_verdict`
          // fault (settleRow), so RETRY_BUDGET ends the retries.
          await res.checks?.stop()
          return fault(res.group, 'gate', 'no_verdict', flake.reason, { logPath: res.logPath })
        case 'keep':
          break
        default:
          return assertNever(flake)
      }
    }
    await res.checks?.stop()
    // An unreachable gate host is nobody's fault (no split); a transient landing fault still isolates per member.
    if ((unavailable && !res.landingFault) || res.group.length === 1)
      return fail(res, red?.tests ?? [])
    ledger.batchFail(res, red?.tests ?? [])
    if (res.landingFault) return settleRefusedTip(res, retries)
    const mix = splitPiggybacked(res.group, rawOpts) // piggybacked riders leave: critical / drum leads re-gate alone
    if (mix.kind === 'none')
      return split === soloFanout ? ejectOrFanout(res, red, retries) : split(res.group, retries)
    const eject = () => ejectRiders(mix, retries, split)
    // The model names the culprit before a mixed batch splits by priority (one gate round less), unless main is red.
    if ((mix.lane === 'critical' && existsSync(lockFile)) || res.triaged || split !== soloFanout)
      return eject()
    // A typecheck / static-only red ejects its culprits, never the priority split (it gates every member), when it can.
    if (gateFindings(gateLogOf(res)).kind === 'other') return triage(res, red, retries, eject)
    return staticBlames(res) ? ejectOrFanout({ ...res, triaged: true }, red, retries) : eject()
  }
  /**
   * A landing check gave no pass. Its container suites run only for the members whose own change asks for them (an
   * integration promotion's Layer 1 is the other check there; a wrong guess costs one gate). Those gate first, together,
   * on the main this batch started from, and settle among themselves; only then the rest gates, together. The rest never
   * runs the suite, so a member of it that breaks the suite would land unseen and its break be blamed on them.
   *
   * A critical lead waits for nobody: it gates at once, beside the riders with container tests, and the rest waits for
   * both. Only such a lead, when it has no container tests itself, can be on main before those riders settle.
   * A group of which all or none have container tests splits like any other. Every part is smaller than the group.
   * While the rest waits, nobody it waits for goes back to the queue: the rest would land before them.
   */
  async function settleRefusedTip(res: GroupGate, retries: number): Promise<void> {
    const containers = res.group.filter(
      b => branchNeedsDocker(repo, res.baseSha, b.sha) !== false, // null: git gave no answer
    )
    const mix = splitPiggybacked(res.group, rawOpts)
    const critical = mix.kind === 'eject' && mix.lane === 'critical' ? mix : null
    const others = critical ? critical.piggybacked : res.group
    const rest = containers.length ? others.filter(b => !containers.includes(b)) : []
    const first = others.filter(b => !rest.includes(b))
    if (critical) say(formatPiggybackEjectLine(critical))
    if (rest.length && first.length)
      say(`CONTAINER_EJECT batch=${others.length} branches=${first.map(b => b.name).join(',')}`)
    const waits = rest.length ? 1 : 0
    settlingFirst += waits
    try {
      const lead = critical ? [solve(critical.lead, retries, null, bisect)] : []
      const beside =
        rest.length || first.length === 1
          ? solve(first, retries)
          : fanoutUnblamed(first, retries, bisect) // the group itself, known red
      await settleSides([...lead, beside])
    } finally {
      settlingFirst -= waits
    }
    return solve(rest, retries)
  }
  /** A mixed red group splits by priority: the leads re-gate alone at once, the riders settle apart from them. */
  async function ejectRiders(mix: Riders, retries: number, split: Split) {
    if (putBack([...mix.lead, ...mix.piggybacked])) return
    say(formatPiggybackEjectLine(mix))
    await settleSides([solve(mix.lead, retries, null, split), soloFanout(mix.piggybacked, retries)])
  }
  /** May static attribution take this red gate? A critical lead with riders waits for line blame (seconds) only, never
   *  for a pooled check re-run. */
  const staticBlames = (res: GroupGate) => {
    const mix = splitPiggybacked(res.group, rawOpts)
    return (
      mix.kind === 'none' ||
      mix.lane !== 'critical' ||
      lineOwnership(git, repo, redGateOf(res)).kind === 'eject'
    )
  }
  /** Blame named nobody: a mixed group splits by priority, so a rider never shares a half with a lead. */
  const fanoutUnblamed = (group: readonly Member[], retries: number, split: Split = soloFanout) => {
    const mix = splitPiggybacked(group, rawOpts)
    return mix.kind === 'none' ? split(group, retries) : ejectRiders(mix, retries, split)
  }
  const gateLogOf = (res: GroupGate) =>
    res.logPath && existsSync(res.logPath) ? readFileSync(res.logPath, 'utf8') : ''
  /** Waiting tickets that join the retest of `rest` (lib/merge-batch-top-up.mts), preflighted as this batch's members. */
  async function topUp(rest: readonly Member[]): Promise<Member[]> {
    const joined = await (deps.topUp || NO_TOP_UP)(rest.map(b => b.name))
    if (!joined) return []
    state.order.push(...joined.branches)
    Object.assign(opts.pins, joined.pins) // the caller's own object: its landing settle and claim re-read see them too
    for (const k of ['priorities', 'opusReviewShas'] as const)
      rawOpts[k] = { ...rawOpts[k], ...joined[k] }
    const ready = await preflight(joined.branches, state.base)
    state.candidates.push(...ready)
    return ready
  }
  /** May a second gate run beside one? Injected gates (tests) never probe the real pool; two local gates never overlap. */
  const poolBusy = deps.poolBusy || (deps.gate ? POOL_HAS_ROOM : trainPoolBusy)
  const roomBeside = async () =>
    (deps.gate || remotePlacement) && (await poolBusy.read()).kind === 'room'
  /** Members whose commits a landing of this run already brought in have nothing left to fail: NOOP. Returns the others. */
  const settleLanded = (group: readonly Member[]): readonly Member[] => {
    const landed = group.filter(b => isAncestor(repo, b.sha, state.base))
    for (const b of landed) set(b.name, 'NOOP', b.sha, `already in ${opts.base}`)
    return group.filter(b => !landed.includes(b))
  }
  /** The red short run of `culprit`: GATE_FAILED at once, its ticket too, when the red is its own, else why its whole gate decides. */
  async function settleShortRed(
    culprit: Member,
    files: readonly string[],
    run: Extract<ShortRun, { kind: 'red' }>,
    batch: { readonly logPath: string; readonly baseRed: readonly string[] },
  ): Promise<ShortRunOutcome> {
    const { logPath, host } = run
    const red = await askMain({
      ...run,
      group: [culprit],
      outcome: { kind: 'violation', note: '' },
    })
    if (red.flakyOnly || run.flakyOnly) return 'flaky'
    if (red.mainRed) return 'main_red'
    if (red.unknown) return 'main_unknown'
    const log = readFileSync(logPath, 'utf8')
    if (!failingTestFilesFromGateLog(log).length && gateFindings(log).kind === 'other')
      return 'unnamed_red'
    const others = batchFailuresNotIn(log, readFileSync(batch.logPath, 'utf8'), files)
    const head = `merge-batch: failed in the batch gate, not in this short run; log: ${batch.logPath}`
    if (others.length) appendFileSync(logPath, ['', head, ...others, ''].join('\n'))
    const baseRed = [...new Set([...batch.baseRed, ...red.tests])]
    const note = gateFailedNote(host, logPath)
    for (const b of settleLanded([culprit])) {
      set(b.name, 'GATE_FAILED', b.sha, note, logPath, null, baseRed)
      settleFailed(b.name)
    }
    return 'failed_alone'
  }
  /** SMART-TRIAGE of a red group: culprits out, the rest re-gates together; `fallback` when it names none. */
  const triage = (
    res: GroupGate,
    red: MainRedVerdict | null,
    retries: number,
    fallback: () => Promise<void>,
  ) =>
    smartTriage<Member, GroupGate>(res, {
      gateLog: gateLogOf(res),
      baseRed: red?.tests ?? [],
      fallback,
      topUp,
      regate: g => test(g, 'any'),
      land: r => land(r, retries),
      record: d => ledger.triage(d, res.baseSha),
      roomBeside,
      shortRun: async (culprit, files) => {
        let runMs = 0
        try {
          const run = await shortRun(culprit, files)
          runMs = run.runMs
          if (run.kind === 'undecided') return { outcome: run.why, runMs }
          const batch = { logPath: res.logPath, baseRed: red?.tests ?? [] }
          return { outcome: await settleShortRed(culprit, files, run, batch), runMs }
        } catch (err) {
          const why = JSON.stringify(err instanceof Error ? err.message : String(err))
          say(`SHORT_RUN_FAILED branch=${culprit.name} error=${why} (its whole gate decides)`)
          return { outcome: 'machine_fault', runMs }
        }
      },
      settleLanded,
      restFailed: r => {
        const { isNew, seen } = newFailureIn(
          gateLogOf(r),
          newFailureIn(gateLogOf(res), res.triagedTests ?? []).seen,
        )
        return settleFail({ ...r, triaged: !isNew, triagedTests: seen }, retries) // a new failing test: the model names again
      },
      // gated beside the rest: a culprit whose commits the rest just landed has nothing left to fail
      culpritsFailed: r =>
        settleFail({ ...r, group: settleLanded(r.group), triaged: true }, retries),
    })
  async function ejectOrFanout(
    res: GroupGate,
    red: MainRedVerdict | null,
    retries: number,
  ): Promise<void> {
    if (res.staticsKept) return fanoutUnblamed(res.group, retries)
    // SMART-TRIAGE first, then SPLIT-COST b / typecheck+static findings blame
    if (!res.triaged)
      return triage(res, red, retries, () => ejectOrFanout({ ...res, triaged: true }, red, retries))
    const gateLog = gateLogOf(res),
      baseRed = red?.tests ?? []
    const first = await statics.first({ ...res, gateLog }, baseRed, { reach: testReachIn(repo) })
    return runBlameEjection<Member, GroupGate>(first, res.group, {
      record: o => ledger.blame(o, res.baseSha),
      gated: r => r.group,
      regate: async rest => {
        deps.tipRefused?.(res.tip) // without the ejected no later gate is on this tip: free its machines for `rest`
        const again = await test(rest, 'any')
        if (again.refused) {
          // Its failed landing check settles it now, once. It proves nothing about the ejected: they gate on their own.
          await settleFail(again, retries)
          return { ...again, group: [] }
        }
        // Without a failing-test owner it is fanned out, never landed. A static round's red re-gate may still land as
        // FLAKY_UNREACHABLE on its checks: settleFail stops them, and `test` ended those of every other red one.
        if (first.kind === 'tests' && again.group.length && !again.pass) await again.checks?.stop()
        return again
      },
      alone: g => soloGates(g, retries),
      attribute: async (r, round) =>
        staticBlames(r) ? statics.round(redGateOf(r), round) : { kind: 'kept' },
      // A new failure, so the model may name its culprit; what this batch has spent or seen stays so.
      settleRed: r =>
        r.outcome.kind === 'infra_fault'
          ? fanoutUnblamed(r.group, retries)
          : settleFail(
              {
                ...r,
                flakyRegate: res.flakyRegate === true,
                triagedTests: res.triagedTests ?? [],
                staticsKept: gateFindings(gateLogOf(r)).kind !== 'other',
              },
              retries,
            ),
      isPass: r => r.group.length > 0 && r.pass,
      land: r => land(r, retries),
      fanout: g => fanoutUnblamed(g, retries),
      blame: (b, tests, note) =>
        foldInfraVerdict(
          blameVerdict(tests.length ? [b] : [], `${b.name} reaches no failing test alone`),
          {
            inconclusive: (f, detail) => fault([b], 'gate', f, detail, { logPath: res.logPath }),
            conclusive: () => set(b.name, 'GATE_FAILED', b.sha, note, res.logPath, null, baseRed),
          },
        ),
    })
  }
  /**
   * Red group: back to the queue (`putBack`); one that cannot go there: >= 3 members binary-split (bisect), <= 2 every
   * member solo, passers landing in rolling groups.
   */
  async function soloFanout(group: readonly Member[], retries: number): Promise<void> {
    if (putBack(group)) return
    // lib/merge-batch-solo-fanout.mts runSoloFanout; each failure settles on its solo log
    return group.length >= 3 ? bisect(group, retries) : soloGates(group, retries)
  }
  async function soloGates(group: readonly Member[], retries: number): Promise<void> {
    return runSoloFanout(group, {
      hosts: soloHosts,
      local: () => localGateState(repo),
      now,
      say,
      fanout: ledger.soloFanout,
      landed: ledger.rollingLand,
      gateOne: async (b, slot) => ledger.solo(await test([b], slot.hint, slot.host)),
      roll: (passers, slot) => rollPassers(passers, slot, retries),
      settle: res => settleFail(res, retries),
      isLanded: res =>
        ['MERGED', 'WOULD_MERGE'].includes(state.results.get(res.group[0].name)?.status ?? ''),
    })
  }
  /** One rolling group on a free slot: a lone passer gated on the current base lands as-is, else gate base + group. */
  async function rollPassers(passers: readonly GroupGate[], slot: FanoutSlot, retries: number) {
    if (passers.length === 1 && passers[0].baseSha === state.base) return land(passers[0], retries)
    const combined = await test(
      passers.flatMap(res => res.group),
      slot.hint,
      slot.host,
    )
    // A moved base re-gates the group on the new base inside land(); a red group bisects only its own passers.
    if (combined.group.length)
      await (combined.pass ? land(combined, retries) : settleFail(combined, retries, bisect))
  }
  /** lib/merge-batch-solo-fanout.mts runBinarySplit: halves gate concurrently; a green half lands at once, a red one recurses. */
  async function bisect(group: readonly Member[], retries: number, depth = 0): Promise<void> {
    if (putBack(group)) return
    // Both halves speculate in parallel on the same base: top-2 pool nodes (worker-1 + worker-2), else remote/local
    // (`local` parked in the registry: both halves remote-only, never a local hint).
    const hosts = await bisectHosts()
    const second = localGateState(repo) === 'enabled' ? 'local' : 'remote'
    return runBinarySplit<Member, GroupGate>(group, depth, {
      say,
      record: ledger.binarySplit,
      land: res => land(res, retries),
      gateHalf: (half, i) =>
        i === 0 ? test(half, 'remote', hosts?.[0]) : test(half, second, hosts?.[1]),
      outcome: res => (!res.group.length ? 'dropped' : res.pass ? 'pass' : 'fail'),
      settleRed: (res, d) => settleFail(res, retries, (g, r) => bisect(g, r, d + 1)),
    })
  }
  async function solve(
    group: readonly Member[],
    retries: number,
    regate: ReturnType<GroupGates['regateOf']> | null = null,
    split: Split = soloFanout,
  ): Promise<void> {
    if (!group.length) return
    const res = await test(group, 'any', undefined, regate)
    if (res.pass) return land(res, retries)
    return settleFail(res, retries, split)
  }
  return { settleFail, soloFanout, bisect, solve }
}
