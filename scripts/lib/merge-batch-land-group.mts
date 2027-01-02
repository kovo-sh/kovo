/**
 * One landing of merge-batch (scripts/merge-batch.mjs): base check, post-gate checks, landing-tip review, red lock,
 * live claims, then the publish. Every landing of a run takes one `serialLanding` turn.
 *
 * A landing that must gate again calls back into the settle steps (merge-batch-settle-red.mts) INSIDE its own turn, so
 * the landings they reach are nested in it: never hand the step back to run after the turn ends, or another group could
 * land in between.
 */
import { existsSync } from 'node:fs'
import { mainLandingPathsIn } from './main-landing-bus.mts'
import type { BuildCache } from './merge-batch-build-cache.mts'
import type { GroupGate, GroupGates } from './merge-batch-group-gate.mts'
import { reportKnownRed } from './merge-batch-known-red-container.mts'
import {
  announceMainLanding,
  type fastForward,
  type RedLockSnapshot,
} from './merge-batch-landing.mts'
import type { Preflight } from './merge-batch-preflight.mts'
import type { createLandingPublisher } from './merge-batch-publish.mts'
import { isWaivedRedLock } from './merge-batch-red-waiver.mts'
import {
  type BatchOpts,
  type FaultRow,
  type LandingTiming,
  type Made,
  type Member,
  type RawBatchOpts,
  type RunState,
  type SetRow,
  short,
} from './merge-batch-run-state.mts'
import { serialLanding } from './merge-batch-solo-fanout.mts'
import {
  assertNever,
  faultOutcome,
  type FaultOutcome,
  reviewOutcome,
} from './merge-infra-verdict.mts'
import { entryPriority } from './merge-train-priority.mts'

/** Lands one passing group (or settles why it may not land). */
export type Land = (res: GroupGate, externalRetries: number) => Promise<void>
/** Splits a red group of >= 2 members. */
export type Split = (group: readonly Member[], retries: number) => Promise<void>

/** The settle steps a landing re-enters inside its own turn. */
export interface SettleSteps {
  readonly solve: (
    group: readonly Member[],
    retries: number,
    regate?: ReturnType<GroupGates['regateOf']>,
  ) => Promise<void>
  readonly bisect: Split
  readonly settleFail: (res: GroupGate, retries: number) => Promise<void>
}

export function createLandGroup(
  d: SettleSteps & {
    readonly repo: string
    readonly opts: BatchOpts
    readonly rawOpts: RawBatchOpts
    /** Read at use: other groups' gates and nested landings change it while this landing awaits. */
    readonly state: RunState
    readonly lockFile: string
    /** This run's id in the decision ledger. */
    readonly batchId: string
    readonly timing: LandingTiming
    readonly publisher: Made<typeof createLandingPublisher>
    readonly buildCache: BuildCache
    readonly now: () => number
    readonly say: (line: string) => void
    readonly set: SetRow
    readonly fault: FaultRow
    /** Notes the tickets as being landed, or says which may not publish (merge-batch-run-state.mts). */
    readonly beginPublish: (tickets: readonly Member[]) => ReadonlyMap<string, string> | null
    readonly endPublish: () => void
    readonly landedBase: () => string
    readonly blockRed: (group: readonly Member[], ctx: string) => void
    /** Reads the lock file on every call (--clear-red-lock-if). */
    readonly waiverNow: () => RedLockSnapshot | null
    /** The preflight of members on a base: the ones that may gate there. */
    readonly admit: Preflight['admit']
    readonly postGateChecks: GroupGates['postGateChecks']
    readonly regateOf: GroupGates['regateOf']
    readonly clearNote: (group: readonly Member[], baseSha: string) => void
    /** A landing check failed on `tip`: it will never land (the speculative train drops what is stacked on it). */
    readonly tipRefused: (tip: string) => void
    readonly opusCleared: ReadonlyMap<string, string>
    readonly revParse: (repo: string, ref: string) => string
    /** merge-batch-landing.mts `fastForward`. */
    readonly moveBase: typeof fastForward
  },
): Land {
  const {
    repo,
    opts,
    rawOpts,
    state,
    lockFile,
    batchId,
    timing,
    publisher,
    buildCache,
    now,
    say,
    set,
    fault,
    beginPublish,
    endPublish,
    landedBase,
    blockRed,
    waiverNow,
    admit,
    postGateChecks,
    regateOf,
    clearNote,
    tipRefused,
    opusCleared,
    revParse,
    moveBase,
  } = d
  const { solve, bisect, settleFail } = d
  const opusNote = (b: Member) => (opusCleared.has(b.sha) ? `; opus=${opusCleared.get(b.sha)}` : '')
  // lib serialLanding: concurrent gates (eject lead + riders, split halves, rolling groups) land one turn at a time.
  const land = serialLanding(landNow)
  async function landNow(res: GroupGate, externalRetries: number): Promise<void> {
    let external = false
    if (!opts.dryRun) {
      const actual = landedBase()
      if (actual !== state.base) {
        state.base = actual
        external = true
      } // someone else pushed while we gated
    }
    // A refused tip lands on no base: its failed check settles it below on the base it was built on, like a red gate's
    // log. Another gate on the moved base would only run into the same check again.
    if (res.baseSha !== state.base && !res.refused) {
      // base moved since this tip was built: re-merge + re-gate (never land an ungated tree)
      await res.checks?.stop()
      if (!external) return solve(res.group, externalRetries, regateOf(res, 'own_sibling')) // our own sibling landing
      if (externalRetries <= 0) {
        for (const b of res.group)
          set(
            b.name,
            'BASE_MOVED',
            b.sha,
            `${opts.base} kept moving (${short(state.base)}); re-run`,
          )
        return
      }
      return solve(res.group, externalRetries - 1, regateOf(res, 'external_base_move'))
    }
    const branches = res.group.map(b => b.name),
      rec = res.timing
    // The checks started beside the gate count only for this exact (base, tip, members); a reused speculative tip or a
    // failed pre-start re-runs them here. The kernel review verdict is consulted first.
    const { kr, lc } = await timing.timeAsync(rec, 'post_gate', async () => {
      const pre = await res.checks?.settled
      const same =
        pre && pre.baseSha === res.baseSha && pre.tip === res.tip && pre.refs === branches.join(',')
      return same ? pre : postGateChecks(res.baseSha, res.tip, res.group, rec)
    })
    const review = reviewOutcome(kr)
    switch (review.kind) {
      case 'pass':
        break
      case 'infra_fault': {
        // the review never ran: fail-closed (no landing) but transient -> re-queue, never blame
        const note = `landing tip ${short(res.tip)} on ${short(res.baseSha)}: R3-05 review never ran (infra fault): ${review.detail}`
        fault(
          res.group.filter(b => !b.carry),
          'landing_review',
          review.fault,
          note,
        )
        return
      }
      case 'violation': {
        tipRefused(res.tip)
        const tickets = res.group.filter(b => !b.carry)
        const note = `landing tip ${short(res.tip)} on ${short(res.baseSha)}: ${review.note || 'R3-05 review required'}`
        if (tickets.length === 1) {
          set(tickets[0].name, 'BLOCKED_KERNEL_REVIEW', tickets[0].sha, note)
          return
        }
        // The preflight of the base it lands on, told what this tip makes kernel, says who leaves and settles those; the
        // others go on together.
        say(`merge-batch: ${note}; asking each of ${tickets.length} members again`)
        const carry = res.group.filter(b => b.carry)
        const ready = await admit(tickets, carry[0]?.sha ?? state.base, res.tip)
        if (!ready.length) return
        // Everybody passes there: only this composition is refused, so the group gets smaller instead.
        if (ready.length === tickets.length) return bisect(ready, externalRetries)
        return solve([...carry, ...ready], externalRetries)
      }
      default:
        assertNever(review)
    }
    // Main's own broken container cases block nobody, once the ordinary gate has passed on this very tip.
    const known = !lc.ok && lc.fault === 'known_red' && res.pass ? lc.known : []
    // A landing fault takes the gate-failure path (MAIN_RED / transient classification); then the members with container
    // tests settle before the rest gates, or all split down to solo runs (merge-batch-settle-red.mts `settleRefusedTip`):
    // every re-landing group strictly shrinks. Each part runs its own suites, so the split needs no more than the first
    // failed one.
    if (!lc.ok && !known.length) {
      if (lc.fault !== 'infra') tipRefused(res.tip)
      return settleFail(
        {
          ...res,
          refused: false,
          group: res.group.filter(b => !b.carry),
          logPath: lc.logPath,
          landingFault: lc.reason,
          outcome:
            lc.fault === 'infra'
              ? faultOutcome('setup', lc.reason)
              : { kind: 'violation', note: lc.reason },
        },
        externalRetries,
      )
    }
    // Only checks run again here could pass now; the gate that was ended for the failed ones proved nothing.
    if (res.refused) {
      const note = `landing tip ${short(res.tip)}: its gate was ended for a failed landing check that passed since`
      fault(
        res.group.filter(b => !b.carry),
        'gate',
        'no_verdict',
        note,
      )
      return
    }
    // Check for a new red lock. The flock'd fast-forward checks again before stamping the tip.
    if (!opts.dryRun && existsSync(lockFile) && !isWaivedRedLock(lockFile, waiverNow())) {
      blockRed(res.group, 'main became locked red while the gate ran')
      return
    }
    if (opts.dryRun) {
      state.base = res.tip
      clearNote(res.group, res.baseSha)
      for (const b of res.group)
        set(b.name, 'WOULD_MERGE', res.tip, `dry-run tip ${short(res.tip)}${opusNote(b)}`)
      return
    }
    // Flocked prepare (red lock / CAS / ff-feasibility / stamp) -> push -> local follow: origin never moves on a refusal.
    const tickets = res.group.filter(b => !b.carry)
    // A ticket dropped, superseded or held while its batch gated never lands: the queue is read again under its lock, and
    // the tickets noted there as being landed, so no drop, hold or new head is accepted between that read and the end of the push.
    const gone = beginPublish(tickets)
    if (gone === null) return
    if (gone.size) {
      for (const b of tickets.filter(t => gone.has(t.name))) {
        say(
          `PUBLISH_SKIPPED_DROPPED branch=${b.name} sha=${short(b.sha)} tip=${short(res.tip)} (${gone.get(b.name)})`,
        )
        set(
          b.name,
          'DROPPED',
          b.sha,
          `${gone.get(b.name)} while gating tip ${short(res.tip)}; not published`,
        )
      }
      const rest = res.group.filter(b => b.carry || !gone.has(b.name))
      return rest.some(b => !b.carry) ? solve(rest, externalRetries) : undefined
    }
    const landing = {
      group: state.landings + 1,
      sha: res.tip,
      branches: tickets.map(b => b.name),
      passedAt: res.passedAt,
    }
    state.publishing = rec
    const publish = () =>
      publisher.land(landing, stage =>
        timing.time(rec, 'ff', () =>
          moveBase(
            repo,
            opts.base,
            res.baseSha,
            res.tip,
            `batch [${branches.join(',')}]`,
            lockFile,
            waiverNow(),
            stage,
          ),
        ),
      )
    let out: ReturnType<typeof publish>
    try {
      out = timing.time(rec, 'publish', publish)
    } finally {
      endPublish()
    }
    if (out.kind === 'rejected') {
      const carry = { name: `origin/${opts.base}`, sha: out.originTip, carry: true } // origin's landings ride first
      if (externalRetries > 0) {
        return solve(
          [carry, ...tickets],
          externalRetries - 1,
          regateOf(res, 'ff_base_moved', { to: carry.sha, sameGroup: false }),
        )
      }
      for (const b of tickets)
        set(
          b.name,
          'BASE_MOVED',
          b.sha,
          `origin/${opts.base} kept moving (${short(carry.sha)}); re-run`,
        )
      return
    }
    if (out.kind === 'landed') {
      state.base = res.tip
      state.behind = out.localLag !== ''
      state.landings += 1
      timing.landed({
        group: state.landings,
        sha: res.tip,
        branches: landing.branches,
        phases: rec,
        logPath: res.logPath,
      })
      buildCache.promote(res.tip)
      clearNote(res.group, res.baseSha)
      const at = { baseSha: res.baseSha, batchId, branches: landing.branches }
      reportKnownRed({ known, ...at, now: new Date(now()).toISOString(), say })
      // GENERALIZED-LANDING-BUS: main-landings.jsonl + detached subscribers (fail-open; origin's carried landings excluded).
      announceMainLanding(
        {
          repo,
          base: opts.base,
          oldSha: res.group.find(b => b.carry)?.sha ?? res.baseSha,
          newSha: res.tip,
          tickets: tickets.map(b => ({
            name: b.name,
            sha: b.sha,
            priority: entryPriority({ priority: rawOpts.priorities?.[b.name] }),
          })),
          mergedAt: new Date(now()).toISOString(),
        },
        mainLandingPathsIn(opts.queueDir),
      )
      const note = `${res.host ? `gate@${res.host}` : 'gated'}; batch of ${res.group.length}${res.flakyNote ? `; ${res.flakyNote}` : ''}`
      const lag = out.localLag ? `; local ${opts.base} lags origin (${out.localLag})` : ''
      for (const b of res.group) set(b.name, 'MERGED', res.tip, `${note}${opusNote(b)}${lag}`)
      return
    }
    if (out.kind === 'content_refused' && tickets.length > 1)
      return bisect(tickets, externalRetries) // isolate: strictly shrinks
    if (out.kind === 'content_refused' || out.kind === 'not_published') {
      // lone content member / origin-wide outage or infra
      const o: FaultOutcome =
        out.kind === 'content_refused' ? { kind: 'violation', note: out.note } : out.outcome
      if (o.kind === 'violation') {
        for (const b of tickets) set(b.name, 'FF_FAILED', b.sha, o.note)
        return
      }
      fault(tickets, 'landing_push', o.fault, o.detail, { status: 'FF_FAILED' })
      return
    }
    const ff = out.ff
    if (ff.status === 'BLOCKED_RED_MAIN') {
      blockRed(res.group, 'main became locked red during the fast-forward')
      return
    }
    if (ff.status === 'BASE_MOVED' && externalRetries > 0 && !state.behind) {
      state.base = ff.current || revParse(repo, opts.base)
      return solve(res.group, externalRetries - 1, regateOf(res, 'ff_base_moved'))
    }
    if (ff.status === 'FF_FAILED') {
      // The gate passed; this host's repo refused the ref update (ref lock busy, stamp or worktree): no member's fault.
      fault(tickets, 'landing_ref', 'setup', ff.reason, { status: 'FF_FAILED' })
      return
    }
    for (const b of res.group) set(b.name, ff.status, b.sha, `${opts.base} moved during gate`)
  }
  return land
}
