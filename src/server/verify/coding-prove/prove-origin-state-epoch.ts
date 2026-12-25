/**
 * Origin state-epoch restore ledger (C59 restore custody): the run's single record of which principals left a
 * wire-served state change (a self-grant) open on an origin, and whether the round's own `afterEach` restore was
 * verified on the wire afterwards.
 *
 * - `open`: a settlement observed a served grant -> the principal's epoch on `(origin, principal)` is `pending_restore`
 *   (keyed by its C50 custody anchor once one is known; an anchor is never dropped), citing the exchange whose served
 *   grant first opened it and stamped with a run-monotonic open ordinal (PGI W0-5 `PriorGrantEpochFact`).
 * - `scheduleRestoreVerification`: the round's host re-probe is queued at the round's restore slot (cleanups run LIFO):
 *   after every script `afterEach` restore, yet BEFORE the host teardown the sandbox registered at round open (the
 *   revocation / handshake jar releases, sockets, pages), still under the round's exclusive origin lease. A re-probe
 *   on a released jar could read a stale denial as a verified restore; an unpinned round never verifies (fail closed).
 * - A restore closes the epoch only when `G` denies the principal again AND the principal's self read is still served
 *   AND no other epoch was opened on the key since the restore was scheduled. Anything else quarantines the key.
 * - Quarantine is sticky for the run: a later verified restore never re-admits a principal whose earlier restore failed
 *   (fail closed: the kernel's prior-run grant veto keeps it, and its stale denial witnesses stay dropped).
 *
 * One ledger per universe ({@link roundEpochLedgerOf}): the host core's for the live target, and a forked proof round's
 * own, dropped with its fork. Every fork is a fresh copy of the frozen `S_0`, so a grant served on one never reaches the
 * live target or another fork, and a live grant never reaches a fork.
 *
 * Concurrent rounds (several workers on one host core) share the ledger: each scheduled restore holds a ticket, and a
 * key closes only once every outstanding ticket on it verified and no epoch was opened after the latest ticket.
 */
import { isHttpAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import type { PriorGrantEpochFact } from '../../kernel/support/prior-grant-epoch.ts'
import { assertNever } from '../../run-status.ts'
import type { RoundForkLedger } from './prove-fork-round-ledger.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import type {
  PrincipalCustodyAnchor,
  PrincipalEpochLedgerPort,
} from './prove-self-grant-settlement.ts'

/** Why a restore failed to close a principal's epoch (the quarantine cause). */
export type RestoreFailure =
  | 'gate_still_served'
  | 'principal_not_alive'
  | 'liveness_unverifiable'
  | 'alive_reprobe_failed'
  | 'gate_reprobe_failed'

/** Failures after `G` denied the principal again: the restore may have bricked / revoked it (unverifiable role). */
function gateDeniedFailure(failure: RestoreFailure): boolean {
  switch (failure) {
    case 'principal_not_alive':
    case 'liveness_unverifiable':
    case 'alive_reprobe_failed':
      return true
    case 'gate_still_served':
    case 'gate_reprobe_failed':
      return false
    default:
      return assertNever(failure)
  }
}

/** The epoch's grant citation: the exchange whose served grant first opened it, and its run-wide open ordinal. */
interface EpochCitation {
  readonly grantExchangeId: string
  readonly openOrdinal: number
}

type EpochState = EpochCitation &
  (
    | {
        readonly kind: 'pending_restore'
        readonly anchor: PrincipalCustodyAnchor | null
        /** Bumped by every `open`; `covered` = the generation the latest restore ticket was taken at. */
        readonly generation: number
        readonly covered: number
        readonly tickets: number
      }
    | {
        readonly kind: 'quarantined'
        readonly anchor: PrincipalCustodyAnchor | null
        readonly cause: RestoreFailure
      }
  )

/** One scheduled restore verification on `(origin, principal)`. */
interface RestoreTicket {
  readonly origin: string
  readonly principal: string
}

/** Result of settling one restore ticket. */
export type RestoreSettlement =
  | { readonly kind: 'closed' }
  | { readonly kind: 'held_open' }
  | { readonly kind: 'quarantined'; readonly by: 'custody_anchor' | 'persona' }

/**
 * `(origin, principal)` epoch ledger of one universe: the live target's is dropped with its prove host core, a fork's
 * with its round. Bounded by the run's configured persona set times its allowed origins.
 */
export class OriginStateEpochLedger {
  private readonly byOrigin = new Map<string, Map<string, EpochState>>()
  private readonly onCounter: (name: string) => void
  /** Run-monotonic open counter: each epoch keeps the ordinal of the open that created it. */
  private opened = 0

  constructor(onCounter: (name: string) => void) {
    this.onCounter = onCounter
  }

  private keyed(origin: string): Map<string, EpochState> {
    let ledger = this.byOrigin.get(origin)
    if (!ledger) this.byOrigin.set(origin, (ledger = new Map()))
    return ledger
  }

  /**
   * Open (or re-open) the principal's epoch on the served grant `grantExchangeId`; a quarantined key stays quarantined,
   * an anchor already recorded stays, and the epoch keeps the citation of the grant that first opened it.
   */
  open(
    origin: string,
    principal: string,
    anchor: PrincipalCustodyAnchor | null,
    grantExchangeId: string,
  ): void {
    const ledger = this.keyed(origin)
    const prev = ledger.get(principal)
    if (prev?.kind === 'quarantined') {
      if (prev.anchor === null && anchor !== null) ledger.set(principal, { ...prev, anchor })
      return
    }
    ledger.set(principal, {
      grantExchangeId: prev?.grantExchangeId ?? grantExchangeId,
      openOrdinal: prev?.openOrdinal ?? ++this.opened,
      kind: 'pending_restore',
      anchor: prev?.anchor ?? anchor,
      generation: (prev?.generation ?? 0) + 1,
      covered: prev?.covered ?? 0,
      tickets: prev?.tickets ?? 0,
    })
  }

  /**
   * Every epoch on `origin` not verified closed (pending or quarantined: fail closed), in host open order, each citing
   * the grant exchange that opened it.
   */
  openEpochs(origin: string): readonly PriorGrantEpochFact[] {
    return [...(this.byOrigin.get(origin)?.entries() ?? [])]
      .map(([principal, e]) => ({
        principal,
        grantExchangeId: e.grantExchangeId,
        openOrdinal: e.openOrdinal,
      }))
      .sort((x, y) => x.openOrdinal - y.openOrdinal)
  }

  /** Take a restore ticket on the principal's epoch (opening it on the probe's served grant if absent). */
  private beginRestore(origin: string, principal: string, grantExchangeId: string): RestoreTicket {
    this.open(origin, principal, null, grantExchangeId)
    const ledger = this.keyed(origin)
    const cur = ledger.get(principal)
    if (cur?.kind === 'pending_restore')
      ledger.set(principal, { ...cur, covered: cur.generation, tickets: cur.tickets + 1 })
    return { origin, principal }
  }

  /** Settle one restore ticket: `null` = verified restore, else the failure that quarantines the key. */
  private settleRestore(t: RestoreTicket, failure: RestoreFailure | null): RestoreSettlement {
    const ledger = this.keyed(t.origin)
    const cur = ledger.get(t.principal)
    if (cur === undefined) return { kind: 'closed' }
    const by = cur.anchor ? 'custody_anchor' : 'persona'
    if (cur.kind === 'quarantined') {
      this.onCounter('coding_prove.state_epoch.quarantine_held')
      return { kind: 'quarantined', by }
    }
    if (failure !== null) {
      const { grantExchangeId, openOrdinal, anchor } = cur
      ledger.set(t.principal, {
        kind: 'quarantined',
        anchor,
        cause: failure,
        grantExchangeId,
        openOrdinal,
      })
      this.onCounter(`coding_prove.state_epoch.quarantined.${failure}`)
      return { kind: 'quarantined', by }
    }
    const tickets = Math.max(0, cur.tickets - 1)
    // Close only once every outstanding ticket verified and no epoch was opened after the latest ticket was taken.
    if (tickets === 0 && cur.generation === cur.covered) {
      ledger.delete(t.principal)
      this.onCounter('coding_prove.state_epoch.restore_verified')
      return { kind: 'closed' }
    }
    ledger.set(t.principal, { ...cur, tickets })
    this.onCounter('coding_prove.state_epoch.held_open')
    return { kind: 'held_open' }
  }

  /**
   * Queue the round's restore verification at its pinned restore slot ({@link pinRestoreVerificationSlot}): each probe
   * replays `G` then the principal's self read as the principal, closing or quarantining its epoch
   * ({@link settleRestore}). An unpinned round leaves every ticket outstanding: the epochs stay open (fail closed).
   */
  scheduleRestoreVerification(
    deferred: RoundState['deferred'],
    origin: string,
    probes: readonly GrantRestoreProbe[],
    reprobe: GrantRestoreReprobe,
  ): void {
    if (probes.length === 0) return
    const tickets = probes.map(p => this.beginRestore(origin, p.principal, p.grantExchangeId))
    const failed = (leg: string) => (err: unknown) => {
      this.onCounter(`coding_prove.self_grant.restore_${leg}_failed.${errorCodeOf(err)}`)
      return null
    }
    const slot = RESTORE_SLOTS.get(deferred)
    if (slot === undefined) {
      this.onCounter('coding_prove.state_epoch.restore_slot_unpinned')
      return
    }
    // Cleanups run LIFO: the slot entry runs after every later (script) entry and before the host's round-open teardown.
    deferred.splice(slot, 0, async () => {
      for (const [i, p] of probes.entries()) {
        const failure = await this.restoreFailureOf(p, reprobe, failed)
        if (failure === null) this.onCounter('coding_prove.self_grant.restore_verified')
        else if (gateDeniedFailure(failure))
          this.onCounter('coding_prove.self_grant.restore_principal_not_alive')
        const out = this.settleRestore(tickets[i]!, failure)
        if (out.kind === 'quarantined')
          this.onCounter(`coding_prove.self_grant.principal_quarantined.${out.by}`)
      }
    })
  }

  private async restoreFailureOf(
    p: GrantRestoreProbe,
    reprobe: GrantRestoreReprobe,
    failed: (leg: string) => (err: unknown) => null,
  ): Promise<RestoreFailure | null> {
    const gate = await reprobe(p.gate, p.persona).then(re => re, failed('reprobe'))
    if (gate === null) return 'gate_reprobe_failed'
    const denied =
      gate.actorPersona === p.persona &&
      isHttpAuthDenied(gate.status) &&
      (p.deniedStatus === null || gate.status === p.deniedStatus)
    if (!denied) return 'gate_still_served'
    if (p.alive === null) return 'liveness_unverifiable'
    const alive = await reprobe(p.alive, p.persona).then(re => re, failed('alive'))
    if (alive === null) return 'alive_reprobe_failed'
    return alive.actorPersona === p.persona && isHttp2xx(alive.status)
      ? null
      : 'principal_not_alive'
  }
}

/**
 * One principal's restore custody leg: `G` replayed as the session the grant was served to, then an id-free self read
 * as that session. `principal` keys the epoch (a round login generation's vault persona); `persona` is the session
 * that read the grant (the generation itself): a session-baked role is only ever re-denied on the session it rides.
 */
export interface GrantRestoreProbe {
  /** The epoch's principal: the vault persona whose `(origin, principal)` epoch the grant opened. */
  readonly principal: string
  /** The session the wire served the grant to; every restore re-probe rides it (never the pre-grant `C_0`). */
  readonly persona: string
  /** The principal's post-write read of `G` the wire served 2xx (the grant the epoch cites). */
  readonly grantExchangeId: string
  /** `G` as the principal: its recorded pre-grant denial, else its served post-write read of `G` (replayed verbatim). */
  readonly gate: RecordedProveExchange
  /** The pre-grant denial status `G` must answer again (`null`: none recorded, any 401 / 403 re-denies). */
  readonly deniedStatus: number | null
  /** The round's id-free self read, replayed as the principal (`null`: none recorded, liveness unverifiable). */
  readonly alive: RecordedProveExchange | null
}

/** Host replay of a recorded exchange as `persona` (the restore re-probe transport). */
export type GrantRestoreReprobe = (
  src: RecordedProveExchange,
  persona: string,
) => Promise<RecordedProveExchange>

/** What a host core's live ledger is keyed on and counts through. */
type EpochLedgerCore = Pick<ProveHostCore, 'onCounter'>

const LEDGERS = new WeakMap<EpochLedgerCore, OriginStateEpochLedger>()

/** Per-round restore slot: the `deferred` length once the sandbox registered its round-open host teardown. */
const RESTORE_SLOTS = new WeakMap<RoundState['deferred'], number>()

/**
 * Pin the round's restore slot right after its sandbox opened (before any script ran): every cleanup registered so far
 * is host teardown (jar / session releases, sockets, pages) that must run AFTER the restore verification.
 */
export function pinRestoreVerificationSlot(state: Pick<RoundState, 'deferred'>): void {
  RESTORE_SLOTS.set(state.deferred, state.deferred.length)
}

/** The live target's run-scoped epoch ledger (created on first use, dropped with the core). */
export function originStateEpochLedgerOf(core: EpochLedgerCore): OriginStateEpochLedger {
  let ledger = LEDGERS.get(core)
  if (!ledger) LEDGERS.set(core, (ledger = new OriginStateEpochLedger(n => core.onCounter?.(n))))
  return ledger
}

/**
 * The epoch ledger of the universe the round's wire is committed to, paired with `roundRoleWitnessesOf`: a forked proof
 * round reads and opens its own fork's; every other round the live target's.
 */
export function roundEpochLedgerOf(
  core: EpochLedgerCore,
  { universe }: Pick<RoundForkLedger, 'universe'>,
): OriginStateEpochLedger {
  switch (universe.kind) {
    case 'prove_auto_fork':
    case 'fork_settling':
      return universe.epochs
    case 'uncommitted':
    case 'live':
    case 'twins_live':
    case 'fork_scope':
    case 'explore_fork':
    case 'fork_spent':
      return originStateEpochLedgerOf(core)
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

/**
 * The shared denial ledger's epoch seam for one settling principal: a confirmed grant `M` opens the persona's epoch on
 * the origin under its C50 `principalSelfIdentity` anchor (never a credential key), citing `M`.
 */
export function principalEpochLedgerOf(
  ledger: OriginStateEpochLedger,
  persona: string,
): PrincipalEpochLedgerPort {
  return {
    invalidatePrincipalEpoch: (anchor, origin, grantExchangeId) =>
      ledger.open(origin, persona, anchor, grantExchangeId),
  }
}

/**
 * The prior-run grant epochs of `ledger`'s universe on `origin`, in host open order: every persona whose grant was never verified
 * restored (quarantined, or a restore re-probe that never completed: fail closed), citing the grant exchange. Fed to
 * the C59 kernels' grant veto and used to drop the persona's stale denial witnesses.
 */
export function priorRunGrantEpochFacts(
  ledger: OriginStateEpochLedger,
  origin: string,
): readonly PriorGrantEpochFact[] {
  return ledger.openEpochs(origin)
}

/**
 * Restore custody of a wire-served grant (a confirmed round, or ANY round whose post-write read of `G` came back 2xx,
 * whatever the kernel ruled): keep each principal's epoch open, then re-probe as the LAST cleanup of the round, after
 * the script's `afterEach` restores and before the exclusive lease releases ({@link OriginStateEpochLedger}).
 */
export function holdQuietWindowUntilRestored(
  ledger: OriginStateEpochLedger,
  state: Pick<RoundState, 'deferred'>,
  origin: string,
  probes: readonly GrantRestoreProbe[],
  reprobe: GrantRestoreReprobe,
): void {
  ledger.scheduleRestoreVerification(state.deferred, origin, probes, reprobe)
}

function errorCodeOf(err: unknown): string {
  const raw = (err as { code?: unknown; reasonCode?: unknown } | null) ?? null
  const code = raw?.reasonCode ?? raw?.code
  // @syntactic-regex: rfc RFC 9110 §5.6.2 tchar subset `[A-Za-z0-9_]` — wire-safe counter-name token, not a semantic classifier
  return typeof code === 'string' && /^[a-z0-9_]+$/i.test(code) ? code : 'error'
}
