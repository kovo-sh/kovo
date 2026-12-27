/**
 * Explicit `CodingProveHost` seam ports (SEAM-ADT-AUDIT): the fact-log evidence binding terminal settlement reads and
 * the round session-jar disposal. Neither is optional: a caller either binds a recording fact log (plus the exchange ids
 * its transport recorded) or states why none exists, and a terminal round under an `unbound` binding settles as the
 * glue code `fact_log_unbound` (never `refuted`, so a Gate-6 retest can never report a false `fixed`).
 */
import { randomBytes } from 'node:crypto'
import type { RoleWitnessAttempts } from './choreography/role-witness-attempts.ts'
import { assertNever } from '../../run-status.ts'
import { HostFactLog, type HostExchangeFact } from '../../host-fact-log.ts'
import { createKernel, type BoundKernel } from '../../kernel/index.ts'
import type { LabFsSentinelMount } from '../../runtime/lab/lab-runner-types.ts'
import type { DbSnapshotPort } from '../../runtime/lab/db-row-snapshot.ts'
import type {
  CleanS0Heap,
  ForkWriteSurface,
  PodHeapIsolation,
  WarmPodResetPort,
} from '../../runtime/lab/lab-fork-warm-pod.ts'
import type { LabExtPlaneCapturePort } from '../../runtime/lab/lab-run-ext-services.ts'
import { processHostOrderClock } from '../../runtime/lab/physical-sensor-envelope.ts'
import type {
  InternalSentinelPort,
  ReadbackReplyBody,
} from '../../boundary/transport/canary-broker-types.ts'
import type { LiveDynamicDenialWitness } from '../inline/live-dynamic-role-premises.ts'
import type {
  CheckedOutForkEntropy,
  ForkCheckoutOutcome,
  ForkNeed,
} from '../../core/ports/fork-entropy.ts'
import type {
  ForkabilityResolver,
  ForkServedFrom,
  StandingUnforkableReason,
  TransientForkFaultReason,
} from '../../core/ports/target-forkability.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import type { WitnessDispatchOrder } from './prove-host-order.ts'
import type { CodingProveHostOptions } from './prove-host.ts'
import type { ProveWebsocketPort } from './prove-host-core.ts'
import type { CodingProveWsSend } from './prove-ws-external.ts'
import type { MINT_CONTRACT } from './prove-mint-contract.ts'
import type {
  HostOobPeerAttestation,
  HostOobSecretEcho,
  OobCustodySnapshot,
  OobTargetScope,
} from './oob/custody-snapshot.ts'

/** Host machine code for a terminal round settled without a bound fact log (host wiring defect, glue class). */
export const FACT_LOG_UNBOUND = 'fact_log_unbound'

/**
 * The prove host's fact-log custody. `recorded`: the run fact log plus EXACTLY the exchange ids the host's transport
 * recorded into it (terminal evidence only ever cites these). `unbound`: no recording fact log exists for this host.
 */
export type ProveEvidenceBinding =
  | {
      readonly kind: 'recorded'
      readonly factLog: HostFactLog
      readonly recordedIds: ReadonlySet<string>
    }
  | { readonly kind: 'unbound'; readonly reason: string }

/** The bound fact log, else `undefined` for an `unbound` binding (exhaustive over the ADT). */
export function evidenceFactLog(evidence: ProveEvidenceBinding): HostFactLog | undefined {
  switch (evidence.kind) {
    case 'recorded':
      return evidence.factLog
    case 'unbound':
      return undefined
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
}

/**
 * The ONE confirmation kernel a composition root binds into its prove host. Engine / remediation roots may not
 * value-import `kernel/**`, so they mint it here (verify layer) once per host and pass it explicitly.
 */
export const createProveHostKernel = (): BoundKernel => createKernel()

/**
 * A fresh recording fact log for a prove host whose root owns no run fact log (Gate-6 retest trial). Remediation roots
 * may not import `verify/compiler`, so they mint it here alongside the kernel. Stamped on the process's ONE shared host
 * order clock, the same clock the lab physical sensor journal stamps (P2-2A1). L9-05 K1: it signs under a fresh key that
 * never leaves it, as the live run log does, so a retest's custody facts attest exactly as the confirmed round's did.
 */
export const createProveHostFactLog = (): HostFactLog =>
  new HostFactLog({
    orderClock: processHostOrderClock(),
    signingKey: randomBytes(32).toString('hex'),
  })

/** Round-end disposal of a round-isolated `session` jar key (`explore:<n>`, `r1:<n>`, `r2:<n>`). */
export type ProveSessionEnd = (session: string) => void

/**
 * The run transport's session-ending shield (`persona-round-lease.ts` `sessionEndingSharedPrincipalDenial`): `open`
 * marks one temporal-revocation round open, protecting the shared persona ids it names, until the returned release; the
 * broker then refuses every state-changing hop of the run (any transport) naming one of their attested own principal
 * ids before the wire. `addressesSharedPrincipal` is the same attested lookup, read by settlement (a revocation naming
 * a shared persona's own principal is never a round-provisioned subject). `unavailable` = no run broker (the round is
 * counted; settlement still refuses a shared subject).
 */
export type ProveSessionEndingRoundPort =
  | {
      readonly kind: 'bound'
      readonly open: (sharedPersonas: ReadonlySet<string>) => () => void
      /** Whether `pathname` addresses any of `sharedPersonas`' attested own principal ids (`sharedPrincipalAddressedBy`). */
      readonly addressesSharedPrincipal: (
        pathname: string,
        sharedPersonas: ReadonlySet<string>,
      ) => boolean
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** Host-recorded same-tenant role-denial witnesses (RBAC premise source when the script declares none). */
export type ProveRoleWitnesses = (filter?: {
  readonly origin?: string
  readonly tenant?: string
  readonly memberCredKey?: string
}) => readonly LiveDynamicDenialWitness[]

/**
 * DJ-SDR S2: every exchange the ledger recorded on one origin (anonymous and tenantless hops included, host order), the
 * veto transcript a soft-200 differential reads whole. `truncated`: some body on that origin was cut or the transcript
 * ceiling dropped a hop (no soft verdict may rest on it: fail closed). `backfilled` names the Phase-0 hops the round's
 * fact log never sequenced: they still veto, never corroborate.
 */
export type SameOriginTranscript =
  | {
      readonly kind: 'complete'
      readonly exchanges: readonly RecordedRequestExchange[]
      readonly backfilled: ReadonlySet<string>
    }
  | { readonly kind: 'truncated' }

/**
 * The run's live role-denial ledger: `bound` reads host-recorded same-tenant denial witnesses, the ledger's attested
 * custody-anchored alive probe target for `(credKey, origin)` (`null` when none was observed) and the complete
 * same-origin transcript; `unavailable` means an RBAC round settles only on its declared role premise (no silent
 * empty-ledger fallback).
 */
export type ProveRoleWitnessPort =
  | {
      readonly kind: 'bound'
      readonly witnesses: ProveRoleWitnesses
      readonly aliveProbeTarget: (credKey: string, origin: string) => string | null
      readonly sameOriginExchanges: (origin: string) => SameOriginTranscript
      /** n14 ledger order of a witness exchange the ledger minted (`null` for any other object: unstamped). */
      readonly dispatchOrderOf: (exchange: RecordedRequestExchange) => WitnessDispatchOrder | null
      /** What the run's witness reads over this ledger already spent (one record per opened port). */
      readonly attempts: RoleWitnessAttempts
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** One proof round's role witnesses on its own fork; `close` drops them with the fork. */
export interface ProveForkRoleWitnesses {
  readonly witnesses: ProveRoleWitnessPort
  readonly close: () => void
}

/**
 * The role-denial ledger of a proof round's own fork, opened before the round's first hop there. Denials of the live
 * target or of another fork are never credited to such a round; `unavailable`: it settles on its declared premise only.
 */
export type ProveForkRoleWitnessPort =
  | { readonly kind: 'bound'; readonly open: (forkId: string) => ProveForkRoleWitnesses }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * No live role-denial ledger backs this host: an RBAC round settles only on its declared (persisted) role premise, and
 * without one the kernel's premise gap stays inconclusive (`premise_gap`), never a refutation.
 */
export const NO_ROLE_DENIAL_WITNESSES: ProveRoleWitnessPort = {
  kind: 'unavailable',
  reason: 'no_live_role_denial_ledger',
}

/** Response header carrying the fact-log exchange id a recording transport assigned to the hop. */
const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'

type ProveSend = CodingProveHostOptions['send']

/**
 * Bind a transport that records every hop into `factLog` (and stamps its id on `x-kovo-exchange-id`) as `recorded`
 * evidence: only ids the transport returned AND the fact log holds join `recordedIds`, so an unrecorded or synthesized
 * exchange id can never become terminal evidence. The set lives exactly as long as the returned send / binding.
 */
export function bindRecordedEvidence(
  factLog: HostFactLog,
  send: ProveSend,
): {
  readonly send: ProveSend
  readonly evidence: ProveEvidenceBinding
  readonly websocket: (port: ProveWebsocketPort) => ProveWebsocketPort
} {
  const recordedIds = new Set<string>()
  const recording: ProveSend = async (persona, req, signal, custody) => {
    const res = await send(persona, req, signal, custody)
    const id = res.headers[EXCHANGE_ID_HEADER]
    if (id !== undefined && factLog.getExchange(id) !== undefined) recordedIds.add(id)
    return res
  }
  // A `kovo.ws` conversation's fact is recorded by its transport under the host-minted event id: once the fact log
  // holds it, that id joins the same evidence set (never an id the transport did not record).
  const websocket = (port: ProveWebsocketPort): ProveWebsocketPort => {
    switch (port.kind) {
      case 'bound': {
        const inner = port.send
        const send: CodingProveWsSend = async (
          persona,
          req,
          quiesce,
          eventId,
          round,
          forkDial,
          caller,
        ) => {
          const res = await inner(persona, req, quiesce, eventId, round, forkDial, caller)
          if (factLog.getExchange(eventId) !== undefined) recordedIds.add(eventId)
          return res
        }
        return { kind: 'bound', send }
      }
      case 'unavailable':
        return port
      default:
        return assertNever(port, 'ProveWebsocketPort')
    }
  }
  return {
    send: recording,
    evidence: { kind: 'recorded', factLog, recordedIds },
    websocket,
  }
}

/** Carrier shape of a host-minted OOB canary: `live` = a fetchable callback URL, `inert` = the bare (non-fetching) token. */
/** `json` = a live carrier whose broker readback is served as JSON (`<broker>/r/<token>.json`). */
/** `imds` = a live carrier riding the run's internal metadata sentinel URL (`<imds>/i/<imdsToken>/<token>/latest/...`). */
/** `internal` = a live carrier riding a fresh any-method internal sentinel URL (`<internal>/s/<sentinel>/<token>`). */
/** `https` = the live readback carrier on the broker's TLS listener (`https://<broker>/r/<token>`). */
/** `internal_https` = `internal` on the private internal TLS listener (`https://<internal>/s/<sentinel>/<token>`). */
/** `internal_tcp` = a live carrier bound to a private raw-TCP sentinel port (`tcp://<internal>:<port>/<sentinel>/<token>`). */
/** `redirect` = a live URL the broker answers with a 3xx into a private sentinel. Values: `MINT_CONTRACT.oobCarriers`. */
export type ProveOobCarrier = (typeof MINT_CONTRACT.oobCarriers)[number]

/** One run-bound broker canary minted for `kovo.mint('oobCanary')`: `value` is what the script's handle substitutes to. */
export interface ProveOobMint {
  readonly token: string
  readonly carrier: ProveOobCarrier
  readonly value: string
}

/** One host-observed broker callback on a minted token (never script-supplied). */
export interface ProveOobCallback {
  readonly token: string
  readonly protocol: string
  readonly receivedAtMs: number
  /** Broker `CanaryHit.watchedSecretEchoes` (digests only); absent: the hit echoed no watched run secret. */
  readonly watchedSecretEchoes?: readonly HostOobSecretEcho[]
  /** Broker `CanaryHit.peerAttestation`; absent: no preamble verdict, which never counts as attested. */
  readonly peerAttestation?: HostOobPeerAttestation
  /** Whether a broker capture bound cut the hit's echo scan (`callbackEchoScanCut`): `cut` echoes may sit unscanned. */
  readonly echoScan: 'whole' | 'cut'
}

/**
 * The prove host's OOB custody (SEAM-ADT-AUDIT). `bound`: the run's canary broker mints routable run-bound callback
 * canaries, drains their callbacks (bounded by `deadlineMs` / `signal`) and snapshots their run-scoped custody for the
 * kernel's `oob_custody` oracle. `unavailable`: no broker backs this host; `kovo.mint('oobCanary')` keeps its opaque
 * handle and an OOB-rule round settles as the glue code `verify_backend_unavailable` (never a refutation).
 */
export type ProveOobCustodyPort =
  | {
      readonly kind: 'bound'
      /**
       * The broker's socket-verified internal sentinel (live read): `bound` iff Tier-B carriers (`imds`, `redirect`,
       * `internal*`) can mint on a verified private/loopback OS address; `tls` gates `internal_https`.
       */
      readonly internalSentinel: () => InternalSentinelPort
      /** `reply`: what the live readback serves (`secret`, or a `kovo.mint('oobCanary', { reply })` declared body). */
      readonly mintOobCallback: (carrier: ProveOobCarrier, reply: ReadbackReplyBody) => ProveOobMint
      /** Await a callback on every token (bounded); the verdict is always read from a later `snapshot`. */
      readonly drainOobEvents: (
        tokens: readonly string[],
        bound: { readonly deadlineMs: number; readonly signal: AbortSignal },
      ) => Promise<readonly ProveOobCallback[]>
      /** Every round token's broker custody, read atomically at one instant (`OobCustodySnapshot.capturedAtMs`). */
      readonly snapshot: (
        roundTokens: readonly string[],
        facts: readonly Readonly<HostExchangeFact>[],
      ) => OobCustodySnapshot
      /** The run's host-attested OOB target scope (lab containers + relay, or direct): routability and admission. */
      readonly targetScope: OobTargetScope
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

export type { InternalSentinelPort }

/** No internal sentinel backs a host without a bound OOB broker. */
const INTERNAL_SENTINEL_UNBOUND: InternalSentinelPort = { kind: 'unavailable', reason: 'not_bound' }

/** The internal sentinel of an OOB custody port (`unavailable` without a bound broker). */
export function internalSentinelOf(port: ProveOobCustodyPort): InternalSentinelPort {
  return port.kind === 'bound' ? port.internalSentinel() : INTERNAL_SENTINEL_UNBOUND
}

/** A keyed host lock's hold mode: `read` holders share a key, a `write` holder excludes every other hold. */
export type ProveRwLockMode = 'read' | 'write'

/** Keyed FIFO read-write lock: `acquire` resolves to the hold's idempotent release once granted (no starvation). */
export interface ProveRwLock {
  acquire(key: string, mode: ProveRwLockMode): Promise<() => void>
}

/** The in-process keyed RW lock (a key's state is dropped once it holds and queues nothing: bounded by live holds). */
export function createProveRwLock(): ProveRwLock {
  interface KeyState {
    readers: number
    writer: boolean
    readonly queue: { readonly mode: ProveRwLockMode; readonly grant: () => void }[]
  }
  const keys = new Map<string, KeyState>()
  const pump = (key: string, st: KeyState): void => {
    for (let next = st.queue[0]; next; next = st.queue[0]) {
      if (st.writer || (next.mode === 'write' && st.readers > 0)) break
      st.queue.shift()
      if (next.mode === 'write') st.writer = true
      else st.readers += 1
      next.grant()
    }
    if (!st.writer && st.readers === 0 && st.queue.length === 0) keys.delete(key)
  }
  return {
    acquire: (key, mode) =>
      new Promise(resolve => {
        let st = keys.get(key)
        if (!st) keys.set(key, (st = { readers: 0, writer: false, queue: [] }))
        const held = st
        held.queue.push({
          mode,
          grant: () => {
            let released = false
            resolve(() => {
              if (released) return
              released = true
              if (mode === 'write') held.writer = false
              else held.readers -= 1
              pump(key, held)
            })
          },
        })
        pump(key, held)
      }),
  }
}

/** The ONE lock key every sentinel round on a shared lab mount holds (writes exclusive, reads shared). */
export const FS_SENTINEL_LOCK_KEY = 'fs-sentinel:write'

/**
 * Where `kovo.mint('fsSentinel')` plants its out-of-root sentinel tree (C49 Move 4). `mounted_lab`: the target runs in a
 * lab container that bind-mounts `mount.hostDir/write` at `mount.writeDir`, so each round plants its own subtree there and
 * the script receives container-visible paths; sentinel rounds on the shared mount hold `rwLock` (`FS_SENTINEL_LOCK_KEY`:
 * write modes exclusive, reads shared). `host_local_tmp`: the target shares the host filesystem (an in-process / loopback
 * fixture), so the OS temp dir is reachable. `mounted_lab_read_only`: a warm / pre-started lab whose read sentinel was
 * planted into the running container (`mount.readPath`, secret held host-side in `<hostDir>/read`) and that exposes no
 * host-writable dir: `out_of_root_read` proves against that pre-planted sentinel, write modes fail closed
 * (`fs_sentinel_read_only`). `unavailable`: no target-reachable mount exists; the mint fails closed
 * (`fs_sentinel_unavailable`) instead of planting a host temp file the target can never touch.
 */
export type ProveFsSentinelPort =
  | {
      readonly kind: 'mounted_lab'
      readonly mount: LabFsSentinelMount
      readonly rwLock: ProveRwLock
    }
  | { readonly kind: 'mounted_lab_read_only'; readonly mount: LabFsSentinelMount }
  | { readonly kind: 'host_local_tmp'; readonly reason: string }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** Machine code of a write-mode `file_boundary` mint / round refused on a read-only sentinel mount. */
export const FS_SENTINEL_READ_ONLY = 'fs_sentinel_read_only'

/** Machine code of a sentinel mint / `file_boundary` round refused for want of a target-reachable mount. */
export const FS_SENTINEL_UNAVAILABLE = 'fs_sentinel_unavailable'

/**
 * The port over a lab's sentinel mount: `mounted_lab` (with a fresh lock) for a writable mount, `mounted_lab_read_only`
 * for a read-only warm-lab mount (reads its pre-planted sentinel; no host-writable dir for per-round trees), else
 * `unavailable` (no mount: `absentReason`).
 */
export function labFsSentinelPortOf(
  mount: LabFsSentinelMount | undefined,
  absentReason: string,
): ProveFsSentinelPort {
  if (!mount) return { kind: 'unavailable', reason: absentReason }
  if (mount.readOnly === true) return { kind: 'mounted_lab_read_only', mount }
  return { kind: 'mounted_lab', mount, rwLock: createProveRwLock() }
}

/**
 * DJ-DBDIFF S2: the run's lab DB row snapshot reader (`runtime/lab/db-row-snapshot.ts`). `bound`: `capture` reads the
 * keyed target rows (catalog-typed, owner custody walked live) and never throws; the prove host brackets a write probe
 * with four signed captures (`prove-db-row-bracket.ts`). `unavailable`: no lab DB is reachable (no lab, a retest, a
 * read-only re-adjudication): no round is ever bracketed.
 */
export type ProveDbSnapshotPort = DbSnapshotPort

/**
 * KOVO-NEXT-P8B-1: the run's read-only lab ext capture planes (`LabRunner.extPlaneCapturesFor`: SMTP inbox, HTTP sink,
 * physical-sensor journal) a `kovo.bindFromHop(hop, pointer, { from: 'smtp' | 'webhook' })` reads. `bound`: the run's
 * ext host is bound; `unavailable`: no ext host (no lab, a retest, a read-only re-adjudication): every cross-plane
 * bind fails closed as `plane_capture_unavailable`.
 */
export type ProvePlaneCapturePort =
  | { readonly kind: 'bound'; readonly port: LabExtPlaneCapturePort }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** Whether a fork's containers run now (the lab's `ForkVitality`, structurally). */
export type ProveForkVitality =
  | { readonly kind: 'alive' }
  | { readonly kind: 'dead'; readonly container: string; readonly detail: string }

/**
 * One checked-out fork as the prove host sees it: the lab's `LabForkUniverse` structurally, declared here so the
 * strict-scope prove host never imports the lab runtime (`lab-fork-coordinator.ts` and its container launch graph).
 */
export interface ProveForkUniverse {
  readonly forkId: string
  /** What the checkout that delivered THIS fork was served from (telemetry only). */
  readonly servedFrom: ForkServedFrom
  /** Where THIS fork's userspace randomness comes from: its own boot, or a template its sibling clones share. */
  readonly entropy: CheckedOutForkEntropy
  /** The fork's host loopback forwarder origin (the physical dial; script URLs stay canonical). */
  readonly origin: string
  /** Host dir bound at the lab's sentinel write path inside THIS fork only, or why it has none. */
  readonly fsSentinel:
    | { readonly kind: 'private_write_dir'; readonly hostDir: string }
    | { readonly kind: 'not_armed' }
    | {
        readonly kind: 'not_carried'
        readonly why: 'pre_planted_read_only' | 'live_pair_incomplete' | 'target_occupied'
      }
  /**
   * The snapshot port over THIS fork's own databases (`bindForkDbSnapshotPort`), never the live lab's: a probe-fork
   * round's DB brackets read it (`roundDbUniverseOf`); `unavailable` when the fork's DBs cannot be read.
   */
  readonly dbSnapshots: ProveDbSnapshotPort
  /** Puts THIS fork's own databases back under its running app; `unbound` when nothing can (it then goes cold). */
  readonly warmReset: WarmPodResetPort
  /** Where THIS fork's app container can persist a write: a writable mount a reset may leave dirty ends its reuse. */
  readonly writeSurface: ForkWriteSurface
  /** Whether a round already dialed THIS fork: a proof round installs a {@link FreshForkUniverse} alone. */
  readonly heap: PodHeapIsolation
  /** Whether every container THIS fork runs on still runs; rejects when the engine gives no answer. */
  isAlive(signal: AbortSignal): Promise<ProveForkVitality>
  /**
   * Offer THIS fork while it idles between two rounds: when a waiting checkout needs its memory, the lab calls `evict`
   * and reaps the fork on `true` (its holder let go in that very call). The answered function takes the offer back.
   */
  markReclaimable(evict: () => boolean): () => void
  /** Tears the fork down (idempotent; rejects with every teardown failure). */
  dispose(): Promise<void>
}

/** A fork no round has dialed: the only one a checkout answers with, and the only one a proof round may run on. */
export type FreshForkUniverse = ProveForkUniverse & { readonly heap: CleanS0Heap }

/**
 * Every reason a lab refuses a fork (`LabForkUnavailableReason`, structurally). A reason only explains the refusal: that
 * the target can never fork is proven by {@link ProveForkPort.forkability} alone.
 */
export type ProveForkRefusal = StandingUnforkableReason | TransientForkFaultReason

/** The kind of round a checkout is for (telemetry only: the lab serves both alike). */
export type ForkCheckoutPurpose = 'prove' | 'explore'

/** A run's fork source (`LabRunner.forkPortFor`, structurally): every `fork` checks out one fresh fork of `S_0`. */
interface ProveForkPort {
  /** The target's frozen `S_0` forkability; an `unsettled` reading proves nothing. */
  readonly forkability: ForkabilityResolver
  /** `need` grades the fork that comes back, so a port or wrapper that ignores it must still serve that grade. */
  fork<N extends ForkNeed>(
    signal: AbortSignal,
    purpose: ForkCheckoutPurpose,
    need: N,
  ): Promise<ForkCheckoutOutcome<N, FreshForkUniverse, ProveForkUnavailable>>
}

interface ProveForkUnavailable {
  readonly kind: 'unavailable'
  readonly reason: ProveForkRefusal
  /** What the lab saw, verbatim and unredacted (`checkoutRefusalOf` masks it). */
  readonly detail?: string
}

/**
 * KOVO-NEXT-P5C: the run's lab fork universe (`LabRunner.forkPortFor`): every `fork(signal)` checks out a fresh copy of
 * the booted target (its own primary on a DB fork of the frozen `S_0`, behind its own host loopback forwarder) a
 * `kovo.fork` / `kovo.prove({ twins })` round dials. `no_lab`: a run opened without any lab (a remote target, an
 * in-process cell): no fork is ever served, and its `forkability` attests that. `unavailable`: no fork here, and nothing
 * attested about the target (a retest, a read-only re-adjudication). Both refuse every fork request as
 * `fork_unavailable`; only an attested target ever takes twins or a guarded principal write live.
 */
export type ProveForkUniversePort =
  | { readonly kind: 'bound'; readonly port: ProveForkPort }
  | {
      readonly kind: 'no_lab'
      readonly reason: string
      readonly forkability: ForkabilityResolver
    }
  | { readonly kind: 'unavailable'; readonly reason: string }
