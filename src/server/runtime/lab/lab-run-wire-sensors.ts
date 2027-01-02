/**
 * Run-scoped Layer 6B/6C wire sensors of a lab booted by `LabRunner`: the run's one `kovo-net-sinkhole` (armed right
 * after its `--internal` bridge exists, before any service container) and a `kovo-db-tap` in front of every
 * non-primary network database service. An isolated PostgreSQL fork's bridge gets its own sinkhole on the same sensor
 * plane ({@link LabRunWireSensors.forkResolverFor}; started and reaped with the fork, `lab-fork-pg-bridge.ts`).
 *
 * ONE decision feeds both halves of a tapped launch: {@link LabRunWireSensors.launchPlanFor} yields the DB container's
 * resolver and network identity (`behind_db_tap`: it answers no alias) together with the tap plan, so a DB that drops
 * its aliases always gets the tap that takes them over. A run with no armed sinkhole (a lab launched elsewhere, a
 * direct service launch) keeps the engine resolver and plain service aliases.
 *
 * A run's physical sensor journal joins through {@link LabRunWireSensors.attachDbWireJournal}: from then on every SQL
 * command a tap of that lab decodes is recorded there as a live `db_wire_ast` fact (`lab-db-wire-ast.ts`). The same
 * decoded commands, unredacted and host-memory only, feed the run's tap statement logs (`lab-tap-statement-log.ts`,
 * Seam Edge `E3`): {@link LabRunWireSensors.statementLogsFor} names one per SQL dialect a started tap fronts, and the
 * prove host brackets a 1-request SQL Token-Containment probe with it (`prove-statement-probe.ts`).
 *
 * `release` / `releaseAll` remove every sensor container the run named (through the runner's reap port; the run's
 * label sweep may already have removed them, and a forced remove of a gone container is a no-op) and then close every
 * host stream, exactly once per run. A run is recorded before its sinkhole starts, so a failed start is reaped too.
 */
import type { LabRunId } from '../../../shared/brands.ts'
import { textOf } from '../../core/ids/lab-ids.ts'
import type { WorkerPortabilityPlan } from '../sandbox/container-runtime-profile.ts'
import { planLabDbTap, startLabDbTap } from './lab-db-tap-sidecar.ts'
import { recordDbWireAst } from './lab-db-wire-ast.ts'
import type { DbWireAstJournal } from './lab-db-wire-ast.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import type { LabDbTap, LabDbTapPlan } from './lab-db-tap-sidecar.ts'
import { labNetSinkholeIp, startLabNetSinkhole } from './lab-net-sinkhole-sidecar.ts'
import { LabTapStatementLog } from './lab-tap-statement-log.ts'
import type { TapDrain, TapStatementEngine } from './lab-tap-statement-log.ts'
import type {
  LabContainerNetworkIdentity,
  LabContainerResolver,
  LabDatabaseKind,
} from './lab-proxy-container-args.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { LabBridgeIpv4 } from './sandbox-rule-dns.ts'

type Emit = (kind: string, message: string, detail: Record<string, unknown>) => void

interface ArmedRun {
  readonly networkName: string
  readonly sinkholeIp: LabBridgeIpv4
  readonly sensorDir: string
  readonly image: string
  readonly user: string
  readonly portability: WorkerPortabilityPlan
  /** The run's event sink (`lab.*` run events): every sensor of the run reports through it. */
  readonly emit: Emit
  readonly containers: string[]
  /** Every started tap: the DB container it dials and the tap container answering that DB's service aliases. */
  readonly taps: Array<{ readonly upstream: string; readonly container: string }>
  /** Physical sensor journals every tap of the run records its `db_wire_ast` facts on. */
  readonly journals: Set<DbWireAstJournal>
  /** The run's tap statement logs, one per SQL dialect a started tap fronts. */
  readonly statementLogs: Map<TapStatementEngine, LabTapStatementLog>
  /** Every started tap's drain fence: a statement log's bracket drains all of them (a superset, never fewer). */
  readonly drains: Array<LabDbTap['drained']>
  readonly closers: Array<() => Promise<void>>
}

/** Removes a run's named sensor containers (the runner's write-ahead aware reaper). */
type ReapContainers = (runId: LabRunId, containerNames: readonly string[]) => Promise<void>

/** How one service container launches: its resolver, its network identity, and whether a tap fronts it. */
export interface LabServiceWirePlan {
  readonly resolver: LabContainerResolver
  readonly networkIdentity: LabContainerNetworkIdentity
  readonly tap: LabDbTapPlan
}

/** The SQL dialect a tap protocol's statements lex in (`null`: MongoDB / Redis carry no SQL statement). */
function sqlEngineOf(
  protocol: Extract<LabDbTapPlan, { kind: 'tapped' }>['protocol'],
): TapStatementEngine | null {
  switch (protocol) {
    case 'postgres':
    case 'mysql':
      return protocol
    case 'mongo':
    case 'redis':
      return null
    default:
      return assertNever(protocol)
  }
}

/** Drain every tap of a run; the first `undrained` tap names the cause. */
async function drainAll(
  drains: readonly LabDbTap['drained'][],
  signal: AbortSignal,
): Promise<TapDrain> {
  const reads = await Promise.all(drains.map(drained => drained(signal)))
  return reads.find(r => r.kind === 'undrained') ?? { kind: 'drained' }
}

export class LabRunWireSensors {
  readonly #runs = new Map<LabRunId, ArmedRun>()
  readonly #reap: ReapContainers

  constructor(reap: ReapContainers) {
    this.#reap = reap
  }

  /** Start the run's sinkhole on its bridge block; every later service launch of the run names it with `--dns`. */
  async arm(
    docker: DockerRunner,
    input: {
      readonly runId: LabRunId
      readonly networkName: string
      readonly subnet: string
      readonly sensorDir: string
      readonly image: string
      readonly user: string
      readonly portability: WorkerPortabilityPlan
      readonly ownerLabels: Readonly<Record<string, string>>
      readonly signal: AbortSignal | undefined
      readonly onContainerNamed: (containerName: string) => void
      readonly emit: Emit
    },
  ): Promise<void> {
    if (this.#runs.has(input.runId))
      throw new Error(`lab run ${input.runId} already has wire sensors armed`)
    const armed: ArmedRun = {
      networkName: input.networkName,
      sinkholeIp: labNetSinkholeIp(input.subnet),
      sensorDir: input.sensorDir,
      image: input.image,
      user: input.user,
      portability: input.portability,
      emit: input.emit,
      containers: [],
      taps: [],
      journals: new Set(),
      statementLogs: new Map(),
      drains: [],
      closers: [],
    }
    this.#runs.set(input.runId, armed)
    const sinkhole = await startLabNetSinkhole(docker, {
      ...input,
      runId: textOf(input.runId), // what the containers of the lab are labelled with
      onContainerNamed: name => {
        armed.containers.push(name)
        input.onContainerNamed(name)
      },
    })
    armed.closers.push(() => sinkhole.close())
  }

  launchPlanFor(
    runId: LabRunId,
    input: { kind: LabDatabaseKind | null; isPrimary: boolean },
  ): LabServiceWirePlan {
    const armed = this.#runs.get(runId)
    if (armed === undefined) {
      return {
        resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
        networkIdentity: { kind: 'service_aliases' },
        tap: { kind: 'untapped', reason: 'sensors_not_armed' },
      }
    }
    const tap = planLabDbTap(input)
    return {
      resolver: { kind: 'lab_sinkhole', ip: armed.sinkholeIp },
      networkIdentity:
        tap.kind === 'tapped' ? { kind: 'behind_db_tap' } : { kind: 'service_aliases' },
      tap,
    }
  }

  /** Start the tap a {@link launchPlanFor} `tapped` plan promised, in front of the just-launched DB container. */
  async startTap(
    docker: DockerRunner,
    input: {
      readonly runId: LabRunId
      readonly plan: Extract<LabDbTapPlan, { kind: 'tapped' }>
      readonly service: string
      readonly aliases: readonly string[]
      readonly port: number
      readonly upstreamContainer: string
      readonly ownerLabels: Readonly<Record<string, string>>
      readonly signal: AbortSignal | undefined
      readonly onContainerNamed: (containerName: string) => void
    },
  ): Promise<void> {
    const armed = this.#runs.get(input.runId)
    if (armed === undefined)
      throw new Error(`lab run ${input.runId}: a tapped launch outlived its wire sensors`)
    const engine = sqlEngineOf(input.plan.protocol)
    const log =
      engine === null
        ? null
        : (armed.statementLogs.get(engine) ??
          new LabTapStatementLog(engine, signal => drainAll(armed.drains, signal)))
    if (engine !== null && log !== null) armed.statementLogs.set(engine, log)
    const tap = await startLabDbTap(docker, {
      ...input,
      runId: textOf(input.runId),
      networkName: armed.networkName,
      protocol: input.plan.protocol,
      sensorDir: armed.sensorDir,
      image: armed.image,
      user: armed.user,
      portability: armed.portability,
      emit: armed.emit,
      onObservation: observation => {
        for (const journal of armed.journals) recordDbWireAst(journal, observation)
        log?.observe(observation)
      },
      onContainerNamed: name => {
        armed.containers.push(name)
        input.onContainerNamed(name)
      },
    })
    armed.closers.push(() => tap.close())
    armed.drains.push(signal => tap.drained(signal))
    armed.taps.push({ upstream: input.upstreamContainer, container: tap.containerName })
  }

  /**
   * Record every later SQL command of the run's taps on `journal`; returns the detach. A run with no sensors armed in
   * this process (an attached stack, a lab launched elsewhere) has no tap to observe, so nothing is attached.
   */
  attachDbWireJournal(runId: LabRunId, journal: DbWireAstJournal): () => void {
    const journals = this.#runs.get(runId)?.journals
    journals?.add(journal)
    return () => void journals?.delete(journal)
  }

  /** The run's tap statement logs (one per SQL dialect a started tap fronts; none when no SQL tap runs). */
  statementLogsFor(runId: LabRunId): readonly LabTapStatementLog[] {
    return [...(this.#runs.get(runId)?.statementLogs.values() ?? [])]
  }

  /**
   * The resolver plan of an isolated fork bridge of the run: its own sinkhole on the run's sensor plane (sensor dir,
   * image, uid, witness sink) when the run armed one, else the engine resolver.
   */
  forkResolverFor(runId: LabRunId): ForkPgResolverPlan {
    const armed = this.#runs.get(runId)
    if (armed === undefined) return { kind: 'engine_internal' }
    const { sensorDir, image, user, portability, emit } = armed
    return { kind: 'fork_sinkhole', spec: { sensorDir, image, user, portability, emit } }
  }

  /** The bridge address the run's sinkhole answers every foreign name with (`undefined`: none armed). */
  sinkholeIpFor(runId: LabRunId): LabBridgeIpv4 | undefined {
    return this.#runs.get(runId)?.sinkholeIp
  }

  /**
   * The tap containers fronting a DB container known by any of `dbNames` (its engine-attested names): each answers
   * the DB service's aliases and forwards to it, so a fork must pin them away from the live DB too.
   */
  frontsOf(runId: LabRunId, dbNames: readonly string[]): readonly string[] {
    const taps = this.#runs.get(runId)?.taps ?? []
    return taps.filter(tap => dbNames.includes(tap.upstream)).map(tap => tap.container)
  }

  async release(runId: LabRunId): Promise<void> {
    const armed = this.#runs.get(runId)
    if (armed === undefined) return
    this.#runs.delete(runId)
    const reaped = await Promise.allSettled([this.#reap(runId, armed.containers)])
    const outcomes = [...reaped, ...(await Promise.allSettled(armed.closers.map(close => close())))]
    const errors = outcomes.flatMap(o => (o.status === 'rejected' ? [o.reason as unknown] : []))
    if (errors.length > 0)
      throw new AggregateError(errors, `lab run ${runId}: closing wire sensors failed`)
  }

  async releaseAll(): Promise<void> {
    const outcomes = await Promise.allSettled(
      [...this.#runs.keys()].map(runId => this.release(runId)),
    )
    const errors = outcomes.flatMap(o => (o.status === 'rejected' ? [o.reason as unknown] : []))
    if (errors.length > 0)
      throw new AggregateError(errors, 'lab runner: closing wire sensors failed')
  }
}
