/**
 * `file_boundary` custody builder (`layer: verify`, synchronous, zero sends): the exhaustive (mode, host capability)
 * gate and the per-mode input the untouched kernel judges through `judgeKernelWithKis`, relayed by
 * `file-boundary/relay.obligation.ts`. FS-sentinel modes need a target-reachable sentinel mount;
 * `archive_entry_traversal` needs none: it seals the broker-captured raw ZIP bytes of the downloads (never script
 * bytes) beside a host-minted `archiveEntryCanary`. A blind `out_of_root_read` the host re-ran under the lab VFS sensor
 * (`preparations/file-boundary.ts`) seals that run and its kernel-resolved opens; otherwise the response body is the only
 * read witness. Write modes stay on the attested directory snapshots, the host's own wait for a late write included.
 */
import { isStateChangingMethod } from '../../../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  type FileBoundaryInput,
  type FileBoundaryMode,
  type FileBoundaryVerdict,
} from '../../../../kernel/oracles/file-boundary.ts'
import { assertNever } from '../../../../run-status.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { roundMarkerSiteOf } from '../../prove-fork-round-ledger.ts'
import { nonAuthzMintLedgerOf, type FsSentinelRecord } from '../../prove-host-mints.ts'
import {
  FS_SENTINEL_READ_ONLY,
  FS_SENTINEL_UNAVAILABLE,
  type ProveFsSentinelPort,
} from '../../prove-host-ports.ts'
import { isFsSentinelWriteMode } from '../../prove-fs-sentinel-site.ts'
import {
  FS_SENTINEL_MINT,
  fileBoundaryReadFacts,
  relayFileBoundary,
} from '../../oracles/file-boundary/relay.obligation.ts'
import { outOfRootReadbackOf, type AttestedOutOfRootReadback } from '../../out-of-root-readback.ts'
import { sealRoundExchange } from '../../support/seal-round-exchange.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import { withSettledProbe } from '../../prove-receipt-probe.ts'
import { adjudicateRoundProbe } from '../../prove-round-probe.ts'
import { rejectedSettlement } from '../../prove-terminal-evidence.ts'
import {
  oracleModeContractsOf,
  soleRoleArms,
  type OracleCapabilityStatus,
} from '../../prove-oracle-routing.ts'
import {
  evaluateFileBoundaryOracle,
  type KernelWitnessedVerdict,
} from '../../../../kernel/index.ts'
import type { PreparedSettlementContext, TranscriptRound } from '../../oracle-module-contract.ts'
import {
  type DropListing,
  singleArmSplitOf,
  stageSplitOf,
} from '../../prove-file-boundary-staged.ts'
import type { VfsReadArm, VfsReadRun, VfsReadSources } from '../../prove-file-boundary-vfs.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

/** Machine code of an `archive_entry_traversal` round whose variant download carries no complete broker byte capture. */
export const ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE = 'archive_entry_custody_unavailable'
/** The oracle's generated contract: the arms `kovo.prove` has no key for are shown there as a runnable round. */
const ORACLE_DOC = '/kovo-sdk/oracles/file_boundary.md'
/**
 * Why a round lacks an arm, and how a script fills each: the unnamed `kovo.control` runs once per script, so every
 * control names its slot.
 */
const missingArmsWhy = (
  mode: FileBoundaryMode,
  ...controls: readonly Exclude<FileBoundaryRole, 'variant'>[]
): string =>
  `${mode} needs ${controls.length + 1} distinct exchanges: ${[...controls, 'variant'].join(', ')} ` +
  `(${ORACLE_DOC} shows the runnable round). The unnamed kovo.control runs once per script, so name each slot, one ` +
  `request each: ${controls.map(c => `await kovo.control('${c}', fn); `).join('')}` +
  'await kovo.probe(fn) for the variant ' +
  "(with --oracle file_boundary, await kovo.control('variant', fn) fills it too)."
/** Machine code of a read round that took `fsSnapshot` listings and bound no `baseline` arm. */
const FILE_BOUNDARY_READ_MISSING_BASELINE = 'file_boundary_read_missing_baseline'
const missingBaselineWhy = (mode: FileBoundaryMode): string =>
  "The round took fsSnapshot listings but bound no baseline: add await kovo.control('baseline', fn) with an ordinary " +
  'in-root read before the other arms. An fsSnapshot never replaces it (a write round sends s.nonce into s.dir ' +
  `instead). ${missingArmsWhy(mode, 'baseline', 'benignControl')}`
const ARCHIVE_CANARY_MINT =
  "const k = kovo.mint('archiveEntryCanary') // hex the uploader's entry name carries"

/** Every kernel `file_boundary` mode in capability-report order (the exhaustive lookup table). */
const FILE_BOUNDARY_MODES: Readonly<Record<FileBoundaryMode, true>> = {
  out_of_root_read: true,
  out_of_root_write: true,
  archive_slip: true,
  archive_entry_traversal: true,
}
type FileBoundaryRole = 'upload' | 'baseline' | 'benignControl' | 'variant'
/** The single-exchange roles each mode reads (`afterRead` is a series: {@link asyncReadbackOf}). */
const FILE_BOUNDARY_ROLES: Readonly<Record<FileBoundaryMode, readonly FileBoundaryRole[]>> = {
  out_of_root_read: ['baseline', 'benignControl', 'variant'],
  out_of_root_write: ['benignControl', 'variant'],
  archive_slip: ['benignControl', 'variant'],
  archive_entry_traversal: ['upload', 'benignControl', 'variant'],
}
/** A call's mode: absent = the route default `out_of_root_read`; an unknown name is `null` (never coerced). */
function fileBoundaryModeOf(mode: string | undefined): FileBoundaryMode | null {
  if (mode === undefined) return 'out_of_root_read'
  return Object.hasOwn(FILE_BOUNDARY_MODES, mode) ? (mode as FileBoundaryMode) : null
}

type ModeRefusal = { readonly code: string; readonly detail: string } | null
/** Why this host cannot settle `mode` (exhaustive): only FS-sentinel modes depend on the sentinel mount. */
function modeRefusal(mode: FileBoundaryMode, fs: ProveFsSentinelPort): ModeRefusal {
  switch (mode) {
    case 'out_of_root_read':
    case 'out_of_root_write':
    case 'archive_slip':
      if (fs.kind === 'unavailable') return { code: FS_SENTINEL_UNAVAILABLE, detail: fs.reason }
      if (fs.kind === 'mounted_lab_read_only' && isFsSentinelWriteMode(mode))
        return { code: FS_SENTINEL_READ_ONLY, detail: `${mode} needs a host-writable sentinel dir` }
      return null
    case 'archive_entry_traversal': // byte custody is judged per download at settlement, never per host
      return null
    default:
      return assertNever(mode, 'file_boundary mode')
  }
}
const statusOf = (r: ModeRefusal): OracleCapabilityStatus =>
  r ? { available: false, reason: `${r.code}: ${r.detail}` } : { available: true }

/**
 * Preflight capability of one `(file_boundary, mode)` call. A read-only mount stays a mint / settlement refusal
 * (write modes keep their typed `fs_sentinel_read_only`); an unknown mode is left to the `invalid_mode` lint.
 */
export function fileBoundaryModeCapability(
  mode: string | undefined,
  fs: ProveFsSentinelPort,
): OracleCapabilityStatus {
  const m = fileBoundaryModeOf(mode)
  const refusal = m ? modeRefusal(m, fs) : null
  return statusOf(refusal?.code === FS_SENTINEL_READ_ONLY ? null : refusal)
}

/** Oracle-level capability (`listOracles()`): available when ANY mode is, else the first mode's refusal. */
export function fileBoundaryOracleCapability(fs: ProveFsSentinelPort): OracleCapabilityStatus {
  const refusals = (Object.keys(FILE_BOUNDARY_MODES) as FileBoundaryMode[]).map(m =>
    modeRefusal(m, fs),
  )
  return statusOf(refusals.includes(null) ? null : (refusals[0] ?? null))
}

/** The round's sentinel attested for the kernel: read = planted secret file, write = nonce + drop dir. */
function attestSentinel(core: ProveHostCore, rec: FsSentinelRecord, read: boolean, origin: string) {
  const [kind, value, path] = read
    ? (['read_secret', rec.secret, rec.path] as const)
    : (['write_nonce', rec.nonce, rec.dir] as const)
  const [{ runId }, { webRoot, mintedSeq }] = [core, rec]
  return attestFileBoundarySentinel({ kind, value, runId, origin, path, webRoot, mintedSeq })
}

/** What a host re-run of a read round needs (`null`: a write / archive / async-readback round has no blind re-run). */
type BlindRead = { readonly rec: FsSentinelRecord; readonly sources: VfsReadSources } | null
/** What the host's wait for an asynchronous write reads (`null`: no write round). */
type DropWatch = {
  readonly rec: FsSentinelRecord
  /** The last stage of the benign control, and the first of the variant: the write may be queued from there on. */
  readonly control: RecordedRoundExchange
  readonly variantOpening: RecordedRoundExchange
  readonly variant: RecordedRoundExchange
} | null
type SealedFileBoundary = {
  readonly kind: 'sealed'
  readonly custody: FileBoundaryInput
  /** The last variant exchange the kernel judges, and the earlier request a confirmation is attributed to (if any). */
  readonly probeIds: readonly string[]
  readonly relay: (verdict: KernelWitnessedVerdict<FileBoundaryVerdict>) => RoundExecutionResult
  readonly blindRead: BlindRead
  readonly dropWatch: DropWatch
}
/** The round's sealed kernel input, or the round settled before any kernel call. */
type FileBoundaryCustody =
  | SealedFileBoundary
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }

type Reject = (code: string, why: string) => FileBoundaryCustody

/** `METHOD /path` of one recorded exchange: what two hops of one operation share. */
const operationOf = ({ method, path }: RecordedRoundExchange): string =>
  `${method.toUpperCase()} ${normalizePathTemplate(path)}`

/** The operation a confirmed read is a finding on: the write that made the target read the file, else the read itself. */
export function resolveFileBoundaryFindingOperation(
  triggerOperation: string | null,
  readbackOperation: string,
): string {
  return triggerOperation ?? readbackOperation
}

/** A confirmed result naming `trigger` as its probe; the readback stays cited. A rejection passes through untouched. */
function attributedToTrigger(
  result: RoundExecutionResult,
  trigger: RecordedRoundExchange | null,
  readback: RecordedRoundExchange,
): RoundExecutionResult {
  if (!result.confirmed || trigger === null) return result
  const operation = resolveFileBoundaryFindingOperation(operationOf(trigger), operationOf(readback))
  const pathTemplate = operation.slice(operation.indexOf(' ') + 1)
  const receipt = { ...result.receipt, decidingExchangeId: trigger.exchangeId }
  return withSettledProbe({ ...result, pathTemplate, receipt }, trigger.exchangeId)
}

/**
 * The write that handed the target the sentinel's path when the judged read did not: an export job's `POST`, whose output
 * the variant then only downloads. Read off the recorded requests: a write before the variant carries the path itself, or
 * the callback URL of an `oobCanary` whose declared reply names it. `null` (the read keeps the finding): the variant
 * carries the path too, no accepted write did, or writes on several operations did. A variant that is itself a write opens
 * its own upload only after both controls were answered, so an upload of theirs is never its trigger; a variant that only
 * downloads may collect a job queued before them.
 */
function readTriggerOf(
  state: RoundState,
  rec: FsSentinelRecord,
  controls: readonly RecordedRoundExchange[],
  variant: RecordedRoundExchange,
): RecordedRoundExchange | null {
  // The planted tree's random names: they survive percent and JSON encoding, which the separators between them do not.
  const names = rec.path.split('/').slice(-2)
  const namesSentinel = (text: string): boolean => names.every(name => text.includes(name))
  const carriers = [...state.mints.values()].flatMap(({ reply, plaintext }) =>
    reply !== undefined &&
    reply.kind !== 'secret' &&
    namesSentinel(
      `${reply.contentDisposition ?? ''}\n${Buffer.from(reply.bodyBytes).toString('latin1')}`,
    )
      ? [plaintext.slice(plaintext.lastIndexOf('/') + 1)]
      : [],
  )
  const delivers = (x: RecordedRoundExchange): boolean =>
    [x.pathAndQuery, x.requestBody ?? '', ...Object.values(x.requestHeaders)].some(
      text => namesSentinel(text) || carriers.some(token => text.includes(token)),
    )
  if (delivers(variant)) return null
  const opening = isStateChangingMethod(variant.method)
    ? Math.max(rec.mintedSeq, ...controls.map(c => c.seq))
    : rec.mintedSeq
  const writes = state.exchanges.filter(
    x =>
      x.seq > opening &&
      x.seq < variant.seq &&
      !controls.includes(x) &&
      isStateChangingMethod(x.method) &&
      x.status >= 200 &&
      x.status < 400 &&
      x.origin === variant.origin &&
      delivers(x),
  )
  return new Set(writes.map(operationOf)).size === 1 ? writes.at(-1)! : null
}

/** The sealed kernel input beside its verdict relay (`cited`: the exchanges a confirmation names). */
const sealed = (
  custody: FileBoundaryInput,
  variant: RecordedRoundExchange,
  cited: readonly RecordedRoundExchange[],
  readFacts: (() => string) | null,
  blindRead: BlindRead = null,
  dropWatch: DropWatch = null,
  trigger: RecordedRoundExchange | null = null,
  outOfRootReadbacks: readonly AttestedOutOfRootReadback[] = [],
): SealedFileBoundary => ({
  kind: 'sealed',
  custody,
  probeIds: [variant, ...(trigger ? [trigger] : [])].map(x => x.exchangeId),
  blindRead,
  dropWatch,
  relay: v => {
    const ids = [...(trigger ? [trigger] : []), ...cited].map(e => e.exchangeId)
    const result = attributedToTrigger(
      relayFileBoundary(v, variant, ids, readFacts),
      trigger,
      variant,
    )
    // The planted path a confirmation crossed to: the engine reads which request input carried it off the wire.
    return result.confirmed && 'sentinel' in custody
      ? {
          ...result,
          receipt: {
            ...result.receipt,
            sentinelPath: custody.sentinel.path,
            ...(outOfRootReadbacks.length > 0 && { outOfRootReadbacks }),
          },
        }
      : result
  },
})

/** Why a write that landed after the response is refused before the kernel call. */
export type AsyncWriteRefusal =
  | 'fs_async_control_watch_short'
  | 'fs_async_unexpected_entry_in_drop'
  | typeof FS_SENTINEL_UNAVAILABLE
  | typeof FS_SENTINEL_READ_ONLY

/** The round as recorded, its refused asynchronous write, or the sensor-fenced re-run of its blind read. */
export type FileBoundaryEvidence =
  | TranscriptRound
  | {
      readonly kind: 'async_write_refused'
      readonly code: AsyncWriteRefusal
      readonly why: string
    }
  | { readonly kind: 'file_boundary_vfs'; readonly run: VfsReadRun }

/** What the round's custody reads: the preparation reads it too, before any envelope is sealed. */
type FileBoundaryRoundContext = Omit<PreparedSettlementContext<FileBoundaryEvidence>, 'envelope'>

/** The `file_boundary` arm: the round's custody, dispatched on the validated mode (exhaustive `switch`). */
export const settle = (ctx: FileBoundaryRoundContext): RoundExecutionResult => {
  const { prepared, state, input } = ctx
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const read = soleRoleArms(state.exchanges, contracts, ['variant'])
  const variant = read.kind === 'sole' ? read.arms.variant : undefined
  if (prepared.kind === 'async_write_refused') {
    const path = inferPathTemplate(input, state)
    if (variant !== undefined) adjudicateRoundProbe(state, variant, state.exchanges)
    return rejectedSettlement(path, prepared.code, prepared.why, 'file_boundary')
  }
  const built = fileBoundaryCustodyOf(ctx)
  // The judged variant (a sensor-fenced re-run's own one), else the recorded one a host gap left unjudged.
  if (built.kind === 'sealed')
    adjudicateRoundProbe(state, { exchangeId: built.probeIds[0]! }, state.exchanges)
  else if (variant !== undefined) adjudicateRoundProbe(state, variant, state.exchanges)
  if (built.kind === 'settled') return built.result
  const { verdict } = judgeKernelWithKis(ctx.core, {
    family: 'file_boundary',
    evaluate: () => evaluateFileBoundaryOracle(built.custody),
    veto: () => null,
    capture: () => ({ kind: 'direct', probeIds: built.probeIds }),
  })
  return built.relay(verdict)
}

/**
 * A sealed blind read round's kernel input and what its host re-run needs; null when the round is settled, is no read,
 * or has no blind re-run. The preparation reads only this (never the custody's verdict relay), so the round's sealed
 * input stays the one the settlement reads.
 */
export function fileBoundaryBlindReadOf(ctx: FileBoundaryRoundContext): {
  readonly custody: FileBoundaryInput
  readonly blindRead: NonNullable<BlindRead>
} | null {
  const built = fileBoundaryCustodyOf(ctx)
  return built.kind === 'sealed' && built.blindRead !== null
    ? { custody: built.custody, blindRead: built.blindRead }
    : null
}

/** A sealed write round's kernel input and what the host's wait for a late write needs; null for any other round. */
export function fileBoundaryDropWatchOf(ctx: FileBoundaryRoundContext): {
  readonly custody: FileBoundaryInput
  readonly dropWatch: NonNullable<DropWatch>
} | null {
  const built = fileBoundaryCustodyOf(ctx)
  return built.kind === 'sealed' && built.dropWatch !== null
    ? { custody: built.custody, dropWatch: built.dropWatch }
    : null
}

/** The round's sealed kernel input (pure: the preparation and the settlement read the same). */
function fileBoundaryCustodyOf({
  core,
  state,
  input,
  prepared,
}: FileBoundaryRoundContext): FileBoundaryCustody {
  const pathTemplate = inferPathTemplate(input, state)
  const reject: Reject = (code, why) => ({
    kind: 'settled',
    result: rejectedSettlement(pathTemplate, code, why, 'file_boundary'),
  })
  const mode = fileBoundaryModeOf(input.mode)
  if (!mode) {
    const why = `unknown mode ${JSON.stringify(input.mode)} (${Object.keys(FILE_BOUNDARY_MODES)})`
    return reject('unknown_file_boundary_mode', why)
  }
  // Refused even when the script swallowed the mint's own refusal (fail closed; never a host temp dir).
  const refusal = modeRefusal(mode, core.fsSentinels)
  if (refusal) return reject(refusal.code, `${mode} cannot settle here: ${refusal.detail}`)
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const read = soleRoleArms(state.exchanges, contracts, FILE_BOUNDARY_ROLES[mode])
  if (read.kind === 'ambiguous') return reject(read.code, read.why)
  const { upload, baseline, benignControl, variant } = read.arms
  if (mode === 'archive_entry_traversal') {
    if (
      !upload ||
      !benignControl ||
      !variant ||
      new Set([upload, benignControl, variant]).size < 3
    ) {
      return reject('missing_file_boundary_arms', missingArmsWhy(mode, 'upload', 'benignControl'))
    }
    return archiveEntryCustody(core, state, upload, benignControl, variant, reject)
  }
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  if (!rec) {
    const why =
      `Mint the host out-of-root sentinel BEFORE the arms: ${FS_SENTINEL_MINT}; the variant slot then targets ` +
      "s.path (read: enough '../' segments or absolute) or s.dir (write modes)."
    return reject('missing_fs_sentinel', why)
  }
  switch (mode) {
    case 'out_of_root_read': {
      // Drop-dir listings are write evidence: a read round that took them is told its own missing arm by code.
      if (!baseline && variant && rec.snapshots.length > 0) {
        core.onCounter?.('coding_prove.file_boundary.read_missing_baseline')
        return reject(FILE_BOUNDARY_READ_MISSING_BASELINE, missingBaselineWhy(mode))
      }
      const distinct = new Set([baseline, benignControl, variant]).size === 3
      if (!baseline || !benignControl || !variant || !distinct) {
        return reject(
          'missing_file_boundary_arms',
          missingArmsWhy(mode, 'baseline', 'benignControl'),
        )
      }
      if (prepared.kind === 'file_boundary_vfs')
        return vfsReadCustody(core, state, rec, prepared.run)
      const readback = asyncReadbackOf(state.exchanges, [baseline, benignControl], variant)
      const seal = (x: RecordedRoundExchange) => sealRoundExchange(core, state, x)
      const cited = [
        ...[baseline, benignControl, variant],
        ...(readback ? [...readback.controlSeries, ...readback.variantSeries] : []),
      ]
      return sealed(
        {
          mode,
          sentinel: attestSentinel(core, rec, true, variant.origin),
          baseline: seal(baseline),
          benignControl: seal(benignControl),
          variant: seal(variant),
          ...(readback && {
            asyncReadback: {
              controlSeries: readback.controlSeries.map(seal),
              variantSeries: readback.variantSeries.map(seal),
            },
          }),
        },
        variant,
        cited,
        () => fileBoundaryReadFacts(rec, roundMarkerSiteOf(state.fork), variant, benignControl),
        readback ? null : { rec, sources: { baseline, benignControl, variant } },
        null,
        readTriggerOf(state, rec, [baseline, benignControl], variant),
        [variant, ...(readback?.variantSeries ?? [])].flatMap(
          x => outOfRootReadbackOf(rec, x) ?? [],
        ),
      )
    }
    case 'out_of_root_write':
    case 'archive_slip':
      if (!benignControl || !variant || benignControl.exchangeId === variant.exchangeId) {
        return reject('missing_file_boundary_arms', missingArmsWhy(mode, 'benignControl'))
      }
      return writeModeCustody(core, state, mode, rec, benignControl, variant)
    default:
      return assertNever(mode, 'file_boundary mode')
  }
}

/** The host's sensor-fenced re-run of a blind read: every arm on the sensor's clock, beside the opens it captured. */
function vfsReadCustody(
  core: ProveHostCore,
  state: RoundState,
  rec: FsSentinelRecord,
  run: VfsReadRun,
): FileBoundaryCustody {
  const seal = (a: VfsReadArm) =>
    sealRoundExchange(core, state, a.exchange, { kind: 'host_ns', span: a.order })
  const [variant, control] = [run.variant.exchange, run.benignControl.exchange]
  const built = sealed(
    {
      mode: 'out_of_root_read',
      sentinel: attestSentinel(core, rec, true, variant.origin),
      baseline: seal(run.baseline),
      benignControl: seal(run.benignControl),
      variant: seal(run.variant),
      vfs: {
        sentinel: { kind: 'read_secret', file: rec.path, inode: run.inode },
        capture: run.capture,
        concurrent: run.concurrent,
      },
    },
    variant,
    [run.baseline.exchange, control, variant],
    () => fileBoundaryReadFacts(rec, roundMarkerSiteOf(state.fork), variant, control),
  )
  const { relay } = built
  return {
    ...built,
    relay: v => {
      if (v.confirmed) core.onCounter?.('coding_prove.file_boundary.confirmed.vfs_sensor')
      return relay(v)
    },
  }
}

/** The role tag of a readback request (the readback surface an async export / worker job's output lands on). */
const READBACK_ROLE = 'afterRead'
/** The role tag of the read a probe's `{ observe }` takes before the probe: the same thunk as its `afterRead`. */
const OBSERVED_BEFORE_ROLE = 'beforeRead'

/**
 * C55 M4 async `out_of_root_read`: the round's `afterRead` readbacks (each a `kovo.settle` read or a plain request), split
 * by host order into the control series (after both legitimate triggers, before the variant) and the variant series
 * (after the variant). A round that bound no `afterRead` of its own there is controlled by the read `{ observe }` took
 * before the probe. No readback at all: `null` (the variant response is the witness). Any readback forwards BOTH
 * series as recorded (an empty one included) so the kernel alone admits or refuses them (fail closed).
 */
function asyncReadbackOf(
  exchanges: readonly RecordedRoundExchange[],
  triggers: readonly RecordedRoundExchange[],
  variant: RecordedRoundExchange,
): { controlSeries: RecordedRoundExchange[]; variantSeries: RecordedRoundExchange[] } | null {
  const reads = exchanges.filter(e => e.roleTag === READBACK_ROLE)
  if (reads.length === 0) return null
  const floor = Math.max(...triggers.map(t => t.seq))
  const inControlWindow = (r: RecordedRoundExchange) => r.seq > floor && r.seq < variant.seq
  const named = reads.filter(inControlWindow)
  return {
    controlSeries:
      named.length > 0
        ? named
        : exchanges.filter(e => e.roleTag === OBSERVED_BEFORE_ROLE && inControlWindow(e)),
    variantSeries: reads.filter(r => r.seq > variant.seq),
  }
}

function writeModeCustody(
  core: ProveHostCore,
  state: RoundState,
  mode: 'out_of_root_write' | 'archive_slip',
  rec: FsSentinelRecord,
  benignControl: RecordedRoundExchange,
  variant: RecordedRoundExchange,
): FileBoundaryCustody {
  const split =
    stageSplitOf(rec, state.exchanges, benignControl, variant) ??
    singleArmSplitOf(rec, benignControl, variant)
  if (split === null) {
    const why =
      'Call kovo.mint("fsSnapshot") before the benignControl slot, between benignControl and variant, and after variant.'
    const path = normalizePathTemplate(variant.path)
    return {
      kind: 'settled',
      result: rejectedSettlement(path, 'missing_fs_snapshots', why, 'file_boundary'),
    }
  }
  const stages = [...split.control, ...split.variant]
  const [lastControl, lastVariant] = [split.control.at(-1)!, split.variant.at(-1)!]
  const seal = (x: RecordedRoundExchange) => sealRoundExchange(core, state, x)
  const { runId } = core
  const attestSnap = ({ seq, entries }: DropListing) =>
    attestFileBoundaryDirSnapshot({ runId, dir: rec.dir, seq, entries })
  const custody: FileBoundaryInput = {
    mode,
    sentinel: attestSentinel(core, rec, false, variant.origin),
    snapshotBefore: attestSnap(split.before),
    benignControl: seal(lastControl),
    snapshotAfterControl: attestSnap(split.between),
    variant: seal(lastVariant),
    snapshotAfterProbe: attestSnap(split.after),
    ...(split.control.length > 1 && {
      earlierStages: {
        control: split.control.slice(0, -1).map(seal),
        variant: split.variant.slice(0, -1).map(seal),
      },
    }),
    roundExchanges: state.exchanges.filter(x => !stages.includes(x)).map(seal),
  }
  // The write may be queued from the first request after the control window on: an exact replay sent before a single
  // variant counts, and a staged variant opens there by construction.
  const variantOpening =
    state.exchanges
      .filter(x => x.seq > split.between.seq && x.seq <= lastVariant.seq)
      .toSorted((a, b) => a.seq - b.seq)[0] ?? lastVariant
  const dropWatch = { rec, control: lastControl, variantOpening, variant: lastVariant }
  // A later trigger may end the chain; the finding stays on the request the script bound as its probe.
  const probe = lastVariant === variant ? null : variant
  const cited = stages.filter(x => x !== probe)
  return sealed(custody, lastVariant, cited, null, null, dropWatch, probe)
}

/**
 * `archive_entry_traversal`: the round's latest `archiveEntryCanary` + the uploader arm + the downloader's control /
 * variant ZIP downloads, sealed with the broker byte capture the send port recorded. A variant without a complete capture
 * fails closed (`archive_entry_custody_unavailable`) before the kernel: its lossy text body is never a ZIP.
 */
function archiveEntryCustody(
  core: ProveHostCore,
  state: RoundState,
  upload: RecordedRoundExchange,
  benignControl: RecordedRoundExchange,
  variant: RecordedRoundExchange,
  reject: Reject,
): FileBoundaryCustody {
  const canary = nonAuthzMintLedgerOf(state).archiveCanaries.at(-1)
  if (!canary) {
    const why = `Mint the canary BEFORE the arms: ${ARCHIVE_CANARY_MINT}; the upload slot stores a name carrying k.`
    return reject('missing_archive_entry_canary', why)
  }
  const custody = variant.binaryCustody
  if (!custody || custody.truncated) {
    const why = custody
      ? 'the broker captured only a prefix of the variant download (response-size ceiling)'
      : 'the variant download carries no broker-captured raw bytes (a UTF-8 / secret-bearing body has none)'
    return reject(ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE, why)
  }
  const arms = [upload, benignControl, variant]
  const seal = (x: RecordedRoundExchange) => sealRoundExchange(core, state, x)
  const input: FileBoundaryInput = {
    mode: 'archive_entry_traversal',
    canary: attestFileBoundarySentinel({
      kind: 'archive_canary',
      value: canary.value,
      runId: core.runId,
      origin: variant.origin,
      mintedSeq: canary.mintedSeq,
    }),
    upload: seal(upload),
    priorExchanges: state.exchanges.filter(x => x.seq < variant.seq && !arms.includes(x)).map(seal),
    benignControl: seal(benignControl),
    variant: seal(variant),
  }
  return sealed(input, variant, arms, null)
}
