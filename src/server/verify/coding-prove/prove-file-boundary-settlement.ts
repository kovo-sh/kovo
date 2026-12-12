/**
 * `file_boundary` settlement (`layer: verify`): the exhaustive (mode, host capability) gate and per-mode kernel input
 * assembly. FS-sentinel modes need a target-reachable sentinel mount; `archive_entry_traversal` needs none but fails
 * closed (typed) until the prove transport seals binary response bytes and mints an `archiveEntryCanary`.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryMode,
} from '../../kernel/oracles/file-boundary.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { nonAuthzMintLedgerOf, type FsSentinelRecord } from './prove-host-mints.ts'
import {
  FS_SENTINEL_READ_ONLY,
  FS_SENTINEL_UNAVAILABLE,
  type ProveFsSentinelPort,
} from './prove-host-ports.ts'
import { isFsSentinelWriteMode } from './prove-fs-sentinel-site.ts'
import {
  FS_SENTINEL_MINT,
  fileBoundaryReadFacts,
  relayFileBoundary,
  sealRoundExchange,
} from './prove-nonauthz-extra-settlement.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import {
  firstRoleArm,
  oracleModeContractsOf,
  type OracleCapabilityStatus,
} from './prove-preflight-linter.ts'

/** Machine code of an `archive_entry_traversal` round this host cannot seal (no binary custody / canary mint). */
export const ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE = 'archive_entry_custody_unavailable'
const ARCHIVE_ENTRY_GAP =
  'the prove transport records no sealed binary response bytes and mints no archiveEntryCanary'

/** Every kernel `file_boundary` mode in capability-report order (the exhaustive lookup table). */
const FILE_BOUNDARY_MODES: Readonly<Record<FileBoundaryMode, true>> = {
  out_of_root_read: true,
  out_of_root_write: true,
  archive_slip: true,
  archive_entry_traversal: true,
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
    case 'archive_entry_traversal':
      return { code: ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE, detail: ARCHIVE_ENTRY_GAP }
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

/** `file_boundary` -> `evaluateFileBoundaryOracle`, dispatched on the validated mode (exhaustive `switch`). */
export function settleFileBoundary(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const reject = (code: string, why: string) =>
    rejectedSettlement(pathTemplate, code, why, 'file_boundary')
  const mode = fileBoundaryModeOf(input.mode)
  if (!mode) {
    const why = `unknown mode ${JSON.stringify(input.mode)} (${Object.keys(FILE_BOUNDARY_MODES)})`
    return reject('unknown_file_boundary_mode', why)
  }
  // Refused even when the script swallowed the mint's own refusal (fail closed; never a host temp dir).
  const refusal = modeRefusal(mode, core.fsSentinels)
  if (refusal) return reject(refusal.code, `${mode} cannot settle here: ${refusal.detail}`)
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const arm = (role: string) => firstRoleArm(state.exchanges, contracts, role)
  const [benignControl, variant] = [arm('benignControl'), arm('variant')]
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  if (!rec) {
    const why =
      `Mint the host out-of-root sentinel BEFORE the arms: ${FS_SENTINEL_MINT}; role:'variant' then targets ` +
      "s.path (read: enough '../' segments or absolute) or s.dir (write modes)."
    return reject('missing_fs_sentinel', why)
  }
  switch (mode) {
    case 'out_of_root_read': {
      const baseline = arm('baseline')
      const distinct = new Set([baseline, benignControl, variant]).size === 3
      if (!baseline || !benignControl || !variant || !distinct) {
        const why = `${mode} needs distinct role:"baseline", role:"benignControl", and role:"variant" exchanges.`
        return reject('missing_file_boundary_arms', why)
      }
      const v = evaluateFileBoundaryOracle({
        mode,
        sentinel: attestSentinel(core, rec, true, variant.origin),
        baseline: sealRoundExchange(core, state, baseline),
        benignControl: sealRoundExchange(core, state, benignControl),
        variant: sealRoundExchange(core, state, variant),
      })
      const ids = [baseline, benignControl, variant].map(e => e.exchangeId)
      const facts = () => fileBoundaryReadFacts(rec, variant, benignControl)
      return relayFileBoundary(v, variant, ids, facts)
    }
    case 'out_of_root_write':
    case 'archive_slip':
      if (!benignControl || !variant || benignControl.exchangeId === variant.exchangeId) {
        const why = `${mode} needs distinct role:"benignControl" and role:"variant" exchanges.`
        return reject('missing_file_boundary_arms', why)
      }
      return settleWriteMode(core, state, mode, rec, benignControl, variant)
    case 'archive_entry_traversal': // `modeRefusal` refuses it above; this arm keeps the switch exhaustive
      return reject(ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE, ARCHIVE_ENTRY_GAP)
    default:
      return assertNever(mode, 'file_boundary mode')
  }
}

function settleWriteMode(
  core: ProveHostCore,
  state: RoundState,
  mode: 'out_of_root_write' | 'archive_slip',
  rec: FsSentinelRecord,
  benignControl: RecordedRoundExchange,
  variant: RecordedRoundExchange,
): RoundExecutionResult {
  const snapBefore = rec.snapshots.filter(s => s.seq < benignControl.seq).at(-1)
  const snapAfterCtl = rec.snapshots.find(s => s.seq > benignControl.seq && s.seq < variant.seq)
  const snapAfterProbe = rec.snapshots.find(s => s.seq > variant.seq)
  if (!snapBefore || !snapAfterCtl || !snapAfterProbe) {
    const why =
      'Call kovo.mint("fsSnapshot") before role:"benignControl", between benignControl and variant, and after variant.'
    const path = normalizePathTemplate(variant.path)
    return rejectedSettlement(path, 'missing_fs_snapshots', why, 'file_boundary')
  }
  const { runId } = core
  const attestSnap = ({ seq, entries }: (typeof rec.snapshots)[number]) =>
    attestFileBoundaryDirSnapshot({ runId, dir: rec.dir, seq, entries })
  const v = evaluateFileBoundaryOracle({
    mode,
    sentinel: attestSentinel(core, rec, false, variant.origin),
    snapshotBefore: attestSnap(snapBefore),
    benignControl: sealRoundExchange(core, state, benignControl),
    snapshotAfterControl: attestSnap(snapAfterCtl),
    variant: sealRoundExchange(core, state, variant),
    snapshotAfterProbe: attestSnap(snapAfterProbe),
    roundExchanges: state.exchanges
      .filter(x => x !== benignControl && x !== variant)
      .map(x => sealRoundExchange(core, state, x)),
  })
  return relayFileBoundary(v, variant, [benignControl.exchangeId, variant.exchangeId], null)
}
