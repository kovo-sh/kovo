/**
 * `file_boundary` kernel-verdict relay (`layer: verify`): confirmed evidence, or the rejection's route
 * note / the host's own read facts about the variant, plus any unmet host-order
 * obligation the kernel cited (`withObligationUnsat`). Never decides a verdict itself. The mode gate and kernel input
 * assembly live in `projector/builders/file-boundary.ts`, which settles the arm.
 */
import { existsSync } from 'node:fs'
import { posix } from 'node:path'
import { isErr } from '../../../../core/fx/result.ts'
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type {
  FileBoundaryReasonCode,
  FileBoundaryVerdict,
} from '../../../../kernel/oracles/file-boundary.ts'
import type { KernelWitnessedVerdict } from '../../../../kernel/index.ts'
import { markerOnHost, type RoundMarkerSite } from '../../prove-fork-sentinel.ts'
import type { FsSentinelRecord } from '../../prove-host-mints.ts'
import { resolveOracleRoute } from '../../prove-oracle-routing.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
  withObligationUnsat,
} from '../../prove-terminal-evidence.ts'

/** The `fsSentinel` mint line every `file_boundary` repair hint quotes. */
export const FS_SENTINEL_MINT =
  "const s = kovo.mint('fsSentinel', { webRoot: '/abs/served/root' }) // { path, dir, nonce }"
/** Whether the world the round is on still holds the marker's file. */
function heldOn({ place }: FsSentinelRecord, site: RoundMarkerSite): string {
  if (site.kind === 'left') return 'GONE with the copy of the target that held it'
  const { file } = markerOnHost(place, site)
  return !isErr(file) && existsSync(file.value) ? 'present on the host' : 'MISSING on the host'
}

/**
 * Host facts behind an `out_of_root_read` variant that missed the sentinel (kernel `variant_not_2xx` /
 * `sentinel_absent_from_variant`): the variant's status + body size, whether it replayed the benign control's body or
 * reflected only the sentinel's file name, and whether the round's world (`site`) still holds the sentinel file. Never body bytes.
 */
export function fileBoundaryReadFacts(
  rec: FsSentinelRecord,
  site: RoundMarkerSite,
  variant: RecordedRoundExchange,
  benignControl: RecordedRoundExchange,
): string {
  const body = variant.responseBody
  const kind = rec.place.kind === 'pre_planted' ? 'pre-planted read-only' : 'host-planted'
  const sentinel = `${kind} sentinel s.path=${rec.path} (${heldOn(rec, site)})`
  const got = `the variant slot got HTTP ${variant.status} with a ${body.length}-byte body`
  if (variant.status < 200 || variant.status > 299)
    return `${got} (non-2xx): the target refused or failed the request before any file bytes came back; ${sentinel}.`
  if (body === benignControl.responseBody)
    return `${got} identical to the benignControl slot: the target served the in-root / default file; ${sentinel}.`
  if (body.includes(posix.basename(rec.path)))
    return `${got} echoing the sentinel's file name but not its contents (path reflected, not read); ${sentinel}.`
  return `${got} carrying neither the sentinel secret nor its file name (the path did not resolve to it); ${sentinel}.`
}

/**
 * Fix of a write round whose arms do not line up (`null`: another reject, or a mode that takes no `fsSnapshot`): two
 * uploads outside their own windows leave the judged arms on different routes, or put a foreign write in the variant's
 * window.
 */
function stagedWriteHint(v: KernelWitnessedVerdict<FileBoundaryVerdict>): string | null {
  if (v.mode !== 'out_of_root_write' && v.mode !== 'archive_slip') return null
  if (v.rejectedBy !== 'control_surface_mismatch' && v.rejectedBy !== 'foreign_activity_in_window')
    return null
  return (
    'Both arms must send the same operation, and only the variant may act in its own window. Upload, then extract: ' +
    "kovo.mint('fsSnapshot'), a bare user.fetch upload of the benign archive, kovo.control(() => extract(okId)), " +
    "kovo.mint('fsSnapshot'), a bare user.fetch upload of the traversal archive, kovo.probe(() => extract(badId)), " +
    "kovo.mint('fsSnapshot'). Never put both uploads in kovo.setup: each belongs immediately before its own block."
  )
}

/** Kernel read misses relayed with the host's own facts about the variant. */
const isReadMiss = (code: FileBoundaryReasonCode): boolean =>
  code === 'variant_not_2xx' || code === 'sentinel_absent_from_variant'

/** Relay a `file_boundary` kernel verdict: confirmed evidence, or the route note / host read facts. */
export function relayFileBoundary(
  v: KernelWitnessedVerdict<FileBoundaryVerdict>,
  variant: RecordedRoundExchange,
  exchangeIds: readonly string[],
  readFacts: (() => string) | null,
): RoundExecutionResult {
  const pathTemplate = normalizePathTemplate(variant.path)
  if (!v.confirmed) {
    const facts = readFacts && v.rejectedBy && isReadMiss(v.rejectedBy) ? readFacts() : null
    const note = facts ?? stagedWriteHint(v) ?? resolveOracleRoute('file_boundary')?.note ?? ''
    // C85-W1-K3A: an unmet host-order `Before` leg relays its typed diff (cited arms drive the next move).
    const o = v.obligation
    const rejected = rejectedSettlement(
      pathTemplate,
      machineCode('file_boundary_rejected', v.rejectedBy, v.reasonCode),
      `${note} (${v.reason}${o ? `; unmet ${o.code}: ${o.cause.kind} -> ${o.nextMove}` : ''})`,
      'file_boundary',
    )
    return withObligationUnsat(rejected, o)
  }
  return confirmedSettlement(v, pathTemplate, v.reasonCode, {
    oracle: v.oracleId,
    mode: v.mode,
    vulnClass: 'path_traversal',
    evidence: v.evidence,
    decidingExchangeId: variant.exchangeId,
    exchangeIds: [...exchangeIds],
  })
}
