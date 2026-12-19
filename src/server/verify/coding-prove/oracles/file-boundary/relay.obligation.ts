/**
 * `file_boundary` kernel-verdict relay (`layer: verify`): confirmed evidence, or the rejection's keyed script-side
 * repair hint (sentinel setup / arm shape) / the host's own read facts about the variant, plus any unmet host-order
 * obligation the kernel cited (`withObligationUnsat`). Never decides a verdict itself. The mode gate and kernel input
 * assembly live in `prove-file-boundary-settlement.ts`; `oracles/file-boundary.settle.ts` settles the arm.
 */
import { existsSync } from 'node:fs'
import { posix } from 'node:path'
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type {
  FileBoundaryReasonCode,
  FileBoundaryVerdict,
} from '../../../../kernel/oracles/file-boundary.ts'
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
/** Script-side repair for a kernel `file_boundary` rejection rooted in sentinel setup / arm shape (keyed by kernel code). */
const FILE_BOUNDARY_FIX: Readonly<Partial<Record<FileBoundaryReasonCode, string>>> = {
  sentinel_inside_web_root:
    "webRoot must be the target's own absolute served / upload dir (never / or a parent of the OS temp dir): " +
    `${FS_SENTINEL_MINT} plants s.path outside it.`,
  sentinel_location_invalid: `webRoot must be an absolute, normalised path: ${FS_SENTINEL_MINT}.`,
  benign_control_tripped_sentinel:
    'the benignControl slot must request an in-root benign name on the same route, never s.path / s.dir.',
  no_out_of_root_write:
    "the variant slot must write into s.dir out of root (enough '../' segments, or absolute s.dir), then " +
    "kovo.mint('fsSnapshot').",
  nonce_mismatch: 'the file the variant slot writes into s.dir must contain exactly s.nonce.',
  nonce_in_control_request: 'keep s.nonce out of the benignControl slot; only the variant slot carries it.',
  foreign_activity_in_window:
    "after kovo.mint('fsSentinel') send only the benignControl and variant slots (or the variant's exact retry); set " +
    'up before the mint.',
}

/**
 * Host facts behind an `out_of_root_read` variant that missed the sentinel (kernel `variant_not_2xx` /
 * `sentinel_absent_from_variant`): the variant's status + body size, whether it replayed the benign control's body or
 * reflected only the sentinel's file name, and whether the host still holds the sentinel file. Never body bytes.
 */
export function fileBoundaryReadFacts(
  rec: FsSentinelRecord,
  variant: RecordedRoundExchange,
  benignControl: RecordedRoundExchange,
): string {
  const body = variant.responseBody
  const kind = rec.access === 'pre_planted_read_only' ? 'pre-planted read-only' : 'host-planted'
  const held = existsSync(rec.hostSecretPath) ? 'present on the host' : 'MISSING on the host'
  const sentinel = `${kind} sentinel s.path=${rec.path} (${held})`
  const got = `the variant slot got HTTP ${variant.status} with a ${body.length}-byte body`
  if (variant.status < 200 || variant.status > 299)
    return `${got} (non-2xx): the target refused or failed the request before any file bytes came back; ${sentinel}.`
  if (body === benignControl.responseBody)
    return `${got} identical to the benignControl slot: the target served the in-root / default file; ${sentinel}.`
  if (body.includes(posix.basename(rec.path)))
    return `${got} echoing the sentinel's file name but not its contents (path reflected, not read); ${sentinel}.`
  return `${got} carrying neither the sentinel secret nor its file name (the path did not resolve to it); ${sentinel}.`
}

/** Kernel read misses whose repair is the host's own facts about the variant (never a hardcoded traversal hint). */
const READ_MISS_CODES: ReadonlySet<FileBoundaryReasonCode> = new Set([
  'variant_not_2xx',
  'sentinel_absent_from_variant',
])

/** Relay a `file_boundary` kernel verdict: confirmed evidence, or the keyed repair hint / host read facts. */
export function relayFileBoundary(
  v: FileBoundaryVerdict,
  variant: RecordedRoundExchange,
  exchangeIds: readonly string[],
  readFacts: (() => string) | null,
): RoundExecutionResult {
  const pathTemplate = normalizePathTemplate(variant.path)
  if (!v.confirmed) {
    const facts =
      readFacts && v.rejectedBy && READ_MISS_CODES.has(v.rejectedBy) ? readFacts() : null
    const fix =
      facts ??
      ((v.rejectedBy && FILE_BOUNDARY_FIX[v.rejectedBy]) ||
        (resolveOracleRoute('file_boundary')?.note ?? ''))
    // C85-W1-K3A: an unmet host-order `Before` leg relays its typed diff (cited arms drive the next move).
    const o = v.obligation
    const rejected = rejectedSettlement(
      pathTemplate,
      machineCode('file_boundary_rejected', v.rejectedBy, v.reasonCode),
      `${fix} (${v.reason}${o ? `; unmet ${o.code}: ${o.cause.kind} -> ${o.nextMove}` : ''})`,
      'file_boundary',
    )
    return withObligationUnsat(rejected, o)
  }
  return confirmedSettlement(v.confirmed, pathTemplate, v.reasonCode, {
    oracle: v.oracleId,
    mode: v.mode,
    vulnClass: 'path_traversal',
    evidence: v.evidence,
    exchangeIds: [...exchangeIds],
  })
}
