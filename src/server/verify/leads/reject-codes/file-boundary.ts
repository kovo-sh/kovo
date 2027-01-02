import type { FileBoundaryRejectCode } from '../../../kernel/oracles/file-boundary.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  // C54-K4-ZIP file_boundary archive_entry_traversal: the download is no valid ZIP, has no canary-bound escaping entry,
  // or the benign control archive escapes too (the server ships traversal regardless of the uploader).
  archive_canary_missing: 'attempt_defect',
  archive_control_contaminated: 'attempt_defect',
  archive_invalid_zip: 'attempt_defect',
  archive_no_escaping_entry: 'attempt_defect',
  benign_control_tripped_sentinel: 'attempt_defect',
  no_out_of_root_write: 'target_safe',
  nonce_mismatch: 'attempt_defect',
  sentinel_absent_from_variant: 'target_safe',
  sentinel_in_baseline: 'attempt_defect',
  variant_not_2xx: 'attempt_defect',
} as const satisfies Partial<Record<FileBoundaryRejectCode, RefutedReading>>

const KERNEL = {
  // C27-W1-K2 file boundary: an unattested / weak / mislocated sentinel, unsealed snapshot or exchange, or an unrecorded
  // plane is integrity; arm-shape, chronology and dirty-sentinel-dir defects are host-resuppliable controls.
  unknown_mode: 'script_defect',
  sentinel_unattested: 'script_defect',
  sentinel_kind_mismatch: 'script_defect',
  sentinel_short_or_malformed: 'script_defect',
  sentinel_predictable: 'script_defect',
  sentinel_location_invalid: 'script_defect',
  sentinel_inside_web_root: 'script_defect',
  snapshot_unattested: 'script_defect',
  snapshot_run_mismatch: 'script_defect',
  snapshot_dir_mismatch: 'script_defect',
  exchange_unattested: 'script_defect',
  sentinel_echoed_in_request: 'script_defect',
  response_unrecorded: 'script_defect',
  request_unrecorded: 'script_defect',
  arm_method_mismatch: 'flash_suppliable',
  control_surface_mismatch: 'flash_suppliable',
  arm_principal_mismatch: 'flash_suppliable',
  chronology_mismatch: 'flash_suppliable',
  baseline_not_2xx: 'flash_suppliable',
  variant_identical_to_control: 'flash_suppliable',
  sentinel_dir_not_empty: 'flash_suppliable',
  nonce_in_control_request: 'flash_suppliable',
  // C54-K4-ZIP archive_entry_traversal: a truncated archive or an echoed client-built archive is integrity; an invalid
  // benign control or a self / non-distinct downloader is a host-resuppliable arm.
  archive_body_truncated: 'script_defect',
  archive_uploaded_echo: 'script_defect',
  archive_control_invalid_zip: 'flash_suppliable',
  archive_self_download: 'flash_suppliable',
} as const satisfies Record<
  Exclude<
    FileBoundaryRejectCode,
    SharedRejectCode | 'foreign_activity_in_window' | keyof typeof REFUTED
  >,
  NonRefutedRejectClass
>

/** `file_boundary` oracle reject codes (`kernel/oracles/file-boundary*.ts`, `kernel/wire-archive-leaves.ts`). */
export const FILE_BOUNDARY_REJECT_CODES: OracleRejectCodes = {
  registry: 'file-boundary',
  kernel: KERNEL,
  host: {
    // archive_entry_traversal settlement: no host-minted archiveEntryCanary before the arms (a resuppliable mint), or the
    // variant download has no complete broker byte capture (UTF-8 / secret-bearing / truncated body): a host
    // ceiling, never a refutation.
    missing_archive_entry_canary: 'flash_suppliable',
    archive_entry_custody_unavailable: 'structural_block',
    // file_boundary settlement (`projector/builders/file-boundary.ts`, `oracles/file-boundary/relay.obligation.ts`): missing arms,
    // fs sentinel or snapshots, an unknown mode, or a kernel relay without a machine code; never judged, never refuted.
    missing_file_boundary_arms: 'inconclusive',
    file_boundary_read_missing_baseline: 'inconclusive',
    missing_fs_sentinel: 'inconclusive',
    missing_fs_snapshots: 'inconclusive',
    unknown_file_boundary_mode: 'inconclusive',
    file_boundary_rejected: 'inconclusive',
    // An asynchronous write (`preparations/file-boundary.ts`): the benign control was watched for less time than the
    // probe's write took, or an entry without the nonce appeared while the host waited; the kernel judged neither.
    fs_async_control_watch_short: 'inconclusive',
    fs_async_unexpected_entry_in_drop: 'inconclusive',
  },
  refuted: REFUTED,
}
