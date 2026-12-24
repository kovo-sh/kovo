/**
 * DJBLH W1-A1 `file_boundary` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): every mode
 * (`out_of_root_read`, `out_of_root_write`, `archive_slip`, `archive_entry_traversal`) judges host-witnessed wire
 * exchanges (sealed by their host witness) against a host-attested sentinel / directory snapshot / archive canary,
 * so every field is sealed host custody. Settled by the untouched kernel and returned verbatim (no KIS codec
 * captures this family yet). Data only.
 */
import { evaluateFileBoundaryOracle, type KernelWitnessedVerdict } from '../../../kernel/index.ts'
import type {
  FileBoundaryInput,
  FileBoundaryVerdict,
} from '../../../kernel/oracles/file-boundary.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'file_boundary',
  FileBoundaryInput,
  never,
  KernelWitnessedVerdict<FileBoundaryVerdict>
>({
  family: 'file_boundary',
  inputs: { mode: 'required', benignControl: 'required', variant: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: evaluateFileBoundaryOracle(input) }),
})
