/**
 * Host preparation of `file_boundary` (`layer: verify`; Council 2 M5). Every mode settles on the round as recorded,
 * except a blind `out_of_root_read`: one the pure kernel rejects ONLY because no response carried the sentinel. The host
 * then re-runs its three arms between sensor drain fences (`prove-file-boundary-vfs.ts`) and the builder seals that run
 * beside the kernel-resolved opens it captured. No sensor, no mount, or no recorded open of the sentinel: nothing is sent.
 */
import { evaluateFileBoundaryOracle } from '../../../kernel/index.ts'
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  fileBoundaryBlindReadOf,
  type FileBoundaryEvidence,
} from '../projector/builders/file-boundary.ts'
import { runVfsReadArms } from '../prove-file-boundary-vfs.ts'

export const prepare: ArmPrepare<FileBoundaryEvidence> = async ctx => ({
  kind: 'ready',
  evidence: await evidenceOf(ctx),
})

async function evidenceOf({
  core,
  state,
  input,
}: RouteSettlementContext): Promise<FileBoundaryEvidence> {
  const prepared = { kind: 'transcript' } as const
  if (core.planeCaptures.kind !== 'bound') return prepared
  const built = fileBoundaryBlindReadOf({ core, state, input, prepared })
  if (built === null) return prepared
  if (evaluateFileBoundaryOracle(built.custody).rejectedBy !== 'sentinel_absent_from_variant')
    return prepared
  const { rec, sources } = built.blindRead
  const out = await runVfsReadArms(core, state, rec, sources)
  if (out.kind === 'ran') return { kind: 'file_boundary_vfs', run: out.run }
  core.onCounter?.(`coding_prove.file_boundary.vfs_not_run.${out.reason}`)
  return prepared
}
