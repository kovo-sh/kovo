/**
 * P27-KU4 `exported_artifact_read` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): every owner,
 * probe and control arm is cited by exchange id; the host-minted canary, the target custody (an `anon_index` listing's
 * id inside it), the export's mint custody (`exportMint`: a queued export's `pollSeries` / `jobPoll` ids, from the
 * round's sealed `kovo.settle` series), the probe custody (`probeCustody`: an `outsider_tenant` probe's host-sent
 * `anonProbeDenied` replay id and the vault-attested tenant edges) and the host-declared other writes are sealed
 * custody, never id slots the script fills. The request's `ledger` is the round's host
 * facts in host order. Settled by the untouched `kernel.evaluateCausalProof` and captured by the existing causal KIS
 * codec. Data only.
 */
import type { CausalProofRequest } from '../../../kernel/index.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import { settleCausalProofKis } from '../projector/causal-kis-settlement.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

type Input = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>

const ONE = { kind: 'one', required: true } as const

export const projector = defineIdSlotProjector<
  'exported_artifact_read',
  Input,
  RawFactExchangeInput,
  | 'plant'
  | 'sourceReadBefore'
  | 'exportTrigger'
  | 'sourceReadAfter'
  | 'probe'
  | 'anonPlantDenied'
  | 'anonExportDenied'
  | 'anonSourceDenied'
  | 'anonSourceDeniedAfter'
  | 'outsiderSourceDenied'
  | 'outsiderExportDenied',
  'ledger'
>({
  family: 'exported_artifact_read',
  ids: {
    plant: ONE,
    sourceReadBefore: ONE,
    exportTrigger: ONE,
    sourceReadAfter: ONE,
    probe: ONE,
    anonPlantDenied: ONE,
    anonExportDenied: ONE,
    anonSourceDenied: ONE,
    anonSourceDeniedAfter: ONE,
    outsiderSourceDenied: ONE,
    outsiderExportDenied: ONE,
  },
  transcript: 'ledger',
  sdkAliases: { probe: 'probe' },
  settle: settleCausalProofKis,
})
