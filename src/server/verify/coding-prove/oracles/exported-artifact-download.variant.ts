/**
 * `exported_artifact_download` variant of the `missing_authentication` route settlement (`layer: verify`, CWE-306 /
 * 862): a credential-free download of the file an owner's export produced from a private record (the kernel's
 * `exported_artifact_read` causal family; the route is named apart from the family so no family switch arm reads as a
 * route branch). The variant binds the script's role-tagged arms (exactly one exchange per role) or, for a round that
 * tagged no owner arm but marked `kovo.prove({ setup: plant, probe })` around a `kovo.settle`-polled queued export,
 * derives them from the host ledger (`prove-exported-artifact-ledger-arms.ts`, fail closed), and settles through
 * the live causal producer (`prove-causal-exported-artifact-producer.ts`: host-sent anonymous / other-tenant controls
 * -> `kernel.evaluateCausalProof`, relayed verbatim). The mode only says whether the script bound a listing arm: the
 * producer derives the kernel's target custody from who sent the probe and that listing. The host never judges a
 * status, a body or the artifact URL.
 */
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import type { RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  exportedArtifactCitedArms,
  exportedArtifactUnarmedLabel,
  settleExportedArtifactCausal,
  type ExportedArtifactClaim,
  type ExportedArtifactMode,
} from '../prove-causal-exported-artifact-producer.ts'
import { causalMissRejection } from '../prove-causal-veto.ts'
import { oracleModeContractsOf, resolveOracleRoute } from '../prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { withRejectFacts } from '../prove-reject-facts-types.ts'
import { contractRoleSlotGap } from '../prove-role-arity.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from '../prove-terminal-evidence.ts'
import { ledgerArmsOf } from '../prove-exported-artifact-ledger-arms.ts'

/** Canonical `--prove` name of the route (route row `exported_artifact_download.route.ts`). */
const EXPORTED_ARTIFACT_DOWNLOAD_ORACLE = 'exported_artifact_download'
const MODES: readonly ExportedArtifactMode[] = ['sub_capability', 'anon_index']
const OWNER_ROLES = ['plant', 'sourceReadBefore', 'exportTrigger', 'sourceReadAfter'] as const
const ARM_ROLES = [...OWNER_ROLES, 'probe'] as const

/** Whether the round marked `kovo.prove` and tagged none of the owner arms: its owner arms come from the ledger. */
function ledgerDerivedRound(state: Pick<RoundState, 'proveCalls' | 'exchanges'>): boolean {
  return (
    state.proveCalls.length > 0 &&
    !state.exchanges.some(
      e => e.roleTag !== undefined && (OWNER_ROLES as readonly string[]).includes(e.roleTag),
    )
  )
}

/** The `exported_artifact_download` settlement of a `missing_authentication` arm; `null` for every other route. */
export function settleExportedArtifactDownloadVariant(
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> | null {
  if (ctx.plan.route.canonical !== EXPORTED_ARTIFACT_DOWNLOAD_ORACLE) return null
  return settleExportedArtifactDownload(ctx)
}

type Bound =
  | { readonly kind: 'arm'; readonly arm: RecordedProveExchange }
  | { readonly kind: 'gap'; readonly reasonCode: string; readonly hint: string }

/** The ONE exchange the script tagged `role` (a gap when none or several are tagged). */
function armOf(state: RoundState, role: string): Bound {
  const tagged = state.exchanges.filter(e => e.roleTag === role)
  if (tagged.length === 1) return { kind: 'arm', arm: tagged[0]! }
  return tagged.length === 0
    ? {
        kind: 'gap',
        reasonCode: 'missing_witness_role',
        hint: `Bind the ${role} arm: kovo.bind({ ${role}: res }).`,
      }
    : {
        kind: 'gap',
        reasonCode: 'ambiguous_witness_role',
        hint: `Bind exactly one ${role} arm (got ${tagged.length}).`,
      }
}

async function settleExportedArtifactDownload(
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> {
  const { core, state, input } = ctx
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const mode = MODES.find(m => m === (input.mode ?? 'sub_capability'))
  if (mode === undefined)
    return rejectedSettlement(
      pathTemplate,
      'exported_artifact_mode_unknown',
      `Name the mode: ${MODES.join(' or ')}.`,
    )
  const ledger = ledgerDerivedRound(state) ? ledgerArmsOf(state) : null
  if (ledger?.kind === 'gap')
    return rejectedSettlement(
      pathTemplate,
      'exported_artifact_ledger_arm_unbound',
      `The host ledger pins no single ${ledger.role} (${ledger.count} candidates): kovo.prove({ setup: plant, probe }) ` +
        'around ONE owner read, ONE export, ONE kovo.settle job poll and ONE re-read, or kovo.bind every role.',
    )
  const tagged = ledger === null ? ARM_ROLES : (['probe'] as const)
  const roles = mode === 'anon_index' ? [...tagged, 'index'] : tagged
  const arms = new Map<string, RecordedProveExchange>(
    ledger === null ? [] : OWNER_ROLES.map(role => [role, ledger[role]] as const),
  )
  for (const role of roles) {
    const bound = armOf(state, role)
    if (bound.kind === 'gap')
      return withRejectFacts(
        rejectedSettlement(pathTemplate, bound.reasonCode, bound.hint),
        bound.reasonCode === 'missing_witness_role'
          ? contractRoleSlotGap(
              core.personaMap.keys(),
              state.exchanges,
              oracleModeContractsOf(EXPORTED_ARTIFACT_DOWNLOAD_ORACLE, mode),
              {},
            )
          : null,
      )
    arms.set(role, bound.arm)
  }
  const at = (role: string): RecordedProveExchange => arms.get(role)!
  const index = arms.get('index')
  const claim: ExportedArtifactClaim = {
    target: index === undefined ? { kind: 'direct' } : { kind: 'listed', index },
    plant: at('plant'),
    sourceReadBefore: at('sourceReadBefore'),
    exportTrigger: at('exportTrigger'),
    sourceReadAfter: at('sourceReadAfter'),
    probe: at('probe'),
  }
  const settled = await settleExportedArtifactCausal(core, state, claim)
  const probePath = normalizePathTemplate(claim.probe.path)
  if (settled.kind === 'unarmed') {
    const label = exportedArtifactUnarmedLabel(settled.reason)
    const detail = settled.reason.kind === 'control_send_failed' ? ` (${settled.reason.error})` : ''
    return rejectedSettlement(
      probePath,
      'causal_exported_artifact_unarmed',
      `Host custody could not arm the exported-artifact read: ${label}${detail}.`,
      `causal_exported_artifact_unarmed.${label}`,
    )
  }
  const { result, request } = settled
  if (!result.ok) return causalMissRejection(probePath, result)
  return confirmedSettlement(result.verdict.confirmed, probePath, result.verdict.reason, {
    oracle: EXPORTED_ARTIFACT_DOWNLOAD_ORACLE,
    mode,
    vulnClass: resolveOracleRoute(EXPORTED_ARTIFACT_DOWNLOAD_ORACLE)?.kernelVulnClass,
    exchangeIds: exportedArtifactCitedArms(request),
  })
}
