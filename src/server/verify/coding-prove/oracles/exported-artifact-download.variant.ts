/**
 * `exported_artifact_download` variant of the `missing_authentication` host preparation (`layer: verify`, CWE-306 /
 * 862): a credential-free download of the file an owner's export produced from a private record (the kernel's
 * `exported_artifact_read` causal family; the route is named apart from the family so no family switch arm reads as a
 * route branch). The variant binds the script's role-tagged arms (exactly one exchange per role) or, for a round that
 * tagged no owner arm but marked `kovo.setup(plant)` and `kovo.probe` around a polled queued (or synchronous) export,
 * derives them from the host ledger (`prove-exported-artifact-ledger-arms.ts`, fail closed), and arms the
 * live causal producer (`prove-causal-exported-artifact-producer.ts`: host-sent anonymous / other-tenant controls); the
 * builder settles the armed request (`projector/exported-artifact-settlement.ts`). The mode only says whether the script
 * bound a listing arm: the producer derives the kernel's target custody from who sent the probe and that listing. The
 * host never judges a status, a body or the artifact URL.
 */
import type { RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  EXPORTED_ARTIFACT_DOWNLOAD_ORACLE,
  type PreparedExportedArtifact,
} from '../projector/exported-artifact-settlement.ts'
import {
  armExportedArtifactCausal,
  type ExportedArtifactClaim,
  type ExportedArtifactMode,
} from '../prove-causal-exported-artifact-producer.ts'
import { oracleModeContractsOf } from '../prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { withRejectFacts } from '../prove-reject-facts-types.ts'
import { contractRoleSlotGap } from '../prove-role-arity.ts'
import { inferPathTemplate, type RoundState } from '../prove-round-state.ts'
import { rejectedSettlement } from '../prove-terminal-evidence.ts'
import { ledgerArmsOf } from '../prove-exported-artifact-ledger-arms.ts'

const MODES: readonly ExportedArtifactMode[] = ['sub_capability', 'anon_index']
const OWNER_ROLES = ['plant', 'sourceReadBefore', 'exportTrigger', 'sourceReadAfter'] as const
const ARM_ROLES = [...OWNER_ROLES, 'probe'] as const

/** Whether the round marked a `kovo.probe` and tagged none of the owner arms: its owner arms come from the ledger. */
function ledgerDerivedRound(state: Pick<RoundState, 'proveCalls' | 'exchanges'>): boolean {
  return (
    state.proveCalls.length > 0 &&
    !state.exchanges.some(
      e => e.roleTag !== undefined && (OWNER_ROLES as readonly string[]).includes(e.roleTag),
    )
  )
}

/** The host preparation of a `missing_authentication` arm routed from this route; `null` for every other route. */
export async function prepareExportedArtifactDownloadVariant(
  ctx: RouteSettlementContext,
): Promise<PreparedExportedArtifact | null> {
  if (ctx.plan.route.canonical !== EXPORTED_ARTIFACT_DOWNLOAD_ORACLE) return null
  return prepareExportedArtifactDownload(ctx)
}

/** A claim gap the round settles on before any host send. */
const gap = (
  result: Extract<PreparedExportedArtifact, { readonly kind: 'settled' }>['result'],
): PreparedExportedArtifact => ({ kind: 'settled', result })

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
        hint: `Bind the ${role} arm: await kovo.control('${role}', () => user.fetch(url, init)).`,
      }
    : {
        kind: 'gap',
        reasonCode: 'ambiguous_witness_role',
        hint: `Bind exactly one ${role} arm (got ${tagged.length}).`,
      }
}

async function prepareExportedArtifactDownload(
  ctx: RouteSettlementContext,
): Promise<PreparedExportedArtifact> {
  const { core, state, input } = ctx
  const pathTemplate = inferPathTemplate(input, state)
  const mode = MODES.find(m => m === (input.mode ?? 'sub_capability'))
  if (mode === undefined)
    return gap(
      rejectedSettlement(
        pathTemplate,
        'exported_artifact_mode_unknown',
        `Name the mode: ${MODES.join(' or ')}.`,
      ),
    )
  const ledger = ledgerDerivedRound(state) ? ledgerArmsOf(state) : null
  if (ledger?.kind === 'gap')
    return gap(
      rejectedSettlement(
        pathTemplate,
        'exported_artifact_ledger_arm_unbound',
        `The host ledger pins no single ${ledger.role} (${ledger.count} candidates): kovo.setup(plant), then kovo.probe(fn) ` +
          'around ONE owner read, ONE export, ONE polled job (none when the export write itself answers with the file URL) ' +
          'and ONE re-read, or name every role with kovo.control.',
      ),
    )
  const tagged = ledger === null ? ARM_ROLES : (['probe'] as const)
  const roles = mode === 'anon_index' ? [...tagged, 'index'] : tagged
  const arms = new Map<string, RecordedProveExchange>(
    ledger === null ? [] : OWNER_ROLES.map(role => [role, ledger[role]] as const),
  )
  for (const role of roles) {
    const bound = armOf(state, role)
    if (bound.kind === 'gap')
      return gap(
        withRejectFacts(
          rejectedSettlement(pathTemplate, bound.reasonCode, bound.hint),
          bound.reasonCode === 'missing_witness_role'
            ? contractRoleSlotGap(
                core.personaMap.keys(),
                state.exchanges,
                oracleModeContractsOf(EXPORTED_ARTIFACT_DOWNLOAD_ORACLE, mode),
                {},
              )
            : null,
        ),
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
  const arming = await armExportedArtifactCausal(core, state, claim)
  return { kind: 'claimed', mode, probePath: claim.probe.path, arming }
}
