/**
 * What the host tells an unattended browser session refresh about the runs of its project: the scope it may reach and
 * the paths those runs modified. Read from storage right before every refresh, over every active run, never a sample.
 */
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import type { BoundaryStore } from '../../core/ports/boundary-storage.ts'
import { environmentModes, normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import { collectRunModifiedPaths } from './run-modified-paths.ts'

const unionOf = (
  policies: readonly ScopePolicy[],
  field: 'targetOrigins' | 'authOrigins' | 'assetOrigins' | 'routeDenylist',
): string[] => [...new Set(policies.flatMap(policy => [...(policy[field] ?? [])]))]

/** Every origin some run approved, every route any run denies, and the strictest mode (`environmentModes` order). */
function unionScope(policies: readonly [ScopePolicy, ...ScopePolicy[]]): ScopePolicy {
  if (policies.length === 1) return policies[0]
  return {
    mode: environmentModes.find(mode => policies.some(policy => policy.mode === mode))!,
    targetOrigins: unionOf(policies, 'targetOrigins'),
    authOrigins: unionOf(policies, 'authOrigins'),
    assetOrigins: unionOf(policies, 'assetOrigins'),
    routeDenylist: unionOf(policies, 'routeDenylist'),
  }
}

/**
 * The runs share the live target, so a write of ANY active run bars the path it modified, whichever run refreshes.
 * This refresh only ever reaches the live target (a lab fork's login host refuses captured sessions), so a write that
 * ran in a fork bars nothing; one whose universe was never attested may have reached the live target, so it still bars.
 * Scope is an approval: a refresh for one run keeps to what that run approved, and only a refresh for no run in
 * particular takes the union of the active runs (the project's own origins when none is active).
 */
export function resolveBrowserRefresherHostInputs(
  storage: BoundaryStore,
  projectId: string,
  persona: ResolvedPersona,
  approvedIdpOrigins?: readonly string[],
  explicitRunId?: string,
): { scopePolicy: ScopePolicy; modifiedPaths: string[] } {
  try {
    storage.flushNow()
  } catch (error) {
    // The rows already stored still judge this refresh.
    const reason = error instanceof Error ? error.message : String(error)
    console.warn(JSON.stringify({ type: 'auth.refresh_inputs.flush_failed', projectId, reason }))
  }
  const project = storage.project(projectId)
  const { boundaryRows } = storage
  const ownRunId = explicitRunId ? boundaryRows.projectRunId(project.id, explicitRunId) : null
  const activeRunIds = boundaryRows.nonTerminalProjectRunIds(project.id)

  const projectTargetOrigins = (): string[] => {
    const firstParty = boundaryRows
      .projectAssetOrigins(project.id)
      .filter(asset => !asset.thirdParty)
      .map(asset => asset.origin)
    const declared = [...(project.seeds ?? []), ...(project.defaultScope ?? [])]
    const origins = [...declared, ...firstParty, ...persona.originAllowlist]
      .map(raw => (raw ? normalizeScopeOrigin(raw) : null))
      .filter(origin => origin !== null)
    return [...new Set(origins)]
  }
  const runScope = (runId: string): ScopePolicy => {
    const policy = storage.scopePolicy(runId)
    return policy.targetOrigins.length > 0
      ? policy
      : { ...policy, targetOrigins: projectTargetOrigins() }
  }

  const [first, ...others] = (ownRunId === null ? activeRunIds : [ownRunId]).map(runScope)
  const scopePolicy: ScopePolicy =
    first === undefined
      ? {
          mode: project.environment === 'local-lab' ? 'ephemeral_lab' : 'prod_readonly',
          targetOrigins: projectTargetOrigins(),
          authOrigins: [...(approvedIdpOrigins ?? [])],
          routeDenylist: [],
        }
      : unionScope([first, ...others])
  const writers = new Set([...(ownRunId === null ? [] : [ownRunId]), ...activeRunIds])
  const liveWrites = boundaryRows
    .runWriteExchanges([...writers])
    .filter(({ forkId }) => forkId === null || forkId === CANONICAL_UNIVERSE)
  return {
    scopePolicy,
    modifiedPaths: collectRunModifiedPaths(liveWrites),
  }
}
