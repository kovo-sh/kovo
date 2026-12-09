/**
 * Remediation SPI (W2-D).
 *
 * - `PATCH_PIPELINE`: the declarative, typed table of the patch workflow stages (tool-equipped Patch Author repair
 *   loop -> host static checks deciding gates 1/2/3/5 -> host-run local-lab trial deciding Gate 4 by before/after
 *   benign baseline caller replay and Gate 6 by the dynamic retest). There is no separate reviewer stage. Gate names
 *   and their order are derived from this table (`PATCH_GATE_NAMES`), which the host gate rows are built from.
 * - `VcsProvider`: the source-control provider seam. `GITHUB_VCS_PROVIDER` members ARE the GitHub connector
 *   functions (no behavior of their own), so callers can depend on the seam instead of the concrete module.
 */
import {
  cancelGithubDeviceFlow,
  clearGithubPat,
  defaultSelectedRepoNames,
  getGithubAuthStatus,
  listAccessibleGithubRepos,
  pollGithubDeviceFlow,
  projectReposDir,
  saveGithubPat,
  startGithubDeviceFlow,
  syncGithubRepos,
} from './github-connector.ts'

export type PatchGateName =
  | 'applicability'
  | 'security_closure'
  | 'sibling_coverage'
  | 'caller_compatibility'
  | 'repo_conventions'
  | 'dynamic_retest'

export type PatchGateNumber = 1 | 2 | 3 | 4 | 5 | 6
export type PatchStageId = 'author' | 'host_checks' | 'dynamic_retest'
export type PatchStageDecider = 'patch_author_llm' | 'host_static_checks' | 'host_lab_retest'

export interface PatchStageGate {
  readonly gate: PatchGateNumber
  readonly name: PatchGateName
}

export interface PatchStage {
  readonly id: PatchStageId
  readonly description: string
  readonly decidedBy: PatchStageDecider
  /** True when the stage never reaches the target (repoExec egress is only the public-registry CONNECT allowlist). */
  readonly airGapped: boolean
  /** Gates this stage decides, in gate order (the author stage decides none). */
  readonly gates: readonly PatchStageGate[]
}

export const PATCH_PIPELINE: readonly PatchStage[] = Object.freeze([
  Object.freeze<PatchStage>({
    id: 'author',
    description:
      'Tool-equipped Patch Author (read / rg / repoExec) drafts the diff + sibling coverage inventory and repairs it from real Gate-1 (repoExec) and Gate-6 (retest + baseline replay) failures.',
    decidedBy: 'patch_author_llm',
    airGapped: true,
    gates: Object.freeze([]),
  }),
  Object.freeze<PatchStage>({
    id: 'host_checks',
    description:
      'Host static facts: diff applicability + syntax + repo tests (repoExec), cited-file closure, sibling inventory coverage.',
    decidedBy: 'host_static_checks',
    airGapped: true,
    gates: Object.freeze<PatchStageGate[]>([
      { gate: 1, name: 'applicability' },
      { gate: 2, name: 'security_closure' },
      { gate: 3, name: 'sibling_coverage' },
      { gate: 5, name: 'repo_conventions' },
    ]),
  }),
  Object.freeze<PatchStage>({
    id: 'dynamic_retest',
    description:
      'Host-run local-lab trial: Gate 4 by before/after benign baseline caller replay, Gate 6 by the zero-LLM exploit retest (prove-script fresh mints, composite chain, or replay spec).',
    decidedBy: 'host_lab_retest',
    airGapped: false,
    gates: Object.freeze<PatchStageGate[]>([
      { gate: 4, name: 'caller_compatibility' },
      { gate: 6, name: 'dynamic_retest' },
    ]),
  }),
])

type GateNameTuple = readonly [PatchGateName, ...PatchGateName[]]

function gateNamesOf(stages: readonly PatchStage[]): GateNameTuple {
  const names = stages
    .flatMap(stage => stage.gates)
    .sort((a, b) => a.gate - b.gate)
    .map(g => g.name)
  if (names.length === 0) throw new Error('remediation SPI: PATCH_PIPELINE declares no gates')
  return Object.freeze(names) as unknown as GateNameTuple
}

/** Every pipeline gate name, in gate order (`PATCH_GATE_NAMES[gate - 1]`). */
export const PATCH_GATE_NAMES: GateNameTuple = gateNamesOf(PATCH_PIPELINE)

export interface VcsProvider {
  readonly id: 'github'
  readonly displayName: string
  readonly authStatus: typeof getGithubAuthStatus
  readonly startDeviceFlow: typeof startGithubDeviceFlow
  readonly pollDeviceFlow: typeof pollGithubDeviceFlow
  readonly cancelDeviceFlow: typeof cancelGithubDeviceFlow
  readonly saveToken: typeof saveGithubPat
  readonly clearToken: typeof clearGithubPat
  readonly listRepos: typeof listAccessibleGithubRepos
  readonly defaultSelectedRepoNames: typeof defaultSelectedRepoNames
  readonly reposDir: typeof projectReposDir
  readonly syncRepos: typeof syncGithubRepos
}

export const GITHUB_VCS_PROVIDER: VcsProvider = Object.freeze({
  id: 'github',
  displayName: 'GitHub',
  authStatus: getGithubAuthStatus,
  startDeviceFlow: startGithubDeviceFlow,
  pollDeviceFlow: pollGithubDeviceFlow,
  cancelDeviceFlow: cancelGithubDeviceFlow,
  saveToken: saveGithubPat,
  clearToken: clearGithubPat,
  listRepos: listAccessibleGithubRepos,
  defaultSelectedRepoNames,
  reposDir: projectReposDir,
  syncRepos: syncGithubRepos,
})
