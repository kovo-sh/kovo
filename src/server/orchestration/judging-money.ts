/**
 * What judging the findings of a run costs, and which finding is judged first when the money is short. The account itself is
 * the run's one spend ledger (`engine/llm-spend-ledger.ts#judgingAccount`).
 */
import { readTier2AttorneyConfig } from '../core/config/index.ts'
import type { LlmCallRates } from '../core/ports/llm-spend.ts'
import type { JudgingPrices } from '../engine/judging-money.ts'
import { ATTORNEY_BASH_TOOL } from '../engine/coding-swarm/tool-surface.ts'
import type { JudgingAccount } from '../engine/llm-spend-ledger.ts'
import {
  resolveProviderRuntimePolicy,
  type ProviderCallPurpose,
} from '../provider-runtime-policy.ts'
import { maxCallCostUsd } from '../runtime/llm/provider-core-options.ts'
import { estimatedRequestBytes } from '../runtime/llm/provider-core-stream.ts'
import { assertNever } from '../../shared/run-status.ts'
import { deriveVerifiedCvss31 } from '../verify/cvss-v31.ts'
import type { AttorneyBrief, BriefedCase } from '../verify/policy-corroboration/attorney-runner.ts'
import { defenseAttorneySystemPromptOf } from '../verify/policy-corroboration/case-file.ts'
import type { CaseFunding } from '../verify/policy-corroboration/case-funding.ts'
import { attorneyPoolOf, type ReviewerSession } from './pinned-repo-reviewer.ts'

/**
 * The CVSS score the sealed effect would have as a confirmed access-control finding: a changed state, then a read of what is
 * known to be another principal's, then any other read; a stored script that ran scores as stored XSS. Every other judged
 * case claims access control, and its lead names no finer class. The reviewer never sees it.
 */
export function seriousnessOf({ effect }: Pick<BriefedCase, 'effect'>): number {
  const scoreOf = (method: 'GET' | 'POST', isAnothers: boolean): number =>
    deriveVerifiedCvss31({
      ...{ vulnClass: 'bfla', method, actorTier: 'low_privilege', crossTenant: false },
      effectDataClass: isAnothers ? 'sensitive' : 'metadata',
    })?.score ?? 0
  switch (effect.kind) {
    case 'state_delta':
    case 'authority_gain':
      return scoreOf('POST', true)
    case 'disclosure': {
      const { bearing } = effect
      return scoreOf('GET', bearing.kind === 'principal' && bearing.mint === 'counterparty')
    }
    case 'stored_sink_execution':
      return (
        deriveVerifiedCvss31({
          ...{ vulnClass: 'xss', method: 'POST', actorTier: 'low_privilege', crossTenant: false },
        })?.score ?? 0
      )
    default:
      return assertNever(effect, 'LiveEffectWitness')
  }
}

/** The first request of the conversation that judges `brief`. */
export const judgingRequestBytes = ({
  system,
  caseFile,
  verdictTool,
}: Pick<AttorneyBrief, 'system' | 'caseFile' | 'verdictTool'>): number =>
  estimatedRequestBytes([system, caseFile, verdictTool, ATTORNEY_BASH_TOOL])

/**
 * The prices of the run's reviewer, from the first profile of its pool: a dearer failover is still set aside at its own
 * price when it is called. `null`: the run judges nothing.
 */
export function judgingPricesOf({
  graph,
  turnSource,
}: Pick<ReviewerSession, 'graph' | 'turnSource'>): JudgingPrices | null {
  const config = readTier2AttorneyConfig()
  if (config.kind === 'off' || turnSource === 'null' || graph.backend === null) return null
  const [profile] = attorneyPoolOf(config, graph.profiles)
  if (profile === undefined) return null
  const mostOf = (purpose: ProviderCallPurpose) => {
    const { maxTokens } = resolveProviderRuntimePolicy(profile, { role: 'tactical', purpose })
    return (requestBytes: number, listed: LlmCallRates | null): number =>
      maxCallCostUsd(profile, requestBytes, maxTokens, listed)
  }
  const reportUsd = mostOf('dedupe-judge')
  return {
    model: profile.model,
    emptyRequestBytes: estimatedRequestBytes([defenseAttorneySystemPromptOf(), ATTORNEY_BASH_TOOL]),
    callUsd: mostOf('worker'),
    // A check that reads before it reports (`fact-check-tools.ts`) sends its request once more. The few words of a read call,
    // and any further read, are paid from what the ceilings leave over. This keeps money; it limits no check's calls.
    checkUsd: (requestBytes, listed) =>
      maxCallCostUsd(profile, requestBytes, 0, listed) + reportUsd(requestBytes, listed),
  }
}

/** The close's pass pays for its cases from the run's account. */
export const caseFundingOf = (account: JudgingAccount): CaseFunding => ({
  seriousnessOf,
  ask: ({ leadId, brief }, rank, signal) =>
    account.open(leadId, judgingRequestBytes(brief), rank, signal),
  ended: ({ leadId }) => account.ended(leadId),
})
