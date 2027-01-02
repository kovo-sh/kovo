/**
 * What judging the findings of a run costs, and which finding is judged first when the money is short. The account itself is
 * the run's one spend ledger (`engine/llm-spend-ledger.ts#judgingAccount`).
 */
import { readTier2AttorneyConfig } from '../core/config/index.ts'
import { RECORDED_JUDGING_USE, type RecordedUse } from '../core/budgets/run-safety-budgets-llm.ts'
import { JudgingMoney, type JudgingPrices } from '../engine/judging-money.ts'
import { resolveV9RepoDir } from '../engine/multirepo-layout.ts'
import { leastBudgetOf } from '../engine/scan-least-budget.ts'
import { ATTORNEY_BASH_TOOL } from '../engine/coding-swarm/tool-surface.ts'
import type { JudgingAccount } from '../engine/llm-spend-ledger.ts'
import { resolveProviderRuntimePolicy } from '../provider-runtime-policy.ts'
import { estimateCostUsd, maxCallCostUsd } from '../runtime/llm/provider-core-options.ts'
import { estimatedRequestBytes } from '../runtime/llm/provider-core-stream.ts'
import { priceKey } from '../runtime/llm/provider-routing.ts'
import {
  privateModelProfiles,
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../runtime/llm/model-settings.ts'
import type { Store } from '../store.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { LeastBudget } from '../../shared/scan-budget.ts'
import { deriveVerifiedCvss31 } from '../verify/cvss-v31.ts'
import type { AttorneyBrief, BriefedCase } from '../verify/policy-corroboration/attorney-runner.ts'
import { defenseAttorneySystemPromptOf } from '../verify/policy-corroboration/case-file.ts'
import type { CaseFunding } from '../verify/policy-corroboration/case-funding.ts'
import { omittedExchangeToolsOf } from '../verify/policy-corroboration/omitted-exchange-tools.ts'
import { attorneyPoolOf, type ReviewerSession } from './pinned-repo-reviewer.ts'

/**
 * The CVSS score the sealed effect would have as a confirmed access-control finding: a changed state, then a read of what is
 * known to be another principal's, then any other read; a stored script that ran scores as stored XSS, and
 * an open cross-site redirect as a forged request. Every other judged case claims access control, and its lead names no finer class. The reviewer never sees it.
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
    case 'credential_takeover':
      return scoreOf('POST', true)
    case 'accepted_write':
      // Nobody saw it change anything: it takes no money from an effect the host did see.
      return scoreOf('GET', false)
    case 'minted_credential_reach':
      return scoreOf(effect.counterparty.kind === 'record_changed' ? 'POST' : 'GET', true)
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
    case 'cross_site_redirect_open':
      // Another site's page drove the victim's browser: what a forged cross-site request of it scores.
      return (
        deriveVerifiedCvss31({
          ...{ vulnClass: 'csrf', method: 'POST', actorTier: 'low_privilege', crossTenant: false },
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
  omittedExchanges,
}: Pick<AttorneyBrief, 'system' | 'caseFile' | 'verdictTool' | 'omittedExchanges'>): number =>
  estimatedRequestBytes([
    ...[system, caseFile, verdictTool, ATTORNEY_BASH_TOOL],
    ...omittedExchangeToolsOf({ omittedExchanges }),
  ])

/**
 * The prices of the run's reviewer, from the first profile of its pool: a dearer failover is still set aside at its own
 * price when it is called. `null`: the run judges nothing.
 */
export function judgingPricesOf({
  graph,
  turnSource,
}: Pick<ReviewerSession, 'graph' | 'turnSource'>): JudgingPrices | null {
  return turnSource === 'null' || graph.backend === null ? null : reviewerPricesOf(graph.profiles)
}

function reviewerPricesOf(profiles: readonly ResolvedModelProfile[]): JudgingPrices | null {
  const config = readTier2AttorneyConfig()
  if (config.kind === 'off') return null
  const [profile] = attorneyPoolOf(config, profiles)
  if (profile === undefined) return null
  const { maxTokens } = resolveProviderRuntimePolicy(profile, {
    role: 'tactical',
    purpose: 'worker',
  })
  const priceOf = (use: RecordedUse): number => {
    const { uncachedInputTokens, cachedInputTokens, outputTokens } = use
    const inputTokens = uncachedInputTokens + cachedInputTokens
    return estimateCostUsd(profile, inputTokens, outputTokens, cachedInputTokens)
  }
  return {
    priceKey: priceKey(profile),
    emptyRequestBytes: estimatedRequestBytes([defenseAttorneySystemPromptOf(), ATTORNEY_BASH_TOOL]),
    recordedUsd: {
      judge: priceOf(RECORDED_JUDGING_USE.judge),
      check: priceOf(RECORDED_JUDGING_USE.check),
    },
    callUsd: (requestBytes, outputTokens, listed) =>
      maxCallCostUsd(profile, requestBytes, Math.min(outputTokens, maxTokens), listed),
  }
}

/** What a scan of the project keeps for judging before it finds anything: nothing without source, which judging reads.
 * Source that cannot be read now still counts: the scan may read it. */
function keptFromStartUsd(
  storage: Store,
  projectId: string,
  profiles: readonly ResolvedModelProfile[],
): number {
  if (resolveV9RepoDir(storage, projectId).kind === 'none_mounted') return 0
  let prices: JudgingPrices | null
  try {
    prices = reviewerPricesOf(profiles)
  } catch {
    return 0 // no reviewer may run on this model: the scan keeps nothing for one either, and says why
  }
  if (prices === null) return 0
  const judging = new JudgingMoney(new Map())
  judging.begin(prices)
  return judging.keptUsd()
}

/** What a scan of the project needs at the least on the model it would run on now. `null`: no model, or one without a price. */
export function leastScanBudget(storage: Store, projectId: string): LeastBudget | null {
  const profiles = privateModelProfiles(storage)
  const [profile] = resolveProfilePoolForRole('tactical', profiles)
  if (profile === undefined) return null
  const keptUsd = keptFromStartUsd(storage, projectId, profiles)
  return leastBudgetOf({ profile, keptUsd, listed: null, firstCallUsd: 0 })
}

/** The close's pass pays for its cases from the run's account. */
export const caseFundingOf = (account: JudgingAccount): CaseFunding => ({
  seriousnessOf,
  ask: ({ leadId, brief }, rank, signal) =>
    account.open(leadId, judgingRequestBytes(brief), rank, signal),
  ended: ({ leadId }) => account.ended(leadId),
})
