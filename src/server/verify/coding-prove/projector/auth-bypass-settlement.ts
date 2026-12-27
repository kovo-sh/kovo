/**
 * The `auth_bypass` settlement (`layer: verify`, synchronous, zero sends): the sealed round -> the pure causal adapter
 * (`kernel/causal/adapters/auth-bypass-causal-adapter.ts`) over ONE projection of every round exchange. The kernel facade
 * mints a confirmation only from the terminal oracle, which also checks the fact log's signatures and the receipt's
 * citations, so its verdict stands only when the adapter's does too: the adapter can refuse a round, never confirm one.
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import {
  settleAuthBypassLedger,
  type AuthBypassCausalVerdict,
} from '../../../kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import { NO_OOB_ATTESTATION } from '../oob/custody-session.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { ProofRoundEnvelope } from '../prove-round-envelope.ts'
import { inferPathTemplate, roundProbeOf, type RoundExecutionResult } from '../prove-round-state.ts'
import { rejectedSettlement } from '../prove-terminal-evidence.ts'
import { settleTerminalFallback } from '../prove-terminal-settlement.ts'
import { judgeKernelWithKis } from './kernel-kis-judge.ts'

/** Canonical `--prove` name of the route (route row `auth_bypass.route.ts`). */
export const AUTH_BYPASS_ORACLE = 'auth_bypass'

type AuthBypassRefusal = Extract<AuthBypassCausalVerdict, { readonly confirmed: false }>

/** The adapter's refusal of the round (`null`: it confirms). Probes are the tagged arms, else every untagged exchange. */
function causalRefusal(envelope: ProofRoundEnvelope): AuthBypassRefusal | null {
  const taggedIds = (tag: string | undefined): readonly string[] =>
    envelope.exchanges.filter(e => e.roleTag === tag).map(e => e.exchangeId)
  const tagged = taggedIds('probe')
  const verdict = settleAuthBypassLedger({
    ledger: envelope.factExchanges,
    controls: taggedIds('control'),
    probes: tagged.length > 0 ? tagged : taggedIds(undefined),
  })
  return verdict.confirmed ? null : verdict
}

/** Settle one `auth_bypass` round: a kernel rejection is relayed as is, a confirmation only past the causal adapter. */
export function settleAuthBypassRound(
  core: ProveHostCore,
  envelope: ProofRoundEnvelope,
  input: ProofScriptInput,
): RoundExecutionResult {
  const probe = roundProbeOf(envelope)
  const refusals: AuthBypassRefusal[] = []
  const settled = settleTerminalFallback(
    core,
    envelope,
    input,
    NO_OOB_ATTESTATION,
    (factLog, pointerRef, policyContext = {}) => {
      const judged = judgeKernelWithKis(core, {
        family: AUTH_BYPASS_ORACLE,
        evaluate: () => core.kernel.evaluateTerminalOracle(factLog, pointerRef, policyContext),
        veto: verdict => (verdict.confirmed ? causalRefusal(envelope) : null),
        capture: () => ({ kind: 'direct', probeIds: probe ? [probe.exchangeId] : [] }),
      })
      if (judged.kind === 'vetoed') refusals.push(judged.veto)
      return judged.verdict
    },
  )
  const [refusal] = refusals
  return refusal === undefined ? settled : refusedSettlement(core, envelope, input, refusal)
}

function refusedSettlement(
  core: ProveHostCore,
  envelope: ProofRoundEnvelope,
  input: ProofScriptInput,
  { rejectedBy, reason }: AuthBypassRefusal,
): RoundExecutionResult {
  core.onCounter?.(`coding_prove.auth_bypass.causal_refused.${rejectedBy}`)
  return rejectedSettlement(
    inferPathTemplate(input, envelope),
    rejectedBy,
    `Auth bypass rejected: ${reason}.`,
    'auth_bypass_causal',
  )
}
