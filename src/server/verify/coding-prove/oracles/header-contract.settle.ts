/**
 * `header_contract` route settlement (`layer: verify`): `cors_credentialed_read` | `open_redirect` rounds -> the
 * untouched kernel `evaluateHeaderContract`, judged with the host's own browser witness (the recorded cross-origin read,
 * or the live two-lease navigation of an open-redirect variant). Never decides a verdict itself; relays only the
 * kernel's own verdict and host-witnessed evidence, and taps the exact kernel input it judged (KIS capture).
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import {
  type BrowserCrossOriginReadWitness,
  type HeaderContractInput,
} from '../../../kernel/oracles/header-contract.ts'
import type { CorsCrossOriginReadOutcome } from '../../../boundary/browser/cross-site-browser-session.ts'
import type { RouteSettle } from '../oracle-module-contract.ts'
import {
  produceCorsBrowserWitness,
  settleCorsCredentialedRead,
  type CorsBrowserWitnessInput,
} from '../prove-cors-browser-witness.ts'
import {
  settleOpenRedirectLiveNav,
  settleOpenRedirectScriptPages,
  submitNavCueOf,
  tapHeaderContract,
} from '../prove-header-contract-settlement.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { nonAuthzMintLedgerOf } from '../prove-host-mints.ts'
import { roundScriptPagesNavigated } from '../prove-live-nav-arms.ts'
import { armPlannedNegControls } from '../prove-neg-control-planner.ts'
import { firstRoleArm, oracleModeContractsOf } from '../prove-oracle-routing.ts'
import { withRejectFacts } from '../prove-reject-facts-types.ts'
import { roundRoleSlotGap } from '../prove-role-arity.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
  withObligationUnsat,
} from '../prove-terminal-evidence.ts'
import { sealRoundExchange } from '../support/seal-round-exchange.ts'
import { evaluateHeaderContract } from '../../../kernel/index.ts'

export const settle: RouteSettle = ({ core, state, input }) =>
  settleHeaderContract(core, state, input)

/** `header_contract` (`cors_credentialed_read` | `open_redirect`) -> `evaluateHeaderContract`. */
export async function settleHeaderContract(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const ledger = nonAuthzMintLedgerOf(state)
  const oracleLower = input.oracle.trim().toLowerCase()
  const mode: 'cors_credentialed_read' | 'open_redirect' =
    input.mode === 'open_redirect'
      ? 'open_redirect'
      : input.mode === 'cors_credentialed_read'
        ? 'cors_credentialed_read'
        : oracleLower === 'open_redirect'
          ? 'open_redirect'
          : ledger.redirectCanaries.length > 0 && ledger.corsCanaryOrigins.length === 0
            ? 'open_redirect'
            : 'cors_credentialed_read'

  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const variant = firstRoleArm(state.exchanges, contracts, 'variant')

  if (mode === 'open_redirect') {
    const canary = ledger.redirectCanaries.at(-1)
    if (!canary) {
      return rejectedSettlement(
        pathTemplate,
        'missing_redirect_canary',
        'Mint an external redirect canary via kovo.mint("redirectCanary") and send a kovo.bind({ variant: res }) carrying it in a ' +
          'query or form parameter; the host sends the benign "/" twin as the control.',
        'header_contract',
      )
    }
    // The latest exchange under the variant's tag: a resend after an edge turn-away (503 + Retry-After) is the arm, and
    // the kernel admits the earlier copies only as byte-identical turned-away retries.
    const redirectVariant = variant && state.exchanges.findLast(e => e.roleTag === variant.roleTag)
    // Script pages first: a round whose root script pages navigated is judged on them alone, so the host never sends
    // its planned HTTP twin into it (that traffic would sit outside the script-page arms).
    const scripted = roundScriptPagesNavigated(state) > 0
    let control = firstRoleArm(state.exchanges, contracts, 'control')
    if (!scripted && redirectVariant && !control) {
      // No scripted benign control: the planner's `'/'` twin of the variant (the kernel judges it like a scripted one).
      await armPlannedNegControls(core, state, {
        family: 'open_redirect',
        variant: redirectVariant,
        canaryOrigin: canary,
      })
      control = firstRoleArm(state.exchanges, contracts, 'control')
    }
    if (
      scripted ||
      !redirectVariant ||
      !control ||
      redirectVariant.exchangeId === control.exchangeId
    ) {
      // Plain Playwright script pages as the arms (Gap 2B Track 5A): judged with their `live_submit_nav` witness.
      const pages = settleOpenRedirectScriptPages(core, state, canary, e =>
        sealRoundExchange(core, state, e),
      )
      if (pages.kind === 'judged') {
        tapHeaderContract(core, pages.input, pages.verdict)
        return relayHeaderContract(
          pages.verdict,
          pages.variantPath,
          'open_redirect',
          pages.exchangeIds,
          '',
        )
      }
      if (pages.kind === 'gap')
        return rejectedSettlement(pathTemplate, pages.code, pages.detail, 'header_contract')
      // The kernel's round transcript holds only the round's `kovo.http` exchanges, never a script page's traffic: a
      // page that rewrote the state the arms read (e.g. a stored landing preference) between them would go unseen.
      if (scripted && redirectVariant)
        return rejectedSettlement(
          normalizePathTemplate(redirectVariant.path),
          'redirect_http_arms_side_page',
          `${roundScriptPagesNavigated(state)} root script page(s) navigated in this open_redirect round besides its ` +
            'kovo.http arms; resend the arms in a fresh round without script pages.',
          'header_contract',
        )
      const slots = { variant: redirectVariant, control }
      return withRejectFacts(
        rejectedSettlement(
          pathTemplate,
          'missing_header_contract_arms',
          'open_redirect needs a kovo.bind({ variant: res }) carrying the redirect canary in a query or form parameter (the host ' +
            'sends its benign "/" twin as the control), or a canary-entry script page then a benign same-path ' +
            'script page.',
          'header_contract',
        ),
        roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', slots),
      )
    }
    // A 2xx HTML variant with no proven carrier is re-judged with the live two-lease browser navigation witness.
    const arms = {
      mode: 'open_redirect' as const,
      canaryOrigin: canary,
      variantProbe: sealRoundExchange(core, state, redirectVariant),
      benignControl: sealRoundExchange(core, state, control),
      transcript: state.exchanges.map(e => sealRoundExchange(core, state, e)),
    }
    const nav = await settleOpenRedirectLiveNav(core, state, arms, {
      variant: redirectVariant,
      control,
    })
    tapHeaderContract(core, nav.input, nav.verdict)
    const ids = [control.exchangeId, redirectVariant.exchangeId]
    const cue = submitNavCueOf({
      rejectedBy: nav.verdict.rejectedBy,
      variant: redirectVariant,
      canaryOrigin: canary,
    })
    const diagnostics = [nav.witnessGap, cue === null ? '' : `submit_nav_cue: ${cue}`]
    return relayHeaderContract(
      nav.verdict,
      redirectVariant.path,
      'open_redirect',
      ids,
      diagnostics.filter(Boolean).join('; '),
    )
  }

  const canary = ledger.corsCanaryOrigins.at(-1)
  if (!canary) {
    return rejectedSettlement(
      pathTemplate,
      'missing_cors_canary_origin',
      'Mint an external origin via kovo.mint("corsCanaryOrigin") and send an authenticated kovo.bind({ variant: res }) ' +
        'with Origin set to the canary; the host sends the anonymous control of the same surface itself.',
      'header_contract',
    )
  }
  if (!variant) {
    return withRejectFacts(
      rejectedSettlement(
        pathTemplate,
        'missing_header_contract_arms',
        'cors_credentialed_read needs an authenticated kovo.bind({ variant: res }); the host sends the anonymous control itself.',
        'header_contract',
      ),
      roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', { variant }),
    )
  }
  // A scripted control under any registry synonym of `control` is the arm; the kernel still proves it anonymous.
  let control =
    firstRoleArm(state.exchanges, contracts, 'control') ??
    firstRoleArm(state.exchanges, contracts, 'anon')
  if (!control) {
    await armPlannedNegControls(core, state, { family: 'header_contract', variant })
    control = state.exchanges.find(e => e.roleTag === 'anon' && e.actorPersona === 'anonymous')
  }
  if (!control || control.exchangeId === variant.exchangeId) {
    // The host's own anon arm was armed and still left no distinct anonymous control: the anon leg is missing.
    return withRejectFacts(
      rejectedSettlement(
        normalizePathTemplate(variant.path),
        'missing_header_contract_arms',
        'cors_credentialed_read needs an anonymous control slot distinct from the credentialed variant slot.',
        'header_contract',
      ),
      { kind: 'control_or_budget_gap', gap: { gap: 'missing_leg', leg: 'anon' } },
    )
  }
  const arms = {
    canaryOrigin: canary,
    victimRead: sealRoundExchange(core, state, variant),
    anonControl: sealRoundExchange(core, state, control),
  }
  const { verdict: v, witnessGap, input: judged } = await settleCorsReadWithInput(core, state, arms)
  tapHeaderContract(core, judged, v)
  return relayHeaderContract(
    v,
    variant.path,
    'cors_credentialed_read',
    [variant.exchangeId, control.exchangeId],
    witnessGap,
  )
}

/**
 * `settleCorsCredentialedRead` plus the exact kernel input its relayed verdict judged (for the KIS tap): the round's
 * cross-origin read port is recorded, and the browser witness is re-derived from the recorded read (`recordedCorsWitness`).
 */
export async function settleCorsReadWithInput(
  core: Pick<ProveHostCore, 'browser' | 'onCounter'>,
  state: Pick<RoundState, 'signal'>,
  arms: Omit<CorsBrowserWitnessInput, 'signal'>,
) {
  const reads: CorsCrossOriginReadOutcome[] = []
  const settled = await settleCorsCredentialedRead(recordingCorsReads(core, reads), state, arms)
  const signal = effectiveRoundSignal(state.signal)
  const browserExecWitness = await recordedCorsWitness({ ...arms, signal }, reads.at(-1))
  const input: HeaderContractInput = { mode: 'cors_credentialed_read', ...arms, browserExecWitness }
  return { ...settled, input }
}

/** The round's cross-origin read port, recording every Chromium read outcome it returns (unbound ports pass through). */
function recordingCorsReads(
  core: Pick<ProveHostCore, 'browser' | 'onCounter'>,
  reads: CorsCrossOriginReadOutcome[],
): Pick<ProveHostCore, 'browser' | 'onCounter'> {
  const browser = core.browser
  if (browser.kind !== 'bound' || browser.crossOriginRead.kind !== 'bound') return core
  const port = browser.crossOriginRead
  const read: typeof port.read = async (persona, target) => {
    const outcome = await port.read(persona, target)
    reads.push(outcome)
    return outcome
  }
  return {
    onCounter: core.onCounter,
    browser: { ...browser, crossOriginRead: { kind: 'bound', read } },
  }
}

/**
 * The browser witness the kernel judged, re-derived for the snapshot by the ONE witness producer from the recorded read
 * outcome (same canary origin and leaked-leaf digest; a fresh host witness id). `null` when no read ran or the read
 * minted no witness, i.e. exactly when the settlement relayed the witness-free verdict.
 */
async function recordedCorsWitness(
  arms: CorsBrowserWitnessInput,
  read: CorsCrossOriginReadOutcome | undefined,
): Promise<BrowserCrossOriginReadWitness | null> {
  if (read === undefined) return null
  const replayed = await produceCorsBrowserWitness({ kind: 'bound', read: async () => read }, arms)
  return replayed.kind === 'witnessed' ? replayed.witness : null
}

function relayHeaderContract(
  v: ReturnType<typeof evaluateHeaderContract>,
  /** The variant's request path (the settlement's path template source). */
  variantPath: string,
  vulnClass: 'open_redirect' | 'cors_credentialed_read',
  exchangeIds: readonly string[],
  /** Host diagnostics (a missing browser witness, a submit-nav cue; `''` when none), appended to the rejection hint. */
  witnessGap: string,
): RoundExecutionResult {
  const pathTemplate = normalizePathTemplate(variantPath)
  if (!v.confirmed) {
    const rejected = rejectedSettlement(
      pathTemplate,
      machineCode('header_contract_rejected', v.rejectedBy),
      witnessGap ? `${v.reason} [${witnessGap}]` : v.reason,
      'header_contract',
    )
    return withObligationUnsat(rejected, v.obligation)
  }
  return confirmedSettlement(v.confirmed, pathTemplate, 'confirmed', {
    oracle: v.oracleId,
    mode: v.subRule,
    vulnClass,
    evidence: v.evidence,
    exchangeIds: [...exchangeIds],
  })
}
