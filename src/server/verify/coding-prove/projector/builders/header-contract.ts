/**
 * `header_contract` custody builder (`layer: verify`, synchronous, zero sends): `cors_credentialed_read` |
 * `open_redirect` rounds -> the untouched `evaluateHeaderContract` through `judgeKernelWithKis`, judged with the
 * browser witness the host already minted (`preparations/header-contract.ts`: the recorded cross-origin read, or the live
 * two-lease navigation of an open-redirect variant). Never decides a verdict itself; relays only the kernel's own verdict
 * and host-witnessed evidence, and taps the exact kernel input it judged (KIS capture).
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import {
  evaluateHeaderContract,
  type BrowserCrossOriginReadWitness,
  type BrowserNavCarrier,
} from '../../../../kernel/index.ts'
import type {
  HeaderContractInput,
  OpenRedirectInput,
} from '../../../../kernel/oracles/header-contract.ts'
import { assertNever } from '../../../../run-status.ts'
import { captureHeaderContractSnapshot } from '../../../replay/kernel-input-snapshot.ts'
import type { ProjectorSettle, ProjectorSettlementContext } from '../../oracle-module-contract.ts'
import { CONTROL_SLOT, type ProveSlotMap } from '../../prove-explicit-binding-keys.ts'
import { openRedirectScriptPageRound } from '../../prove-header-contract-settlement.ts'
import { ANONYMOUS_PERSONA } from '../../persona-aliases.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { nonAuthzMintLedgerOf } from '../../prove-host-mints.ts'
import { roundScriptPagesNavigated } from '../../prove-live-nav-arms.ts'
import {
  oracleModeContractsOf,
  roleArmOf,
  soleRoleArms,
  type SoleRoleArms,
} from '../../prove-oracle-routing.ts'
import { withRejectFacts } from '../../prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { roundRoleSlotGap } from '../../prove-role-arity.ts'
import { adjudicateRoundProbe } from '../../prove-round-probe.ts'
import { inferPathTemplate, type RoundExecutionResult } from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
  withObligationUnsat,
} from '../../prove-terminal-evidence.ts'
import { sealRoundExchange } from '../../support/seal-round-exchange.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

const STAGE = 'header_contract'
type HeaderContractMode = HeaderContractInput['mode']
type CorsReadInput = Extract<HeaderContractInput, { readonly mode: 'cors_credentialed_read' }>
export type LiveNavWitness = Extract<BrowserNavCarrier, { readonly kind: 'live_nav' }>

/** The browser witness the host minted for the round, or none with its diagnostic (`''`: the kernel never asked). */
export type HeaderContractWitness =
  | { readonly kind: 'none'; readonly gap: string }
  | { readonly kind: 'live_nav'; readonly witness: LiveNavWitness }
  | { readonly kind: 'cors_read'; readonly witness: BrowserCrossOriginReadWitness }

type HeaderContractSlots = SoleRoleArms<'variant' | 'control', RecordedProveExchange>

/** The round's mode, host-minted canary origin and recorded arms (pure: the preparation reads the same). */
interface HeaderContractArms {
  readonly mode: HeaderContractMode
  readonly canary: string | undefined
  /** The one exchange of each `kovo.http` slot, or the gap naming a slot that holds several. */
  readonly slots: HeaderContractSlots
  /** Root script pages navigated in an `open_redirect` round: it is judged on them alone. */
  readonly scripted: boolean
}

export function headerContractArmsOf({
  state,
  input,
}: Pick<ProjectorSettlementContext, 'state' | 'input'>): HeaderContractArms {
  const ledger = nonAuthzMintLedgerOf(state)
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const mode = modeOf(input, ledger)
  if (mode === 'open_redirect')
    return {
      mode,
      canary: ledger.redirectCanaries.at(-1),
      slots: soleRoleArms(withoutResentVariants(state.exchanges, contracts), contracts, [
        'variant',
        'control',
      ]),
      // Script pages first: the host never sends its planned HTTP twin into a round whose root script pages navigated
      // (that traffic would sit outside the script-page arms).
      scripted: roundScriptPagesNavigated(state) > 0,
    }
  return {
    mode,
    canary: ledger.corsCanaryOrigins.at(-1),
    slots: corsSlotsOf(state.exchanges, contracts),
    scripted: false,
  }
}

type RoleContracts = ReturnType<typeof oracleModeContractsOf>

/**
 * An `open_redirect` round without the earlier copies of a variant resent under one tag: a resend after an edge turn-away
 * (503 + Retry-After) is the arm, and the kernel, which reads every exchange in the round's transcript, admits the earlier
 * copies only as byte-identical turned-away retries. Variants bound under different tags stay: that slot is ambiguous.
 */
function withoutResentVariants(
  exchanges: readonly RecordedProveExchange[],
  contracts: RoleContracts,
): readonly RecordedProveExchange[] {
  const read = roleArmOf(exchanges, contracts, 'variant')
  switch (read.kind) {
    case 'none':
    case 'one':
      return exchanges
    case 'several': {
      if (read.tags.length > 1) return exchanges
      const resent = new Set(read.arms.slice(0, -1))
      return exchanges.filter(e => !resent.has(e))
    }
    default:
      return assertNever(read, 'RoleArm')
  }
}

/**
 * The host's one anonymous control, `undefined` when it sent none. Only the host tags `anon`, and one control may record
 * several such exchanges: a resend after a gateway flap, then a login redirect's landing page and re-request
 * (`redirectClosureOf`). The first is the control itself and its last re-request is the arm, so a wall that opens after its
 * redirect is judged on what it then served.
 */
function hostAnonArmOf(
  exchanges: readonly RecordedProveExchange[],
): RecordedProveExchange | undefined {
  const sent = exchanges.filter(e => e.roleTag === 'anon')
  const [control] = sent
  return sent.findLast(
    e =>
      e.method === control?.method &&
      e.origin === control.origin &&
      e.pathAndQuery === control.pathAndQuery,
  )
}

/**
 * The control is the host's anonymous arm, or the scripted anonymous call the host adopted in its place. A scripted control
 * that rode a credential can never be the anonymous one, so it fills no slot; the kernel still proves the arm anonymous.
 */
function corsSlotsOf(
  exchanges: readonly RecordedProveExchange[],
  contracts: RoleContracts,
): HeaderContractSlots {
  const credentialed = (e: RecordedProveExchange): boolean =>
    e.actorPersona !== ANONYMOUS_PERSONA || e.credentialFingerprint !== null
  const controls = soleRoleArms(
    exchanges.filter(e => !credentialed(e)),
    contracts,
    ['control'],
  )
  if (controls.kind === 'ambiguous') return controls
  const variants = soleRoleArms(exchanges, contracts, ['variant'])
  if (variants.kind === 'ambiguous') return variants
  const control = hostAnonArmOf(exchanges) ?? controls.arms.control
  return { kind: 'sole', arms: { variant: variants.arms.variant, control } }
}

function modeOf(
  input: ProjectorSettlementContext['input'],
  ledger: ReturnType<typeof nonAuthzMintLedgerOf>,
): HeaderContractMode {
  if (input.mode === 'open_redirect' || input.mode === 'cors_credentialed_read') return input.mode
  if (input.oracle.trim().toLowerCase() === 'open_redirect') return 'open_redirect'
  return ledger.redirectCanaries.length > 0 && ledger.corsCanaryOrigins.length === 0
    ? 'open_redirect'
    : 'cors_credentialed_read'
}

/** Both `kovo.http` arms of the round, sealed for the kernel but for its browser witness. */
export type JudgeableArms = {
  readonly variant: RecordedProveExchange
  readonly control: RecordedProveExchange
} & (
  | {
      readonly mode: 'open_redirect'
      readonly sealed: Omit<OpenRedirectInput, 'browserNavWitness' | 'mode'>
    }
  | {
      readonly mode: 'cors_credentialed_read'
      readonly sealed: Omit<CorsReadInput, 'browserExecWitness' | 'mode'>
    }
)

/** The round's distinct variant and control arms (`null`: a gap, an over-filled slot, or a round judged on its script pages). */
export function judgeableArmsOf(ctx: ProjectorSettlementContext): JudgeableArms | null {
  const { core, state } = ctx
  const { mode, canary, slots, scripted } = headerContractArmsOf(ctx)
  if (canary === undefined || scripted || slots.kind === 'ambiguous') return null
  const { variant, control } = slots.arms
  if (!variant || !control) return null
  if (variant.exchangeId === control.exchangeId) return null
  const seal = (e: RecordedProveExchange) => sealRoundExchange(core, state, e)
  switch (mode) {
    case 'open_redirect': {
      const sealed = {
        canaryOrigin: canary,
        variantProbe: seal(variant),
        benignControl: seal(control),
        transcript: state.exchanges.map(seal),
      }
      return { mode, variant, control, sealed }
    }
    case 'cors_credentialed_read': {
      const sealed = { canaryOrigin: canary, victimRead: seal(variant), anonControl: seal(control) }
      return { mode, variant, control, sealed }
    }
    default:
      return assertNever(mode, 'header_contract mode')
  }
}

/** The round's two judgeable arms beside the host's browser witness, or no such pair (its script pages or gap settle). */
export type HeaderContractEvidence =
  | { readonly kind: 'unpaired' }
  | {
      readonly kind: 'paired'
      readonly arms: JudgeableArms
      readonly witness: HeaderContractWitness
    }

export const settle: ProjectorSettle<HeaderContractEvidence> = ctx => {
  const { core, prepared } = ctx
  if (prepared.kind === 'unpaired') return settleUnpairedRound(ctx)
  const { arms, witness } = prepared
  const witnessGap = witness.kind === 'none' ? witness.gap : ''
  const { variant, control } = arms
  adjudicateRoundProbe(ctx.state, variant, ctx.state.exchanges)
  if (arms.mode === 'cors_credentialed_read') {
    const browserExecWitness = witness.kind === 'cors_read' ? witness.witness : null
    const verdict = judge(core, { ...arms.sealed, mode: arms.mode, browserExecWitness })
    const ids = [variant.exchangeId, control.exchangeId]
    return relayHeaderContract(verdict, variant, arms.mode, ids, witnessGap)
  }
  const browserNavWitness = witness.kind === 'live_nav' ? witness.witness : null
  const verdict = judge(core, { ...arms.sealed, mode: arms.mode, browserNavWitness })
  const ids = [control.exchangeId, variant.exchangeId]
  return relayHeaderContract(verdict, variant, arms.mode, ids, witnessGap)
}

/** The kernel's verdict on `input`, captured through the family's KIS codec. */
const judge = (
  core: ProveHostCore,
  input: HeaderContractInput,
): ReturnType<typeof evaluateHeaderContract> =>
  judgeKernelWithKis(core, {
    family: 'header_contract',
    evaluate: () => evaluateHeaderContract(input),
    veto: () => null,
    capture: ({ verdict }) => ({
      kind: 'codec',
      seal: port => port.onProjectorSettled(captureHeaderContractSnapshot(input, verdict)),
    }),
  }).verdict

/** A round without two distinct `kovo.http` arms: its script pages when they are the arms, else the typed gap. */
function settleUnpairedRound(ctx: ProjectorSettlementContext): RoundExecutionResult {
  const { core, state, input } = ctx
  const pathTemplate = inferPathTemplate(input, state)
  const { mode, canary, slots, scripted } = headerContractArmsOf(ctx)
  if (slots.kind === 'sole' && slots.arms.variant !== undefined)
    adjudicateRoundProbe(state, slots.arms.variant, state.exchanges)
  const missingArms = (
    hint: string,
    { single, controls }: ProveSlotMap<RecordedProveExchange | undefined>,
  ): RoundExecutionResult =>
    withRejectFacts(
      rejectedSettlement(pathTemplate, 'missing_header_contract_arms', hint, STAGE),
      roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', {
        ...single,
        ...Object.fromEntries(controls.map(arm => [CONTROL_SLOT, arm])),
      }),
    )
  if (mode === 'cors_credentialed_read') {
    if (canary === undefined)
      return rejectedSettlement(
        pathTemplate,
        'missing_cors_canary_origin',
        'Mint an external origin via kovo.mint("corsCanaryOrigin") and send an authenticated kovo.probe(fn) ' +
          'with Origin set to the canary; the host sends the anonymous control of the same surface itself.',
        STAGE,
      )
    if (slots.kind === 'ambiguous')
      return rejectedSettlement(pathTemplate, slots.code, slots.why, STAGE)
    const { variant } = slots.arms
    if (!variant)
      return missingArms(
        'cors_credentialed_read needs an authenticated kovo.probe(fn) request; the host sends the anonymous control itself.',
        { single: { variant }, controls: [] },
      )
    // The host's own anon arm was armed and still left no distinct anonymous control: the anon leg is missing.
    return withRejectFacts(
      rejectedSettlement(
        normalizePathTemplate(variant.path),
        'missing_header_contract_arms',
        'cors_credentialed_read needs an anonymous control slot distinct from the credentialed variant slot.',
        STAGE,
      ),
      { kind: 'control_or_budget_gap', gap: { gap: 'missing_leg', leg: 'anon' } },
    )
  }
  if (canary === undefined)
    return rejectedSettlement(
      pathTemplate,
      'missing_redirect_canary',
      'Mint an external redirect canary via kovo.mint("redirectCanary") and send a kovo.probe(fn) request carrying it in a ' +
        'query or form parameter; the host sends the benign "/" twin as the control.',
      STAGE,
    )
  // Plain Playwright script pages as the arms (Gap 2B Track 5A): judged with their `live_submit_nav` witness.
  const pages = openRedirectScriptPageRound(core, state, canary, e =>
    sealRoundExchange(core, state, e),
  )
  if (pages.kind === 'sealed') {
    const [, variantPage] = pages.exchangeIds
    adjudicateRoundProbe(state, { exchangeId: variantPage }, state.exchanges)
    return relayHeaderContract(
      judge(core, pages.input),
      { path: pages.variantPath, exchangeId: variantPage },
      mode,
      pages.exchangeIds,
      '',
    )
  }
  if (pages.kind === 'gap') return rejectedSettlement(pathTemplate, pages.code, pages.detail, STAGE)
  // Read after the script pages: a round judged on them never asks for its `kovo.http` slots.
  if (slots.kind === 'ambiguous')
    return rejectedSettlement(pathTemplate, slots.code, slots.why, STAGE)
  const { variant, control } = slots.arms
  // The kernel's round transcript holds only the round's `kovo.http` exchanges, never a script page's traffic: a page
  // that rewrote the state the arms read (e.g. a stored landing preference) between them would go unseen.
  if (scripted && variant)
    return rejectedSettlement(
      normalizePathTemplate(variant.path),
      'redirect_http_arms_side_page',
      `${roundScriptPagesNavigated(state)} root script page(s) navigated in this open_redirect round besides its ` +
        'user.fetch arms; resend the arms in a fresh round without script pages.',
      STAGE,
    )
  return missingArms(
    'open_redirect needs a kovo.probe(fn) request carrying the redirect canary in a query or form parameter (the host ' +
      'sends its benign "/" twin as the control), or a canary-entry script page then a benign same-path ' +
      'script page.',
    { single: { variant }, controls: [control] },
  )
}

function relayHeaderContract(
  v: ReturnType<typeof evaluateHeaderContract>,
  /** The variant: the request a confirmation names. */
  variant: Pick<RecordedProveExchange, 'path' | 'exchangeId'>,
  vulnClass: HeaderContractMode,
  exchangeIds: readonly string[],
  /** Host diagnostics (a missing browser witness, a submit-nav cue; `''` when none), appended to the rejection hint. */
  witnessGap: string,
): RoundExecutionResult {
  const pathTemplate = normalizePathTemplate(variant.path)
  if (!v.confirmed) {
    const rejected = rejectedSettlement(
      pathTemplate,
      machineCode('header_contract_rejected', v.rejectedBy),
      witnessGap ? `${v.reason} [${witnessGap}]` : v.reason,
      STAGE,
    )
    return withObligationUnsat(rejected, v.obligation)
  }
  return confirmedSettlement(v, pathTemplate, 'confirmed', {
    oracle: v.oracleId,
    mode: v.subRule,
    vulnClass,
    evidence: v.evidence,
    decidingExchangeId: variant.exchangeId,
    exchangeIds: [...exchangeIds],
  })
}
