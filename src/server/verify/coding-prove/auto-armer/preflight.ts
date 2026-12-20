/**
 * `--dry-run` view of the host auto-armer (`layer: verify`, C93 M2 + C105 E1): the static checklist names, per
 * declared (oracle, mode), the resolved auto-armer plan (the settlement arm its canonical route dispatches to and
 * whether the host brokers its anonymous control, via the same {@link resolveAutoArmerPlan} the live settlement runs;
 * the negative-control planner's `anon_replay` reads that very gate, so `armed` here is exactly a runtime send) and
 * every causal arm the prove host brokers on its own around the script's `role: 'probe'`, so the author
 * never hand-writes a control the host already sends. Arms derive strictly from the round's
 * {@link RoundSettlementIntent} (declared oracle + resolved mode), the same input the live brokers read; each arm's
 * premise is stated, never assumed: an arm whose premise the round lacks is simply not sent, and the kernel then names
 * the missing arm.
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../../run-status.ts'
import { v8FamilySpecOf } from '../oracle-spec-registry.ts'
import {
  roundSettlementIntentOf,
  type ArmDemandCode,
  type ArmPlacement,
  type TenancyHopMode,
} from '../prove-arm-plan.ts'
import { resolveAutoArmerPlan } from './plan.ts'
import type {
  AnonControlGate,
  ArmerCounterSink,
  AutoArmerPlan,
  UnroutedAutoArmerPlan,
} from './types.ts'

/** One host auto-brokered arm as the dry run lists it: its demand, placement, recorded role and premise. */
interface HostAutoBrokeredArm {
  readonly code: ArmDemandCode
  readonly placement: ArmPlacement
  /** The role tag the recorded exchange carries (`untagged`: an owner replay keeping no slot tag). */
  readonly role:
    | 'anon'
    | 'attackerBaseline'
    | 'control'
    | 'afterRead'
    | 'beforeRead|untagged'
    | 'untagged'
  readonly premise: string
}

const OWNER_SECOND_READ: HostAutoBrokeredArm = {
  code: 'owner_second_read',
  placement: 'pre_probe',
  role: 'beforeRead|untagged',
  premise: 'an HTML / PRG victimCanary create the owner read exactly once',
}
const ATTACKER_BASELINE: HostAutoBrokeredArm = {
  code: 'attacker_baseline',
  placement: 'pre_probe',
  role: 'attackerBaseline',
  premise: 'a same-tenant peer pair and a REST item probe with an id-terminated template',
}

/** Every tenancy hop mode's host auto-brokered arms, in host dispatch order. */
const HOST_AUTO_BROKERED_ARMS: Readonly<Record<TenancyHopMode, readonly HostAutoBrokeredArm[]>> = {
  read: [
    ATTACKER_BASELINE,
    OWNER_SECOND_READ,
    {
      code: 'owner_probe_readback',
      placement: 'post_probe',
      role: 'control',
      premise: "a GET / HEAD probe and no owner read of the probe's exact request",
    },
    {
      code: 'prober_listing',
      placement: 'post_probe',
      role: 'control',
      premise:
        'a query-less REST item GET probe whose parent collection holds no victim-side param',
    },
    {
      code: 'prober_source_read',
      placement: 'post_probe',
      role: 'control',
      premise: 'a mutating probe addressing exactly one owner-served source id',
    },
  ],
  write: [
    ATTACKER_BASELINE,
    {
      code: 'owner_baseline_reread',
      placement: 'pre_probe',
      role: 'untagged',
      premise:
        'a canary-less write round whose owner created nothing in-round and read the entity exactly once ' +
        '(GET / HEAD beforeRead): that read replayed before the controls',
    },
    {
      code: 'control_first_anon',
      placement: 'pre_probe',
      role: 'anon',
      premise:
        'a canary-less write round, an unsafe probe and one owner persona with a GET / HEAD beforeRead',
    },
    {
      code: 'control_first_peer',
      placement: 'pre_probe',
      role: 'control',
      premise:
        "the same, and a third-tenant persona (its anti-forgery carriers re-armed from the peer's own form render)",
    },
    {
      code: 'post_control_reread',
      placement: 'pre_probe',
      role: 'beforeRead|untagged',
      premise: "the same: the owner's beforeRead replayed untagged after the controls",
    },
    {
      code: 'after_read_replay',
      placement: 'post_probe',
      role: 'afterRead',
      premise: 'no afterRead and an owner GET / HEAD beforeRead (same-operation readback pair)',
    },
    {
      code: 'after_read_reread',
      placement: 'post_probe',
      role: 'untagged',
      premise:
        'an owner GET / HEAD afterRead (recorded or replayed) and no owner re-read of it: that readback replayed ' +
        'once more after it (the persistence witness of a multi-leaf delta or a calibrated command)',
    },
  ],
  delete: [
    {
      code: 'delete_anon_control',
      placement: 'pre_probe',
      role: 'anon',
      premise:
        'a victimCanary / adoptRecordedValue-bound / grant-seed victim object and a decoded mutating probe',
    },
    {
      code: 'after_read_replay',
      placement: 'post_probe',
      role: 'afterRead',
      premise: 'no afterRead and an owner GET / HEAD beforeRead (same-operation readback pair)',
    },
  ],
}

/**
 * An RBAC round's host-brokered arms, in host dispatch order (`prove-pre-probe-arms.ts` / `prove-rbac-twin-arms.ts`):
 * a disposable-twin form `POST` probe's twin disposal read, then the destructive probe's same-object anonymous control.
 */
const RBAC_DESTRUCTIVE_ARMS: readonly HostAutoBrokeredArm[] = [
  {
    code: 'twin_disposal_read',
    placement: 'pre_probe',
    role: 'untagged',
    premise:
      'a REST form POST probe whose round holds a same-operation privilegedControl on a distinct target ' +
      '(the disposable twin, one path segment apart) and a later 2xx GET / HEAD beforeRead anchored on the ' +
      "probe's target segment: that beforeRead replayed on the twin",
  },
  {
    code: 'delete_anon_control',
    placement: 'pre_probe',
    role: 'anon',
    premise:
      'an HTTP DELETE probe, or a disposable-twin form POST probe (as above), ' +
      '(on the isolated control jar, its foreign anti-forgery carriers stripped)',
  },
]

/** The host auto-brokered arms of a declared proof call (`[]`: a non-tenancy or non-hop call brokers none). */
function hostAutoBrokeredArmsOf(
  input: Pick<ProofScriptInput, 'oracle' | 'mode'>,
): readonly HostAutoBrokeredArm[] {
  const intent = roundSettlementIntentOf(1, input)
  switch (intent.kind) {
    case 'none':
      return []
    case 'intra_tenant_rbac':
      return RBAC_DESTRUCTIVE_ARMS
    case 'tenancy':
      return HOST_AUTO_BROKERED_ARMS[intent.mode]
    default:
      return assertNever(intent, 'RoundSettlementIntent')
  }
}

/**
 * The gate text: the planner's `anon_replay` sends exactly when this reads `armed` (same gate, same call); its
 * `protocol_state_diff` legs send exactly the `host_role_legs` roles a round leaves unbound.
 */
function anonGateText(g: AnonControlGate): string {
  switch (g.kind) {
    case 'armed':
      return `host anonymous control armed (mode ${g.modes.join(', ')})`
    case 'host_role_legs':
      return (
        `host role legs [${g.roles.join(', ')}] armed (mode ${g.modes.join(', ')}; ` +
        'each sent when the kovo.diff round leaves it unbound)'
      )
    case 'declined':
      return `no host anonymous control (${g.reason})`
    default:
      return assertNever(g)
  }
}

/**
 * An unrouted call's route text: a kernel v8 family names the script-bound control roles its settlement reads (the
 * host brokers none of them); any other unrouted oracle settles on the terminal fallback.
 */
function unroutedRouteText(plan: UnroutedAutoArmerPlan): string {
  const family = v8FamilySpecOf(plan.oracle)
  if (family === null) return 'has no canonical route (the terminal fallback settles it)'
  const named = family.modes.filter(m => m.mode === plan.mode)
  const roles = new Set((named.length > 0 ? named : family.modes).flatMap(m => m.controlRoles))
  return (
    `has no canonical route (settles on kernel v8 family ${family.canonicalName}; ` +
    `script-bound control role ${[...roles].join(' | ')})`
  )
}

/** The plan line: the settlement arm the call's canonical route dispatches to, and its anonymous-control gate. */
function planLine(oracle: string, plan: AutoArmerPlan): string {
  const route =
    plan.kind === 'resolved'
      ? `settles on arm ${plan.route.settlement} (canonical route ${plan.route.canonical})`
      : unroutedRouteText(plan)
  return `host auto-armer plan: ${oracle} ${route}; ${anonGateText(plan.anonControl)}`
}

/**
 * The dry-run checklist lines of the host auto-armer: the resolved plan line (counted as a plan resolution), then one
 * line per host auto-brokered arm of the call (none: no arm line).
 */
export function autoArmerPreflightLines(
  input: Pick<ProofScriptInput, 'oracle' | 'mode'>,
  onCounter: ArmerCounterSink,
): readonly string[] {
  const plan = resolveAutoArmerPlan(input, onCounter)
  return [
    planLine(input.oracle, plan),
    ...hostAutoBrokeredArmsOf(input).map(
      a =>
        `host auto-brokered arm ${a.code} (${a.placement}, role ${a.role}): sent when ${a.premise}`,
    ),
  ]
}
