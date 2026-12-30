/**
 * The closed settlement slot vocabulary (`layer: verify`, selection only) of `prove-explicit-bindings.ts`: the
 * single-exchange slots, the multi-exchange array slots and the control slot spellings. The single slots are DERIVED:
 * every role an `ORACLE_SPEC_REGISTRY` mode names (`modeRoles`: required, optional, chronology and v8 control / probe
 * roles, and every role synonym but a kernel request field),
 * the `economic_conservation` readback slots (`prove-econ-slot-roles.ts`, derived from the kernel's
 * `ECON_ROLES`), and the few host-read slots no registry row names. So
 * `kovo.control('superiorControl', fn)` binds exactly the `superiorControl` role, and the slot names, the registry
 * and the kernel role fields never drift apart. The kernel itself still judges every bound exchange (ordering, arms,
 * readback binding).
 */
import {
  ORACLE_SPEC_REGISTRY,
  type OracleModeSpec,
  type V8FamilyModeSpec,
} from './oracle-spec-registry.ts'
import { ECON_CONTROL_READBACK_ROLES, ECON_READBACK_ROLES } from './prove-econ-slot-roles.ts'

type ModeSpec = OracleModeSpec | V8FamilyModeSpec

/** The roles one registry mode names itself (v8 rows add their control / probe role fields). */
const ownRolesOf = (m: ModeSpec): string[] => [
  ...m.requiredRoles,
  ...m.optionalRoles,
  ...Object.keys(m.roleAliases),
  ...m.chronologyGroups.flat(),
  ...('probeRole' in m ? [m.probeRole, ...m.controlRoles] : []),
]

/** A kernel request's own `<role>ExchangeId` field: v8 input inference reads it, but it names no role. */
const isKernelRequestField = (name: string): boolean => name.endsWith('ExchangeId')

/**
 * The synonyms of each role a script may bind instead of it (`transition` for `probe`). A kernel request field is no slot:
 * the role itself already is.
 */
export const bindableSynonymsOf = (
  m: ModeSpec,
): readonly (readonly [string, readonly string[]])[] =>
  Object.entries(m.roleAliases).flatMap(([role, names]) => {
    const bindable = names.filter(n => !isKernelRequestField(n))
    return bindable.length === 0 ? [] : [[role, bindable] as const]
  })

/** Every role tag a script may give an exchange for one registry mode. */
export const modeRoles = (m: ModeSpec): string[] => [
  ...ownRolesOf(m),
  ...bindableSynonymsOf(m).flatMap(([, names]) => names),
]

export const CONTROL_SLOT = 'control'
/** Multi-exchange slots: array key -> the role tag every listed exchange receives. */
export const ARRAY_SLOTS: ReadonlyMap<string, string> = new Map([
  ['controls', CONTROL_SLOT],
  ['parallel', 'parallel'],
  ['serial', 'serial'],
])
/**
 * The host's settlement slots of one bind: `single` slot name -> its one arm, and the control arms, which carry no
 * slot name (so no control entry can take a primary slot). `single` rejects the control keys at compile time.
 */
export interface ProveSlotMap<Arm = string> {
  readonly single: Readonly<Record<string, Arm>> & {
    readonly [K in typeof CONTROL_SLOT | 'controls']?: never
  }
  readonly controls: readonly Arm[]
}
/** Host-assigned control tags a script binding may restate as `controls` (never a script slot conflict). */
export const HOST_CONTROL_TAGS: ReadonlySet<string> = new Set([
  CONTROL_SLOT,
  'anon',
  'unauth_control',
])

/**
 * Host provenance tag of a `kovo.crossSite` page exchange Chromium put on the wire (CDP-observed, enrolled into the
 * round ledger by `prove-cross-site-enrol.ts`): it carries no broker-attested principal or jar lineage, so no
 * settlement slot ever takes it (a script cannot promote a CDP observation into a settlement role).
 */
export const CROSS_SITE_CDP_TAG = 'crossSiteCdp'

/**
 * Host-read single slots no registry mode names: the tenancy caller baseline, the generic readback, the step-up
 * capability pair, `self_role_grant`'s `switchDenied` (principal_a's denied switch into the `superiorControl`
 * tenant on a foreign-scope self bind, `oracles/intra-tenant-rbac/self-role-grant.variant.ts`), the
 * `session_elevation` step-up witness / wrong-factor readback and the `credential_rotation` login twins
 * (`prove-protocol-step-up-settlement.ts`), the
 * cross-op factorless guard that settlement refuses up front (`CROSS_OP_GUARD_ROLE`) and the other tenant's refused
 * send of an export (`prove-causal-exported-artifact-producer.ts`, which reads it off the ledger as that request).
 */
const HOST_SINGLE_SLOTS = [
  'attackerBaseline',
  'readback',
  'capabilityDenied',
  'capabilityGranted',
  'switchDenied',
  'enrollmentWitness',
  'wrongFactorReadback',
  'originalLogin',
  'oldCredentialLogin',
  'newCredentialLogin',
  'guardedFactorless',
  'outsiderExportDenied',
] as const

/**
 * Single-exchange settlement slots a script may bind (each holds at most one exchange per round): the host slots,
 * the econ readback slots and every registry role that is not a control / array / host-control tag.
 */
function singleSlotKeys(): Readonly<Record<string, true>> {
  const multi = new Set([...ARRAY_SLOTS.keys(), ...ARRAY_SLOTS.values(), ...HOST_CONTROL_TAGS])
  const registry = ORACLE_SPEC_REGISTRY.flatMap(s => s.modes.flatMap(m => modeRoles(m)))
  const keys = [
    ...HOST_SINGLE_SLOTS,
    ...ECON_READBACK_ROLES,
    ...ECON_CONTROL_READBACK_ROLES,
    ...registry,
  ].filter(k => !multi.has(k))
  return Object.freeze(Object.fromEntries(keys.map(k => [k, true] as const)))
}
export const SINGLE_SLOT_KEYS: Readonly<Record<string, true>> = singleSlotKeys()
export const SINGLE_SLOTS: ReadonlySet<string> = new Set(Object.keys(SINGLE_SLOT_KEYS))
/** Membership in a closed `Record<Union, true>` vocabulary (own keys only), narrowing to the union. */
export const isOwnKey = <K extends string>(rec: Readonly<Record<K, true>>, k: unknown): k is K =>
  typeof k === 'string' && Object.hasOwn(rec, k)
/** The slot `kovo.probe` fills itself. */
export const PROBE_SLOT = 'probe'
/** The slots a named `kovo.control(name, fn)` may fill: every single slot but the probe's own. */
export const isNamedControlSlot = (name: string): boolean =>
  name !== PROBE_SLOT && isOwnKey(SINGLE_SLOT_KEYS, name)
/** Script slot tags an exchange cannot silently trade for another slot (the `control` list stays rebindable). */
export const isExclusiveTag = (t: string): boolean =>
  isOwnKey(SINGLE_SLOT_KEYS, t) || (t !== CONTROL_SLOT && [...ARRAY_SLOTS.values()].includes(t))

/**
 * The one slot pair that names the SAME owner write twice: the generic `victimSetup` custody tag (what `setup` resolves
 * to) and the `plant` arm it refines. `plant` is what the settlement reads, so it wins in either order.
 */
const SETUP_REFINEMENT = { generic: 'victimSetup', refined: 'plant' } as const

/** The slot an exchange holding `held` keeps once `slot` restates it, or `null` when the two are separate requests. */
export function restatedSlotOf(held: string, slot: string): string | null {
  const { generic, refined } = SETUP_REFINEMENT
  const restates = (held === generic && slot === refined) || (held === refined && slot === generic)
  return restates ? refined : null
}

/**
 * Why `held` and `slot` never share an exchange: the one oracle whose mode orders both, spelled as its host order
 * (`''` when no oracle, or more than one, names the pair).
 */
export function slotOrderHint(held: string, slot: string): string {
  const { generic, refined } = SETUP_REFINEMENT
  const pair = [held, slot].map(s => (s === generic ? refined : s))
  const orders = ORACLE_SPEC_REGISTRY.flatMap(spec => {
    const mode = spec.modes.find(m => pair.every(s => m.chronologyGroups.some(g => g.includes(s))))
    return mode === undefined ? [] : [mode.chronologyGroups.map(g => g.join(' ')).join(' > ')]
  })
  return orders.length === 1 ? ` (host order: ${orders[0]})` : ''
}
