/**
 * The closed `kovo.bind` slot vocabulary (`layer: verify`, selection only) of `prove-explicit-bindings.ts`: the
 * single-exchange slots, the multi-exchange array slots and the control slot spellings. The `economic_conservation`
 * readback slots are DERIVED from the kernel's exported `ECON_ROLES` (the role fields `hydrateEconomic` reads), plus
 * the `control<Role>` calibration pair its `quantity_conservation` operand reads (`controlBaselineReadback` /
 * `controlFinalReadback`), so the slot names and the kernel role fields never drift apart. The kernel itself still
 * judges every bound exchange (ordering, arms, readback binding).
 */
import { ECON_ROLES } from '../../kernel/support/hydrate-3.ts'

/** A kernel `ECON_ROLES` readback role field (`baselineReadback` / `finalReadback`). */
type EconReadbackRole = (typeof ECON_ROLES)[number][0]
/** The control-window twin of an `ECON_ROLES` readback the kernel reads as `control<Role>` (`hydrate-5.ts`). */
export type EconControlReadbackRole = `control${Capitalize<EconReadbackRole>}`

const econControlRoleOf = (role: EconReadbackRole): EconControlReadbackRole =>
  `control${role.charAt(0).toUpperCase()}${role.slice(1)}` as EconControlReadbackRole

/** The kernel `ECON_ROLES` readback role fields, in kernel declaration order. */
export const ECON_READBACK_ROLES: readonly EconReadbackRole[] = ECON_ROLES.map(([role]) => role)
/** Their control-window calibration twins; settlement forwards them on the kernel's `control` arm. */
export const ECON_CONTROL_READBACK_ROLES: readonly EconControlReadbackRole[] =
  ECON_READBACK_ROLES.map(econControlRoleOf)

type EconSlot = EconReadbackRole | EconControlReadbackRole
const ECON_SLOT_KEYS = Object.fromEntries(
  [...ECON_READBACK_ROLES, ...ECON_CONTROL_READBACK_ROLES].map(k => [k, true]),
) as Readonly<Record<EconSlot, true>>

/** Single-exchange settlement slots a script may bind (each holds at most one exchange per round). */
export const SINGLE_SLOT_KEYS = {
  probe: true,
  variant: true,
  baseline: true,
  benignControl: true,
  unauthControl: true,
  privilegedControl: true,
  attackerBaseline: true,
  victimSetup: true,
  beforeRead: true,
  afterRead: true,
  readback: true,
  twinRead: true,
  wrongFactor: true,
  capabilityDenied: true,
  capabilityGranted: true,
  freshState: true,
  ...ECON_SLOT_KEYS,
} as const satisfies Readonly<Record<string, true>>
export const SINGLE_SLOTS: ReadonlySet<string> = new Set(Object.keys(SINGLE_SLOT_KEYS))
/** Membership in a closed `Record<Union, true>` vocabulary (own keys only), narrowing to the union. */
export const isOwnKey = <K extends string>(rec: Readonly<Record<K, true>>, k: unknown): k is K =>
  typeof k === 'string' && Object.hasOwn(rec, k)
export const CONTROL_SLOT = 'control'
/** Multi-exchange slots: `kovo.bind` array key -> the role tag every listed exchange receives. */
export const ARRAY_SLOTS: ReadonlyMap<string, string> = new Map([
  ['controls', CONTROL_SLOT],
  ['parallel', 'parallel'],
  ['serial', 'serial'],
])
/** Script slot tags an exchange cannot silently trade for another slot (the `control` list stays rebindable). */
export const isExclusiveTag = (t: string): boolean =>
  isOwnKey(SINGLE_SLOT_KEYS, t) || (t !== CONTROL_SLOT && [...ARRAY_SLOTS.values()].includes(t))
/** Host-assigned control tags a script binding may restate as `controls` (never a script slot conflict). */
export const HOST_CONTROL_TAGS: ReadonlySet<string> = new Set([
  CONTROL_SLOT,
  'anon',
  'unauth_control',
])
