/**
 * `kovo.prove`'s `params` and `roles` (`layer: verify`, selection only): the settlement params and the extra slots of a
 * proof, both handed to the round's one `kovo.bind` path (`prove-explicit-bindings.ts`).
 *
 *   - `params`: a plain object, or a thunk of the setup thunk's value (`id => ({ objectId: id, fieldPath })`) the host
 *     calls right after setup, before the control.
 *   - `roles`: slot -> an already recorded response / exchange id. A thunk is refused (an object's key order is no
 *     causal order), and so is every slot `kovo.prove` fills from its own keys.
 */
import { SINGLE_SLOTS } from './prove-explicit-binding-keys.ts'
import { exchangeIdOf, indexOfRecorded } from './prove-explicit-bindings.ts'
import type { ScriptCallback } from './prove-exchange-scope.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** The slots `kovo.prove` binds from its own keys -> the key that marks each. */
const OWN_SLOT_KEYS = {
  probe: 'probe',
  control: 'control',
  controls: 'control',
  setup: 'setup',
  victimSetup: 'setup',
  before: 'before',
  beforeRead: 'before',
  after: 'after',
  afterRead: 'after',
} as const
export const PROVE_OWN_SLOTS: readonly string[] = Object.keys(OWN_SLOT_KEYS)
const ownKeyOf = (slot: string): string | null =>
  Object.hasOwn(OWN_SLOT_KEYS, slot) ? OWN_SLOT_KEYS[slot as keyof typeof OWN_SLOT_KEYS] : null

export type ProveParams =
  | { readonly kind: 'none' }
  | { readonly kind: 'static'; readonly value: unknown }
  | { readonly kind: 'thunk'; readonly fn: ScriptCallback }

type Misuse = (problem: string) => ProveSandboxApiMisuseError

export function proveParamsOf(raw: unknown): ProveParams {
  if (raw === undefined) return { kind: 'none' }
  return typeof raw === 'function'
    ? { kind: 'thunk', fn: raw as ScriptCallback }
    : { kind: 'static', value: raw }
}

/** The `roles` bag as slot -> recorded exchange id (every refusal before any slot binds). */
export function proveRolesOf(
  raw: unknown,
  exchanges: readonly RecordedProveExchange[],
  misuse: Misuse,
  usage: string,
): Readonly<Record<string, string>> {
  if (raw === undefined) return {}
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw))
    throw misuse('roles must be a plain object: { <slot>: recordedResponse }')
  const out = new Map<string, string>()
  for (const [slot, value] of Object.entries(raw)) {
    const own = ownKeyOf(slot)
    if (own !== null) throw misuse(`roles.${slot} is what the top-level ${own} marks: pass ${own}`)
    if (!SINGLE_SLOTS.has(slot)) throw misuse(`roles.${slot} is not a settlement slot`)
    if (value === undefined) continue
    if (typeof value === 'function')
      throw misuse(
        `roles.${slot} must be an already recorded response: send it before kovo.prove, not as a thunk`,
      )
    const where = `kovo.prove roles.${slot}`
    const id = exchangeIdOf(value, where, usage)
    out.set(slot, exchanges[indexOfRecorded(exchanges, id, where, usage)]!.exchangeId)
  }
  return Object.fromEntries(out)
}
