/**
 * The `KovoExchangeRole` catalog of `kovo.d.ts` (`layer: verify`): the slot tags settlements read off the
 * `kovo.probe` / `kovo.control(name, fn)` arms, DERIVED from `ORACLE_SPEC_REGISTRY` (each route / v8 mode's
 * required, optional, alias, chronology, control and probe roles) plus the explicit slot names, so a new
 * registry role (`commit`, `attackerClaim`, a v8 role field) reaches the SDK type and the preflight with no
 * hand-kept list to drift. The caller's documented table (`sdk-surface-spec.ts` `EXCHANGE_ROLES`) only supplies doc
 * text and the host-sent roles no registry row names (the host-read step-up witness / readback slots are
 * explicit slots, `prove-explicit-binding-keys.ts`).
 */
import { ORACLE_SPEC_REGISTRY } from './oracle-spec-registry.ts'
import { ARRAY_SLOTS, modeRoles, SINGLE_SLOTS } from './prove-explicit-binding-keys.ts'

/** `role -> "<oracle>/<mode>"` readers, in registry declaration order. */
function registryRoleReaders(): ReadonlyMap<string, readonly string[]> {
  const readers = new Map<string, string[]>()
  for (const spec of ORACLE_SPEC_REGISTRY)
    for (const m of spec.modes)
      for (const role of modeRoles(m)) {
        const at = `${spec.canonicalName}/${m.mode}`
        const list = readers.get(role) ?? []
        if (!list.includes(at)) list.push(at)
        readers.set(role, list)
      }
  return readers
}

/**
 * Role tag -> doc line: the `documented` roles first (their doc text and the host-sent roles no registry row names),
 * then every registry / `kovo.control` slot role (sorted), documented by the oracle modes that read it.
 */
export function exchangeRoleCatalog(
  documented: Readonly<Record<string, string>>,
): Readonly<Record<string, string>> {
  const readers = registryRoleReaders()
  const slotRoles = [...SINGLE_SLOTS, ...ARRAY_SLOTS.values()]
  const derived = [...new Set([...readers.keys(), ...slotRoles])]
    .filter(r => !Object.hasOwn(documented, r))
    .sort()
  const doc = (role: string): string => {
    const at = readers.get(role)
    return at === undefined
      ? `\`kovo.control(name, fn)\` slot role \`${role}\`.`
      : `Settlement role read by ${at.join(', ')}.`
  }
  return { ...documented, ...Object.fromEntries(derived.map(r => [r, doc(r)])) }
}
