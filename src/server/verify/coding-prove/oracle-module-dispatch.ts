/**
 * Per-oracle module dispatch (`layer: verify`; contract: `oracle-module-contract.ts`). The ONE reader of the generated
 * module index (`oracles/generated-oracle-{specs,settlements}.ts`): the prove-host settlement's `unrouted` arm asks it
 * whether a per-oracle module claims the round's oracle name, and settles there when one does (any other unrouted name
 * keeps the terminal fallback).
 *
 * Fail closed at load: a module name that is already a built-in route (or a route near-miss) or a registered kernel v8
 * family would never reach the `unrouted` arm, so the module could never settle; that collision throws instead of
 * silently shadowing the module. Names are matched trimmed + case-insensitively, like the built-in route table.
 */
import type { OracleModuleSettle, OracleModuleSpec } from './oracle-module-contract.ts'
import { v8FamilySpecOf } from './oracle-spec-registry.ts'
import { GENERATED_ORACLE_SETTLEMENTS } from './oracles/generated-oracle-settlements.ts'
import { GENERATED_ORACLE_SPECS } from './oracles/generated-oracle-specs.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'

/** Whether an unrouted oracle name is claimed by a per-oracle module (closed). */
export type OracleModuleRoute =
  | { readonly kind: 'module'; readonly settle: OracleModuleSettle }
  | { readonly kind: 'unclaimed' }

type ModuleEntry = { readonly id: string; readonly settle: OracleModuleSettle }

const normalize = (name: string): string => name.trim().toLowerCase()

/**
 * The name -> module table of a generated index (pure apart from `builtIn`, the built-in route / v8 family lookup).
 * Throws on a spec without a settlement, a canonical name that is not its id, a name claimed twice, or a built-in name.
 */
export function compileOracleModuleTable(
  specs: Readonly<Record<string, OracleModuleSpec>>,
  settlements: Readonly<Record<string, OracleModuleSettle>>,
  builtIn: (name: string) => boolean,
): ReadonlyMap<string, ModuleEntry> {
  const table = new Map<string, ModuleEntry>()
  const ids = Object.keys(specs)
  for (const id of Object.keys(settlements))
    if (!Object.hasOwn(specs, id))
      throw new Error(`oracle-module-dispatch: settlement ${id} has no generated spec`)
  for (const id of ids) {
    const spec = specs[id]!
    const settle = settlements[id]
    if (settle === undefined)
      throw new Error(`oracle-module-dispatch: module ${id} has no generated settlement`)
    if (spec.canonicalName !== id)
      throw new Error(
        `oracle-module-dispatch: module ${id} declares canonicalName ${spec.canonicalName}`,
      )
    for (const raw of [spec.canonicalName, ...spec.aliases]) {
      const name = normalize(raw)
      const prior = table.get(name)
      if (prior !== undefined)
        throw new Error(`oracle-module-dispatch: ${name} claimed by modules ${prior.id} and ${id}`)
      if (builtIn(name))
        throw new Error(
          `oracle-module-dispatch: module ${id} claims ${name}, already a built-in route or kernel v8 family`,
        )
      table.set(name, Object.freeze({ id, settle }))
    }
  }
  return table
}

const MODULE_BY_NAME = compileOracleModuleTable(
  GENERATED_ORACLE_SPECS,
  GENERATED_ORACLE_SETTLEMENTS,
  name => resolveOracleRoute(name) !== null || v8FamilySpecOf(name) !== null,
)

/** The per-oracle module an unrouted oracle name settles through (counted when claimed), else `unclaimed`. */
export function resolveOracleModule(
  oracle: string,
  onCounter: (name: string) => void,
): OracleModuleRoute {
  const hit = MODULE_BY_NAME.get(normalize(oracle))
  if (hit === undefined) return { kind: 'unclaimed' }
  onCounter(`coding_prove.oracle_module.dispatched.${hit.id}`)
  return { kind: 'module', settle: hit.settle }
}
