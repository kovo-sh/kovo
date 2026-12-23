/**
 * Auto-discovered registry of the bounded model checker's families: every `scripts/lib/clean-twin-bmc-family-*.mts`
 * module, in sorted file order. Adding a family is adding its file: no list, switch or enum names one, so parallel
 * family streams never edit a shared line.
 *
 * Fails closed (throws) when no module is found, a module exports no `BMC_FAMILIES`, or two specs share an id.
 */
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

import type { AnyBmcFamily, BmcFamilyFact, BmcFamilySpec } from './clean-twin-bmc.mts'

const FAMILY_MODULE_RE = /^clean-twin-bmc-family-[a-z0-9-]+\.mts$/

/** One discovered module and its `BMC_FAMILIES` export (`undefined`: it exports none). */
export interface BmcFamilyModule {
  readonly file: string
  readonly families: readonly AnyBmcFamily[] | undefined
}

/** Every module's families in order; throws on an empty registry, an empty module or a repeated family id. */
export function bmcFamiliesOf(modules: readonly BmcFamilyModule[]): readonly AnyBmcFamily[] {
  if (modules.length === 0) throw new Error('bmc registry: no clean-twin-bmc-family-*.mts module')
  const owner = new Map<string, string>()
  return modules.flatMap(({ file, families }) => {
    if (!Array.isArray(families) || families.length === 0)
      throw new Error(`bmc registry: ${file} exports no BMC_FAMILIES`)
    for (const { id } of families) {
      const first = owner.get(id)
      if (first !== undefined)
        throw new Error(`bmc registry: family ${id} is in both ${first} and ${file}`)
      owner.set(id, file)
    }
    return families
  })
}

/**
 * Every registered family. The import site is scoped to the family modules by its reviewed entry in
 * `test-impact-opaque.mts` (`DYNAMIC_IMPORT_RESOLUTIONS`), so a suite that reaches the fuzzer depends on exactly them.
 */
export async function loadBmcFamilies(): Promise<readonly BmcFamilySpec<unknown, BmcFamilyFact>[]> {
  const modules: BmcFamilyModule[] = []
  for (const file of readdirSync(import.meta.dirname)
    .filter(f => FAMILY_MODULE_RE.test(f))
    .sort()) {
    const href = pathToFileURL(join(import.meta.dirname, file)).href
    const m = (await import(href)) as { readonly BMC_FAMILIES?: readonly AnyBmcFamily[] }
    modules.push({ file, families: m.BMC_FAMILIES })
  }
  return bmcFamiliesOf(modules)
}
