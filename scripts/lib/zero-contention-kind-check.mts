/**
 * Runs each zero-contention kind's freshness check (the kinds themselves are data in `zero-contention-kinds.mts`). A
 * kind's generator is imported from this checkout, through a literal `import()` per kind id, only when a check runs:
 * the specifier stays statically resolvable, and the modules that import only the kinds table (the merge-train regen
 * registry) never reach a generator.
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import {
  ZERO_CONTENTION_KINDS,
  type GeneratedIndexCheck,
  type ZeroContentionKind,
  type ZeroContentionKindId,
  type ZeroContentionKindReport,
} from './zero-contention-kinds.mts'

/** Each kind's generator module (tests/oracle-module-discovery.test.ts pins it to the kind's `generator` path). */
export const ZERO_CONTENTION_GENERATORS: Readonly<
  Record<ZeroContentionKindId, () => Promise<unknown>>
> = Object.freeze({
  'oracle-modules': () => import('../gen-oracle-module-index.mts'),
})

type GeneratorModule = {
  readonly checkGeneratedIndex: (rootDir: string) => Promise<GeneratedIndexCheck>
}

function isGeneratorModule(mod: unknown): mod is GeneratorModule {
  return (
    typeof mod === 'object' &&
    mod !== null &&
    typeof (mod as { checkGeneratedIndex?: unknown }).checkGeneratedIndex === 'function'
  )
}

/** Check one kind's generated index under `root` (a generator without the contract export fails closed). */
async function checkKind(
  root: string,
  kind: ZeroContentionKind,
): Promise<ZeroContentionKindReport> {
  const checked = { id: kind.id, status: 'checked', generator: kind.generator } as const
  if (!existsSync(join(root, kind.generator))) {
    const orphans = kind.outputs.filter(p => existsSync(join(root, p)))
    if (orphans.length === 0)
      return { id: kind.id, status: 'not_shipped', generator: kind.generator }
    const errors = orphans.map(
      p => `${kind.generator} is missing but ${p} exists (generated index unverifiable)`,
    )
    return { ...checked, check: { kind: 'invalid', errors } }
  }
  const mod = await ZERO_CONTENTION_GENERATORS[kind.id]()
  if (!isGeneratorModule(mod))
    return {
      ...checked,
      check: {
        kind: 'invalid',
        errors: [`${kind.generator} does not export checkGeneratedIndex(rootDir)`],
      },
    }
  return { ...checked, check: await mod.checkGeneratedIndex(root) }
}

/** Every kind's freshness report under `root`, in declaration order. */
export async function checkZeroContentionKinds(
  root: string,
): Promise<readonly ZeroContentionKindReport[]> {
  const out: ZeroContentionKindReport[] = []
  for (const kind of ZERO_CONTENTION_KINDS) out.push(await checkKind(root, kind))
  return out
}
