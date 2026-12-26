/**
 * The TypeScript compiler, loaded on the first parse (`layer: verify`). It is the costliest single module of the prove
 * host's import graph, and most importers (oracle settlements, SDK renderers, kernel suites) never parse anything.
 * Verify modules take its types with `import type ts` and its values with `const ts = compiler()` where they parse. The live
 * scan entry (`server/execution.ts`) loads it at startup, so no proof round pays for the load.
 */
import { createRequire } from 'node:module'
import type ts from 'typescript-v6'

const require = createRequire(import.meta.url)
let loaded: typeof ts | undefined

export const compiler = (): typeof ts => (loaded ??= require('typescript-v6') as typeof ts)
