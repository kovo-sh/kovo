/**
 * Check-script engine fence (`check-layer-boundaries.ts` rule 10, Test-Suite 10x W2B).
 *
 * A `scripts/check-*` ratchet is a static gate: it measures repo files as TEXT (AST over the read source), never by
 * evaluating the agent engine. A runtime value import (static `import`, `export ... from`, `import()`, `require`) of a
 * `src/server/engine/**` module from such a script couples every engine / prompt edit to the gate's own suites and
 * every runner importing the check. Type-only imports are erased and allowed. Zero exemptions: a check that needs
 * engine data reads the source text (or a shared pure leaf outside `engine/`) instead.
 */
import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { extractResolvedImports, type ResolverConfig } from './ts-imports.ts'

const CHECK_SCRIPT_RE = /^check-[^/]+\.(?:ts|mts|cts|js|mjs|cjs)$/
const ENGINE_PREFIX = 'src/server/engine/'

export interface CheckScriptEngineImport {
  readonly file: string
  readonly line: number
  readonly detail: string
}

/** Every runtime value import of `src/server/engine/**` from a top-level `scripts/check-*` script under the root. */
export function checkScriptEngineImports(config: ResolverConfig): CheckScriptEngineImport[] {
  const dir = join(config.rootDir, 'scripts')
  if (!existsSync(dir)) return []
  const checks = readdirSync(dir, { withFileTypes: true })
    .filter(e => e.isFile() && CHECK_SCRIPT_RE.test(e.name))
    .map(e => `scripts/${e.name}`)
    .sort()
  return checks.flatMap(file =>
    extractResolvedImports(file, config)
      .filter(e => e.kind === 'value' && e.resolved?.startsWith(ENGINE_PREFIX))
      .map(e => ({
        file,
        line: e.line,
        detail:
          `check script value-imports engine module ${e.resolved} (${e.syntax}); read its source as text or ` +
          'move the shared data to a pure leaf outside src/server/engine/',
      })),
  )
}
