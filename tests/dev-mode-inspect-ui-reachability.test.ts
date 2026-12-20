// Regression for post-merge P0 pmr-265d062772b6: a UI-side inspect "dev mode" probed `/api/inspect/capabilities` on
// the page's own origin, but the only origin that serves the React UI is `kovo serve` (the `src/routes/` tree), which
// has no `/api/inspect/*` route, and `kovo inspect serve` (scripts/lib/inspect-serve.ts) serves JSON only — so every
// gated control was unreachable hollow wiring. Invariant: browser code under `src/` (everything outside
// `src/server/`) may only reference `/api/inspect/` when the UI's own route tree serves that prefix.
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { test } from 'node:test'

const ROOT = join(import.meta.dirname, '..')
const SRC = join(ROOT, 'src')
const ROUTES = join(SRC, 'routes')
const SERVER = join(SRC, 'server')

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    const p = join(dir, e.name)
    if (e.isDirectory()) return p === SERVER ? [] : walk(p)
    return /\.(ts|tsx)$/.test(e.name) ? [p] : []
  })
}

test('UI code never fetches /api/inspect/* unless the UI origin (src/routes) serves it', () => {
  const uiServesInspect = readdirSync(ROUTES).some(f => f.startsWith('api.inspect'))
  const referencing = walk(SRC)
    .filter(f => !f.startsWith(ROUTES))
    .filter(f => readFileSync(f, 'utf8').includes('/api/inspect/'))
    .map(f => relative(ROOT, f))
  if (!uiServesInspect) assert.deepEqual(referencing, [])
})
