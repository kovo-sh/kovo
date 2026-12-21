/**
 * R1 (no hollow wiring) pin for the explore auto-matrix port: every top-level export of
 * `src/server/core/ports/explore-auto-matrix.ts` has a live production reader in `src/` or `worker/` outside the port
 * itself. Guards the orphan-export class (pmr-7499cd60cb68: speculative "future reader" types parked on a shared port).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { it } from 'node:test'
import ts from 'typescript'

const ROOT = join(import.meta.dirname, '..')
const PORT = 'src/server/core/ports/explore-auto-matrix.ts'

function exportedNames(file: string): string[] {
  const decl =
    /^export\s+(?:declare\s+)?(?:const|let|function|interface|type|class|enum)\s+([A-Za-z_$][\w$]*)/gm
  return [...readFileSync(join(ROOT, file), 'utf8').matchAll(decl)].map(m => m[1] as string)
}

function* sourceFiles(dir: string): Generator<string> {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules') continue
    const p = join(dir, e.name)
    if (e.isDirectory()) yield* sourceFiles(p)
    else if (/\.(?:ts|mts|tsx)$/.test(e.name)) yield p
  }
}

it('every explore-auto-matrix port export has a production reader outside the port', () => {
  const names = exportedNames(PORT)
  assert.ok(names.length > 0)
  const unread = new Set(names)
  for (const root of ['src', 'worker']) {
    for (const file of sourceFiles(join(ROOT, root))) {
      if (relative(ROOT, file) === PORT || !unread.size) continue
      const text = readFileSync(file, 'utf8')
      if (!text.includes('explore-auto-matrix')) continue
      for (const n of unread) if (new RegExp(`\\b${n}\\b`).test(text)) unread.delete(n)
    }
  }
  assert.deepEqual([...unread], [], `orphan exports on ${PORT}`)
})
