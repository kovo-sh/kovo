import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

/**
 * Prop-mirror effects (`useEffect(() => { setX(prop) }, [prop])`) overwrite whatever the operator typed
 * on every background refresh (SSE ticks, loader revalidation). Draft state over a server value must use
 * `useServerDraft` instead. Frozen baseline: counts may only go down.
 */
const LEGACY_PROP_MIRROR_EFFECTS: Readonly<Record<string, number>> = {
  'src/components/project/ProjectSourcesTab.tsx': 1,
  'src/routes/settings.tsx': 1,
}

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const SCAN_DIRS = ['src/components', 'src/routes']

function tsxFiles(dir: string): string[] {
  return readdirSync(dir).flatMap(name => {
    const p = join(dir, name)
    return statSync(p).isDirectory() ? tsxFiles(p) : p.endsWith('.tsx') ? [p] : []
  })
}

/** Line numbers of effects whose body only calls `setX(dep)` setters with values listed in the deps array. */
function propMirrorEffectLines(fileName: string, source: string): number[] {
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const lines: number[] = []
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'useEffect'
    ) {
      const [cb, deps] = node.arguments
      if (
        cb &&
        (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) &&
        deps &&
        ts.isArrayLiteralExpression(deps)
      ) {
        const depTexts = new Set(deps.elements.map(e => e.getText(sf)))
        const stmts = ts.isBlock(cb.body)
          ? [...cb.body.statements]
          : [ts.factory.createExpressionStatement(cb.body)]
        const mirrors =
          stmts.length > 0 &&
          stmts.every(s => {
            if (!ts.isExpressionStatement(s) || !ts.isCallExpression(s.expression)) return false
            const call = s.expression
            return (
              ts.isIdentifier(call.expression) &&
              /^set[A-Z]/.test(call.expression.text) &&
              call.arguments.length === 1 &&
              depTexts.has(call.arguments[0]!.getText(sf))
            )
          })
        if (mirrors) lines.push(sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return lines
}

test('the detector flags a saved-value mirror effect and ignores reset or derived effects', () => {
  const mirror = `function F({ saved }) {
    const [v, setV] = useState(saved); const [n, setN] = useState('')
    useEffect(() => { setV(saved); setN(saved.notes) }, [saved, saved.notes])
  }`
  assert.deepEqual(propMirrorEffectLines('m.tsx', mirror), [3])
  const reset = `function F({ id }) {
    const [open, setOpen] = useState(false)
    useEffect(() => { setOpen(false) }, [id])
    useEffect(() => { setOpen(o => !o) }, [id])
    useEffect(() => { document.title = id }, [id])
  }`
  assert.deepEqual(propMirrorEffectLines('r.tsx', reset), [])
})

test('no component adds a new prop-mirror effect over server-backed draft state', () => {
  const found = new Map<string, number[]>()
  for (const dir of SCAN_DIRS) {
    for (const abs of tsxFiles(join(ROOT, dir))) {
      const lines = propMirrorEffectLines(abs, readFileSync(abs, 'utf8'))
      if (lines.length) found.set(relative(ROOT, abs).split('\\').join('/'), lines)
    }
  }
  const regressions = [...found].filter(
    ([file, lines]) => lines.length > (LEGACY_PROP_MIRROR_EFFECTS[file] ?? 0),
  )
  assert.deepEqual(
    regressions,
    [],
    'use useServerDraft (src/components/settings/useServerDraft.ts) instead of mirroring props into state',
  )
  const stale = Object.entries(LEGACY_PROP_MIRROR_EFFECTS).filter(
    ([file, n]) => (found.get(file)?.length ?? 0) < n,
  )
  assert.deepEqual(
    stale,
    [],
    'a legacy prop-mirror effect was removed: lower its LEGACY_PROP_MIRROR_EFFECTS count (ratchet down)',
  )
})
