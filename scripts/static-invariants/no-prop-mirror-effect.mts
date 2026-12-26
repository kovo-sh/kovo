/**
 * Prop-mirror effects, migrated from `tests/no-prop-mirror-effect.test.ts`: `useEffect(() => { setX(prop) }, [prop])`
 * overwrites whatever the operator typed on every background refresh (SSE ticks, loader revalidation); draft state
 * over a server value uses `useServerDraft` (`src/components/settings/useServerDraft.ts`) instead. Frozen baseline:
 * per-file counts may only go down, and a removed legacy effect must lower its count (ratchet down).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const LEGACY_PROP_MIRROR_EFFECTS: Readonly<Record<string, number>> = {
  'src/components/project/ProjectSourcesTab.tsx': 1,
  'src/routes/settings.tsx': 1,
}
const SCAN_DIRS = ['src/components', 'src/routes', 'tools/run-viewer/ui'] as const

/** 1-based lines of `useEffect`s whose body only calls `setX(dep)` setters with values listed in the deps array. */
export function propMirrorEffectLines(sf: ts.SourceFile): number[] {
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

const MIRROR = `function F({ saved }) {
  const [v, setV] = useState(saved); const [n, setN] = useState('')
  useEffect(() => { setV(saved); setN(saved.notes) }, [saved, saved.notes])
}
`
const RESET = `function F({ id }) {
  const [open, setOpen] = useState(false)
  useEffect(() => { setOpen(false) }, [id])
  useEffect(() => { setOpen(o => !o) }, [id])
  useEffect(() => { document.title = id }, [id])
}
`
const LEGACY_TREE = Object.fromEntries(
  Object.keys(LEGACY_PROP_MIRROR_EFFECTS).map(f => [f, MIRROR]),
)

export const invariant: RepoInvariant = {
  id: 'no-prop-mirror-effect',
  description:
    'no component adds a prop-mirror effect over server-backed draft state (use useServerDraft)',
  check(ctx) {
    const found = new Map<string, number>()
    for (const dir of SCAN_DIRS)
      for (const rel of ctx.files(dir)) {
        if (!rel.endsWith('.tsx')) continue
        const n = propMirrorEffectLines(ctx.sourceFile(rel)).length
        if (n > 0) found.set(rel, n)
      }
    const out: string[] = []
    for (const [rel, n] of found)
      if (n > (LEGACY_PROP_MIRROR_EFFECTS[rel] ?? 0))
        out.push(`${rel}: ${n} prop-mirror effect(s), use useServerDraft`)
    for (const [rel, n] of Object.entries(LEGACY_PROP_MIRROR_EFFECTS))
      if ((found.get(rel) ?? 0) < n)
        out.push(
          `${rel}: a legacy prop-mirror effect was removed, lower its LEGACY_PROP_MIRROR_EFFECTS count`,
        )
    return out
  },
  fixtures: {
    clean: {
      ...LEGACY_TREE,
      'src/components/Reset.tsx': RESET,
      'tools/run-viewer/ui/Reset.tsx': RESET,
    },
    violating: {
      ...LEGACY_TREE,
      'src/routes/new.tsx': MIRROR,
      'src/components/Reset.tsx': RESET,
      'tools/run-viewer/ui/new.tsx': MIRROR,
    },
  },
}
