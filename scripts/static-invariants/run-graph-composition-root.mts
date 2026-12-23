/**
 * Composition-root contract (Council 15 C15-2A, blueprint G2/G3), static half of
 * `tests/run-graph-composition-root.test.ts` (the `composeRun` frozen-graph behaviour stays a runtime test there):
 *
 * 1. `RunGraph` (core port) declares every required run service and has ZERO optional `?` members.
 * 2. The legacy dual paths are gone: `orchestration/v9-cutover-helper.ts`, every `V9LiveSeamHost` identifier token in
 *    `src/server`, and `Object.assign(verifier, { credentialProvenance })` smuggling in `src/server/engine`.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const RUN_GRAPH = 'src/server/core/ports/run-graph.ts'
const CUTOVER_HELPER = 'src/server/orchestration/v9-cutover-helper.ts'
const SERVER = 'src/server'
const ENGINE = 'src/server/engine'
const LEGACY_HOST = 'V9LiveSeamHost'
const SMUGGLED = 'credentialProvenance'
const REQUIRED_SERVICES = [
  'runtime',
  'config',
  'storage',
  'broker',
  'canaryRegistry',
  'originBudgetBreaker',
  'frontierStore',
  'findingSink',
  'exchangeRecorder',
  'scope',
  'trace',
] as const

const isSource = (rel: string): boolean => rel.endsWith('.ts') && !rel.endsWith('.d.ts')

function walk(node: ts.Node, visit: (n: ts.Node) => void): void {
  visit(node)
  ts.forEachChild(node, child => walk(child, visit))
}

const isObjectAssign = (n: ts.Node): n is ts.CallExpression =>
  ts.isCallExpression(n) &&
  ts.isPropertyAccessExpression(n.expression) &&
  ts.isIdentifier(n.expression.expression) &&
  n.expression.expression.text === 'Object' &&
  n.expression.name.text === 'assign'

const RUN_GRAPH_OK = `export interface RunGraph {\n${REQUIRED_SERVICES.map(s => `  readonly ${s}: unknown`).join('\n')}\n}\n`

export const invariant: RepoInvariant = {
  id: 'run-graph-composition-root',
  description:
    'RunGraph has every required service and no optional member; v9 dual paths stay deleted',
  check(ctx) {
    const out: string[] = []
    const members = new Map<string, boolean>()
    walk(ctx.sourceFile(RUN_GRAPH), n => {
      if (!ts.isInterfaceDeclaration(n) || n.name.text !== 'RunGraph') return
      for (const m of n.members)
        if (m.name && ts.isIdentifier(m.name))
          members.set(m.name.text, m.questionToken !== undefined)
    })
    if (members.size === 0) out.push(`${RUN_GRAPH}: RunGraph interface not found`)
    for (const [name, optional] of members) if (optional) out.push(`RunGraph.${name} is optional`)
    for (const name of REQUIRED_SERVICES)
      if (!members.has(name)) out.push(`RunGraph.${name} is missing (required run service)`)
    if (ctx.exists(CUTOVER_HELPER)) out.push(`${CUTOVER_HELPER} must stay deleted`)
    const scanner = ts.createScanner(ts.ScriptTarget.Latest, true)
    for (const rel of ctx.files(SERVER).filter(isSource)) {
      const text = ctx.read(rel)
      if (text.includes(LEGACY_HOST)) {
        scanner.setText(text)
        for (let tok = scanner.scan(); tok !== ts.SyntaxKind.EndOfFileToken; tok = scanner.scan())
          if (tok === ts.SyntaxKind.Identifier && scanner.getTokenValue() === LEGACY_HOST) {
            out.push(`${rel} references ${LEGACY_HOST}`)
            break
          }
      }
      if (!rel.startsWith(`${ENGINE}/`) || !text.includes(SMUGGLED)) continue
      walk(ctx.sourceFile(rel), n => {
        if (!isObjectAssign(n)) return
        for (const arg of n.arguments)
          if (ts.isObjectLiteralExpression(arg))
            for (const p of arg.properties)
              if (p.name && ts.isIdentifier(p.name) && p.name.text === SMUGGLED)
                out.push(`${rel}: Object.assign(..., { ${SMUGGLED} }) smuggling`)
      })
    }
    return out
  },
  fixtures: {
    clean: {
      [RUN_GRAPH]: RUN_GRAPH_OK,
      [`${ENGINE}/live.ts`]: `// the old ${LEGACY_HOST} bag is gone\nexport const v = { ${SMUGGLED}: 1 }\n`,
    },
    violating: {
      [RUN_GRAPH]: RUN_GRAPH_OK.replace('readonly trace: unknown', 'readonly trace?: unknown'),
      [CUTOVER_HELPER]: 'export const cutover = 1\n',
      [`${SERVER}/execution.ts`]: `import type { ${LEGACY_HOST} } from './x.ts'\n`,
      [`${ENGINE}/live.ts`]: `Object.assign(verifier, { ${SMUGGLED} })\n`,
    },
  },
}
