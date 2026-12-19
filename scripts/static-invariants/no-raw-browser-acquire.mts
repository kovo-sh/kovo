/**
 * Abort-safe browser resource acquisition (`src/server/boundary/browser/browser-resource-custody.ts`): no browser
 * boundary source `await`s a raw browser resource acquisition — a Chromium launch (`launch*`), context (`newContext`,
 * `newHardened*`), page (`newPage`) or loopback proxy / server (`create*`) — outside `acquireUnderSignal`. A raw `await`
 * is the window in which an abort runs the owner's teardown before the resource exists, so the late resource leaks.
 * A `return await` is exempt: it hands the resource straight to its caller (whose own `await` is the one checked).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const DIR = 'src/server/boundary/browser'
/** The primitive itself is the one place a resource acquisition is awaited raw. */
const HELPER = `${DIR}/browser-resource-custody.ts`
const ACQUIRE_NAME = /^(?:newContext|newPage|newHardened[A-Z]\w*|create[A-Z]\w*|launch[A-Z]\w*)$/

const calleeName = (call: ts.CallExpression): string | null => {
  const callee = call.expression
  if (ts.isIdentifier(callee)) return callee.text
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text
  return null
}

const rawAcquisition = (node: ts.AwaitExpression): string | null => {
  let operand: ts.Expression = node.expression
  while (ts.isParenthesizedExpression(operand)) operand = operand.expression
  if (!ts.isCallExpression(operand)) return null
  const name = calleeName(operand)
  return name !== null && ACQUIRE_NAME.test(name) ? name : null
}

const CLEAN = [
  "import { acquireUnderSignal } from './browser-resource-custody.ts'",
  'export async function open(host, signal, sink) {',
  '  const context = await acquireUnderSignal(signal, {',
  '    acquire: () => host.newContext({}),',
  '    adopt: opened => sink(opened),',
  '    dispose: opened => opened.close(),',
  '  })',
  '  return context',
  '}',
  'export async function hardened(browser) {',
  '  return await browser.newContext({ bypassCSP: false })',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-raw-browser-acquire',
  description:
    'browser boundary sources acquire every browser / context / page / proxy through acquireUnderSignal',
  check(ctx) {
    const out: string[] = []
    for (const file of ctx.files(DIR)) {
      if (!file.endsWith('.ts') || file === HELPER) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        if (ts.isAwaitExpression(node) && !ts.isReturnStatement(node.parent)) {
          const name = rawAcquisition(node)
          if (name !== null)
            out.push(
              `${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}: raw \`await ${name}(...)\`; ` +
                'acquire it through acquireUnderSignal (browser-resource-custody.ts)',
            )
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: { [`${DIR}/visit.ts`]: CLEAN },
    violating: {
      [`${DIR}/visit.ts`]: CLEAN,
      [`${DIR}/planted.ts`]:
        'export async function open(host) {\n  const context = await host.newContext({})\n  return context\n}\n',
    },
  },
}
