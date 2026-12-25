/**
 * Persona sign-in keeps one path. `PersonaAuthManager` dispatches its login adapters in one exhaustive switch, so the
 * adapter SPI, its registry and the manager base class stay deleted; no auth flow sleeps a fixed time in its page (a
 * wait inside a loop polls a condition); the capture escrow takes its host as an argument, never from a module-level
 * binding; and the JWT scan reads all the text it is given and returns every candidate.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const AUTH = 'src/server/boundary/auth'
const SCAN_HOME = `${AUTH}/credential-transport.ts`
const SCAN = 'scanJwtCandidatesLinear'
const RETIRED: ReadonlySet<string> = new Set([
  `${AUTH}/persona-auth-manager-base.ts`,
  `${AUTH}/registry.ts`,
  `${AUTH}/spi.ts`,
])

const isRetired = (file: string): boolean =>
  RETIRED.has(file) || file.startsWith(`${AUTH}/adapters/`)

/** Whether `node` runs once per turn of a loop of its own function. */
function polls(node: ts.Node): boolean {
  for (let at = node.parent; at && !ts.isFunctionLike(at); at = at.parent)
    if (ts.isIterationStatement(at, false)) return true
  return false
}

const calledMember = (node: ts.Node): string | null =>
  ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
    ? node.expression.name.text
    : null

/** What would let the scan `fn` stop early or read less than its text; `null` when nothing does. */
function scanCap(fn: ts.FunctionDeclaration): string | null {
  const text = fn.parameters[0]?.name.getText()
  if (fn.parameters.length !== 1) return 'a second parameter'
  let returns = 0
  let cap: string | null = null
  const visit = (node: ts.Node): void => {
    if (ts.isReturnStatement(node)) returns += 1
    if (ts.isBreakStatement(node)) cap ??= 'a `break`'
    const member = calledMember(node)
    if (member === 'min') cap ??= 'a `min()` bound'
    if (
      ts.isCallExpression(node) &&
      (member === 'slice' || member === 'substring') &&
      node.arguments.some(ts.isNumericLiteral)
    )
      cap ??= `a fixed \`${member}()\``
    if (
      ts.isPropertyAccessExpression(node) &&
      node.name.text === 'length' &&
      node.expression.getText() !== text
    )
      cap ??= `a check of \`${node.getText()}\``
    ts.forEachChild(node, visit)
  }
  if (fn.body) visit(fn.body)
  return cap ?? (returns > 1 ? 'an early `return`' : null)
}

const CLEAN_SCAN = [
  `export function ${SCAN}(text: string): string[] {`,
  '  const out: string[] = []',
  '  for (let i = 0; i < text.length; i += 1) out.push(text.slice(i, i + 1))',
  '  return out',
  '}',
  '',
].join('\n')
const CLEAN_POLL =
  'export async function until(page, done) {\n  while (!done()) await page.waitForTimeout(50)\n}\n'

export const invariant: RepoInvariant = {
  id: 'no-auth-acquisition-regressions',
  description:
    'one sign-in dispatch, no fixed page sleep, no module-level escrow host and an uncapped JWT scan',
  check(ctx) {
    const out: string[] = []
    const files = ctx.files('src/server').filter(file => file.endsWith('.ts'))
    if (!files.includes(SCAN_HOME)) out.push(`${SCAN_HOME}: missing, so ${SCAN} is unguarded`)
    for (const file of files) {
      if (isRetired(file))
        out.push(`${file}: retired; PersonaAuthManager dispatches login adapters in its own switch`)
      const text = ctx.read(file)
      const waits = file.startsWith(`${AUTH}/`) && text.includes('waitForTimeout')
      const scans = file === SCAN_HOME || text.includes(`function ${SCAN}`)
      if (!waits && !scans && !text.includes('bindCaptureEscrowHost')) continue
      const sf = ctx.sourceFile(file)
      const at = (node: ts.Node): string =>
        `${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`
      let scan: ts.FunctionDeclaration | null = null
      const visit = (node: ts.Node): void => {
        if (waits && calledMember(node) === 'waitForTimeout' && !polls(node))
          out.push(`${at(node)}: a fixed page sleep; wait for the condition the flow needs`)
        if (ts.isIdentifier(node) && node.text === 'bindCaptureEscrowHost')
          out.push(`${at(node)}: the capture escrow takes its host as an argument`)
        if (ts.isFunctionDeclaration(node) && node.name?.text === SCAN) scan = node
        ts.forEachChild(node, visit)
      }
      visit(sf)
      const found = scan as ts.FunctionDeclaration | null
      if (file !== SCAN_HOME) {
        if (found) out.push(`${at(found)}: a second ${SCAN}; import the one of ${SCAN_HOME}`)
        continue
      }
      if (!found) {
        out.push(`${file}: no function ${SCAN}`)
        continue
      }
      const cap = scanCap(found)
      if (cap !== null) out.push(`${at(found)}: ${SCAN} has ${cap}; it must return every candidate`)
    }
    return out
  },
  fixtures: {
    clean: { [SCAN_HOME]: CLEAN_SCAN, [`${AUTH}/provider-control.ts`]: CLEAN_POLL },
    violating: {
      [SCAN_HOME]: CLEAN_SCAN.replace('i < text.length', 'i < Math.min(text.length, 4_096)'),
      [`${AUTH}/adapters/json.ts`]: 'export const jsonAuthAdapter = {}\n',
      [`${AUTH}/spi.ts`]: 'export interface AuthAdapter {}\n',
      [`${AUTH}/registry.ts`]: 'export const registry = new Map()\n',
      [`${AUTH}/persona-auth-manager-base.ts`]: 'export abstract class PersonaAuthManagerBase {}\n',
      [`${AUTH}/refresh.ts`]:
        'export async function settle(page) {\n  await page.waitForTimeout(2_500)\n}\n',
      [`${AUTH}/escrow.ts`]: 'export function bindCaptureEscrowHost(host) {}\n',
    },
  },
}
