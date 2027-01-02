/**
 * The CLI runs Compose with a lab's env files only through `labCompose` (`lab-repo-config.mjs`). Compose quotes what it does not
 * understand in `.kovo/.env`, and so a part of a secret: `labCompose` checks the files before every call and hides the values in
 * what comes back. A caller with the engine's own `compose` gets the raw text.
 *
 * Read from `packages/cli/src`: a call of `<engine>.compose`, a reference to it, `compose` taken out of an object, `runCompose` in
 * a lab module, and `docker(['compose', ...])`. A path such as `stackPaths(home).compose` is none of them.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOT = 'packages/cli/src'
const SOURCE = /\.m?[jt]s$/
const MENTIONS = /\b(?:compose|runCompose)\b/
/** `labCompose` itself, and the engine: what it is made of, and the calls that read no env file: the ordered stop,
 * which gives no text, and the start of a container that Kovo describes itself. */
const OWNERS = new Set([`${ROOT}/lab-repo-config.mjs`, `${ROOT}/lab-engine.mjs`])
/** Hands the engine's `compose` on, to see whether it was asked at all; it calls nothing itself. */
const WRAPPER = `${ROOT}/lab-boot-diagnostics.mjs`
/** `compose` of the stack, which has no lab's files. */
const STACK_PORT = `${ROOT}/stack-guard.mjs`
const LAB_MODULE = /\/lab-[^/]+$/

const isComposeText = (node: ts.Node | undefined): boolean =>
  node !== undefined && ts.isStringLiteralLike(node) && node.text === 'compose'

/** The object of `<object>.compose` or `<object>['compose']`, else null. */
function composeOwner(node: ts.Node): ts.Expression | null {
  if (ts.isPropertyAccessExpression(node) && node.name.text === 'compose') return node.expression
  if (ts.isElementAccessExpression(node) && isComposeText(node.argumentExpression))
    return node.expression
  return null
}

function goesAround(rel: string, node: ts.Node, sf: ts.SourceFile): boolean {
  const owner = composeOwner(node)
  if (owner !== null) {
    if (ts.isCallExpression(node.parent) && node.parent.expression === node) return true
    return rel !== WRAPPER && /engine/i.test(owner.getText(sf))
  }
  if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent))
    return rel !== STACK_PORT && (node.propertyName ?? node.name).getText(sf) === 'compose'
  if (ts.isIdentifier(node)) return node.text === 'runCompose' && LAB_MODULE.test(rel)
  if (!ts.isCallExpression(node) || !/(?:^|\.)docker$/.test(node.expression.getText(sf)))
    return false
  const [args] = node.arguments
  return args !== undefined && ts.isArrayLiteralExpression(args) && isComposeText(args.elements[0])
}

export const invariant: RepoInvariant = {
  id: 'cli-lab-compose-one-path',
  description:
    'packages/cli runs Compose on a lab only through labCompose (lab-repo-config.mjs), which keeps secrets out of its errors',
  check(ctx) {
    const out: string[] = []
    for (const rel of ctx.files(ROOT)) {
      if (!SOURCE.test(rel) || OWNERS.has(rel) || !MENTIONS.test(ctx.read(rel))) continue
      const sf = ctx.sourceFile(rel)
      const visit = (node: ts.Node): void => {
        if (goesAround(rel, node, sf)) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          out.push(
            `${rel}:${line}: Compose quotes a broken line of .kovo/.env, and so a part of a secret; run it on a lab through ` +
              'labCompose (lab-repo-config.mjs), or stopInOrder (lab-engine.mjs) to stop one',
          )
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    violating: {
      [`${ROOT}/lab-call.mjs`]:
        "export const read = (engine, args) => engine.compose([...args, 'config'])\n",
      [`${ROOT}/lab-other-name.mjs`]: "export const read = port => port['compose'](['config'])\n",
      [`${ROOT}/lab-taken-out.mjs`]: "export const read = ({ compose: run }) => run(['config'])\n",
      [`${ROOT}/lab-handed-on.mjs`]: 'export const read = engine => readWith(engine.compose)\n',
      [`${ROOT}/lab-below.mjs`]:
        "export const read = (ctx, config) => runCompose(ctx, config, ['config'])\n",
      [`${ROOT}/lab-docker.mjs`]:
        "export const read = engine => engine.docker(['compose', 'config'])\n",
    },
    clean: {
      [`${ROOT}/lab-repo-config.mjs`]:
        'export const labCompose = (engine, lab) => args => engine.compose([...lab.args, ...args])\n',
      [`${ROOT}/lab-reader.mjs`]:
        "// Not engine.compose(args).\nexport const read = (engine, lab) => labCompose(engine, lab)(['config'])\n",
      [`${ROOT}/stack-paths.mjs`]:
        'export const has = home => existsSync(stackPaths(home).compose)\n',
      [WRAPPER]:
        'export const watch = (engine, seen) => ({ ...engine, compose: seen(engine.compose) })\n',
      [STACK_PORT]: "export const services = ({ compose }) => compose(['config', '--services'])\n",
    },
  },
}
