/**
 * A lab container inspect names its object type (`src/server/runtime/lab/**`): a bare `inspect <id>` resolves ANY object,
 * so an engine that finds no such container falls through to an image lookup (Podman's Docker-compatible API answers a
 * 64-hex container id with `invalid repository`) and hides the `no such container` answer the caller decides on.
 *
 * Every array literal holding an `'inspect'` verb must follow it with `'--type', 'container'`, unless the literal
 * element right before the verb already names the object kind (`network inspect`, `volume inspect`, `image inspect`,
 * `container inspect`).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const DIR = 'src/server/runtime/lab'
/** The argv grammar itself: its rows map a verb to its grammar and launch nothing. */
const GRAMMAR = `${DIR}/sandbox-rule.ts`
const TYPED_GROUPS: ReadonlySet<string | null> = new Set([
  'network',
  'volume',
  'image',
  'container',
])

function isBareInspect(array: ts.ArrayLiteralExpression): boolean {
  const words = array.elements.map(e => (ts.isStringLiteralLike(e) ? e.text : null))
  const verb = words.indexOf('inspect')
  if (verb < 0 || (verb > 0 && TYPED_GROUPS.has(words[verb - 1] ?? null))) return false
  return !words.some((w, at) => at > verb && w === '--type' && words[at + 1] === 'container')
}

export const invariant: RepoInvariant = {
  id: 'no-bare-container-inspect',
  description: "lab container inspect argvs pass '--type', 'container'",
  check(ctx) {
    const out: string[] = []
    for (const file of ctx.files(DIR)) {
      if (!file.endsWith('.ts') || file === GRAMMAR || !ctx.read(file).includes('inspect')) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        if (ts.isArrayLiteralExpression(node) && isBareInspect(node))
          out.push(
            `${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}: bare container inspect; ` +
              "pass '--type', 'container' (an untyped id falls through to an image lookup)",
          )
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: {
      [`${DIR}/typed.ts`]: [
        "export const one = (id: string) => ['inspect', '--type', 'container', '--format', '{{json .}}', id]",
        "export const many = (ids: string[]) => ['inspect', '--format', '{{.Id}}', '--type', 'container', ...ids]",
        "export const net = (n: string) => ['network', 'inspect', '--format', '{{json .Containers}}', n]",
        "export const vol = (v: string) => ['volume', 'inspect', '--', v]",
        "export const img = (dir: string, i: string) => ['--config', dir, 'image', 'inspect', i]",
        '',
      ].join('\n'),
    },
    violating: {
      [`${DIR}/bare.ts`]:
        "export const one = (id: string) => ['inspect', '--format', '{{json .}}', id]\n",
    },
  },
}
