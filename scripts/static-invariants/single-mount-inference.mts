/**
 * SINGLE-MOUNT-INFERENCE: where an app is mounted is inferred in one module of the coding swarm,
 * `mounted-source-spelling.ts` (`observedMountsOf`). Four readers once carried a version each, and the lists they fed
 * disagreed on which source route a mounted request had already reached. Under `src/server/engine/coding-swarm/`:
 *
 *   1. `second-inference`: no other module splits a path at a moving cut into a prefix and the rest
 *      (`x.slice(0, cut).join()` beside `x.slice(cut).join()` in one loop), which is how a mount is read off two routes;
 *   2. `numeric-mount`: no other module reads the numeric mount of the live paths (`observedNumericMountOf`);
 *   3. `one-inference`: the owner exports `observedMountsOf` and holds exactly one such split.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SWARM = 'src/server/engine/coding-swarm'
const OWNER = `${SWARM}/mounted-source-spelling.ts`
const ENTRY = 'observedMountsOf'
const NUMERIC = 'observedNumericMountOf'

const isLoop = (n: ts.Node): boolean =>
  ts.isForStatement(n) || ts.isForOfStatement(n) || ts.isWhileStatement(n) || ts.isDoStatement(n)

interface Cut {
  /** The sliced list and the name it is cut at. */
  readonly at: string
  readonly side: 'prefix' | 'rest'
}

/** `x.slice(0, cut).join(…)` or `x.slice(cut).join(…)`, `cut` a plain name: a list of segments, never a text. */
function cutOf(n: ts.Node, sf: ts.SourceFile): Cut | null {
  if (!ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression)) return null
  if (n.expression.name.text !== 'slice') return null
  if (!ts.isPropertyAccessExpression(n.parent) || n.parent.name.text !== 'join') return null
  const [first, second, ...more] = n.arguments
  if (first === undefined || more.length > 0) return null
  const list = n.expression.expression.getText(sf)
  if (second === undefined)
    return ts.isIdentifier(first) ? { at: `${list}@${first.text}`, side: 'rest' } : null
  return first.getText(sf) === '0' && ts.isIdentifier(second)
    ? { at: `${list}@${second.text}`, side: 'prefix' }
    : null
}

/** The line of each innermost loop that splits one list into its prefix and its rest. */
function splitLoopsOf(sf: ts.SourceFile): number[] {
  const lines: number[] = []
  const visit = (n: ts.Node, cuts: Cut[]): void => {
    const own = isLoop(n) ? [] : cuts
    const cut = cutOf(n, sf)
    if (cut !== null) own.push(cut)
    n.forEachChild(child => visit(child, own))
    if (own === cuts) return
    const rests = new Set(own.filter(c => c.side === 'rest').map(c => c.at))
    if (own.some(c => c.side === 'prefix' && rests.has(c.at)))
      lines.push(sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1)
  }
  visit(sf, [])
  return lines
}

const exportsEntry = (sf: ts.SourceFile): boolean =>
  sf.statements.some(
    s =>
      ts.isFunctionDeclaration(s) &&
      s.name?.text === ENTRY &&
      s.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) === true,
  )

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files(SWARM)) {
    if (rel === OWNER || !rel.endsWith('.ts')) continue
    const text = ctx.read(rel)
    if (text.includes(NUMERIC))
      out.push(`${rel}: numeric-mount: read the mounts from ${ENTRY} (${OWNER}), not ${NUMERIC}`)
    if (!text.includes('.slice(0,')) continue
    for (const line of splitLoopsOf(ctx.sourceFile(rel)))
      out.push(`${rel}:${line} second-inference: read the mounts from ${ENTRY} (${OWNER})`)
  }
  const owner = ctx.sourceFile(OWNER)
  const splits = splitLoopsOf(owner).length
  if (!exportsEntry(owner)) out.push(`${OWNER}: one-inference: must export ${ENTRY}`)
  if (splits !== 1)
    out.push(`${OWNER}: one-inference: infers mounts in ${splits} loops (exactly one)`)
  return out
}

const splitLoop = (name: string): string =>
  `export function ${name}(segments: string[]) {
  const shown: string[][] = []
  for (let cut = 1; cut < segments.length; cut += 1)
    shown.push([segments.slice(0, cut).join('/'), segments.slice(cut).join('/')])
  return shown
}
`

export const invariant: RepoInvariant = {
  id: 'single-mount-inference',
  description:
    'the coding swarm infers where an app is mounted in mounted-source-spelling.ts alone',
  check,
  fixtures: {
    clean: {
      [OWNER]: splitLoop(ENTRY),
      [`${SWARM}/reader.ts`]: `import { ${ENTRY} } from './mounted-source-spelling.ts'
export function leavesOf(names: string[]) {
  const out: string[] = []
  for (const name of names) {
    const cut = name.lastIndexOf('.')
    out.push(name.slice(0, cut), name.slice(cut))
  }
  return out
}
export const read = (path: string) => ${ENTRY}(path.split('/'))
`,
    },
    violating: {
      [OWNER]: splitLoop(ENTRY) + splitLoop('handlerMountsOf'),
      [`${SWARM}/reader.ts`]: splitLoop('mountsOfReader'),
      [`${SWARM}/numeric.ts`]: `import { ${NUMERIC} } from '../../core/url/mount-prefix.ts'\n`,
    },
  },
}
