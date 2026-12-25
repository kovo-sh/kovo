/**
 * One browser witness, one page opener. Every host reader of a page shares the one CDP session `browser-witness-cdp.ts`
 * holds (a second session splits its event order), and every page of a round opens through `prove-round-browser.ts`,
 * which gives it the round's one universe: a page opened beside it could read the live target while the round's HTTP
 * hops run on a fork. The modules both replaced stay deleted.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const BROWSER = 'src/server/boundary/browser'
const PROVE = 'src/server/verify/coding-prove'

/** Method name -> the one module that may call it (or take it off its object). */
const OWNERS: ReadonlyMap<string, string> = new Map([
  ['newCDPSession', `${BROWSER}/browser-witness-cdp.ts`],
  ['forRound', `${PROVE}/prove-round-browser.ts`],
])
const RETIRED: ReadonlySet<string> = new Set([
  `${BROWSER}/cross-site-wire-recorder.ts`,
  `${PROVE}/prove-fork-cross-site.ts`,
])

/** A port type or a port literal naming the member is no use of it. */
const declaresMember = ({ parent }: ts.Node): boolean =>
  ts.isPropertySignature(parent) || ts.isMethodSignature(parent) || ts.isPropertyAssignment(parent)

const WITNESS = 'export const attach = (context, page) => context.newCDPSession(page)\n'
const OPENER = 'export const open = (binding, admit) => binding.forRound(admit)\n'

export const invariant: RepoInvariant = {
  id: 'single-browser-witness',
  description: 'one CDP session per page and one opener for every page of a round',
  check(ctx) {
    const out: string[] = []
    for (const file of [...ctx.files(BROWSER), ...ctx.files(PROVE)]) {
      if (RETIRED.has(file)) out.push(`${file}: retired module; its callers use what replaced it`)
      if (!file.endsWith('.ts')) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        const owner = ts.isIdentifier(node) ? OWNERS.get(node.text) : undefined
        if (owner !== undefined && owner !== file && !declaresMember(node)) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          out.push(`${file}:${line}: \`${node.getText(sf)}\` belongs to ${owner} alone`)
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: {
      [`${BROWSER}/browser-witness-cdp.ts`]: WITNESS,
      [`${PROVE}/prove-round-browser.ts`]: OPENER,
    },
    violating: {
      [`${PROVE}/prove-round-browser.ts`]: OPENER,
      [`${PROVE}/planted.ts`]: OPENER,
      [`${BROWSER}/planted.ts`]: WITNESS,
    },
  },
}
