/**
 * Every route that moves main runs scripts/lib/unlanded-upstream-guard.mts (code of an upstream that has not landed
 * never reaches main inside another branch). A route is found by what it cannot do without, never by a list:
 *   - `.githooks/reference-transaction` refuses a main tip without a `refs/notes/merge-gate` PASS note, so a script that
 *     writes that note lands something. merge-batch-landing.mts `fastForward` is the one shared writer; any other writer
 *     must run the guard itself;
 *   - a module that uses the value `fastForward` (a call, or the function handed to another module) lands through it, and
 *     must use `findUnlandedUpstreams`. A module it hands the function to can only get it from there, whatever name it
 *     has inside (merge-batch.mjs passes both to its steps). A type import and a re-export use no value.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const GUARD = 'unlanded-upstream-guard.mts'
const GUARD_FN = 'findUnlandedUpstreams'
const PRIMITIVE = 'scripts/lib/merge-batch-landing.mts'
const LAND_FN = 'fastForward'
const SCRIPT = /\.(?:mjs|mts|js|ts)$/
const DECL = /\.d\.m?ts$/
/** `git notes --ref=refs/notes/merge-gate add` on one command line, comment lines excluded. */
const NOTE_WRITE = /^(?!\s*(?:#|\/\/|\*)).*notes\b.*refs\/notes\/merge-gate\b.*\badd\b/m
const GUARD_RUN = new RegExp(`^(?!\\s*#).*\\bnode\\b.*${GUARD.replaceAll('.', '\\.')}`, 'm')

/** Does `sf` use the value `fastForward`, and does it use the guard outside its import? */
function usesOf(sf: ts.SourceFile): { lands: boolean; guarded: boolean } {
  const out = { lands: false, guarded: false }
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) || ts.isExportDeclaration(n) || ts.isTypeNode(n)) return
    if (ts.isIdentifier(n) && n.text === LAND_FN) out.lands = true
    if (ts.isIdentifier(n) && n.text === GUARD_FN) out.guarded = true
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const GUARDED_TS = `import { fastForward } from './lib/merge-batch-landing.mts'
import { findUnlandedUpstreams } from './lib/unlanded-upstream-guard.mts'
export const land = at => (findUnlandedUpstreams(at).value.length ? null : fastForward(at))
`
/** The step moves main under another name; the module that hands it `fastForward` answers for the guard. */
const HANDED_TS = `import { fastForward } from './lib/merge-batch-landing.mts'
import { findUnlandedUpstreams } from './lib/unlanded-upstream-guard.mts'
import { step } from './lib/step.mts'
export const land = at => step(at, { findUnlandedUpstreams, moveBase: fastForward })
`
const STEP_TS = `import type { fastForward } from './merge-batch-landing.mts'
export const step = (at, d: { moveBase: typeof fastForward }) => d.moveBase(at)
`
const NOTE = 'git notes --ref=refs/notes/merge-gate add -f -m "$note" "$new"\n'
const CLEAN = {
  [PRIMITIVE]: `export const SH = \`\n${NOTE}\`\nexport function fastForward() {}\n`,
  'scripts/land.mjs': GUARDED_TS,
  'scripts/hand.mjs': HANDED_TS,
  'scripts/lib/step.mts': STEP_TS,
  'scripts/land.sh': `node "$DIR/lib/${GUARD}" --repo . || exit 1\n${NOTE}`,
}

export const invariant: RepoInvariant = {
  id: 'landing-routes-check-unlanded-upstreams',
  description: `every scripts/ route that moves main runs scripts/lib/${GUARD} first`,
  check(ctx) {
    const out: string[] = []
    let routes = 0
    for (const rel of ctx.files('scripts')) {
      const code = SCRIPT.test(rel) && !DECL.test(rel)
      if (rel === PRIMITIVE || rel.startsWith('scripts/static-invariants/')) continue
      if (!code && !rel.endsWith('.sh')) continue
      const src = ctx.read(rel)
      const uses =
        code && src.includes(LAND_FN)
          ? usesOf(ctx.sourceFile(rel))
          : { lands: false, guarded: false }
      const stamps = NOTE_WRITE.test(src)
      if (!uses.lands && !stamps) continue
      routes += 1
      if (code ? !uses.guarded : !GUARD_RUN.test(src))
        out.push(`${rel}: lands on main without scripts/lib/${GUARD} (call it before the gate)`)
    }
    if (!NOTE_WRITE.test(ctx.read(PRIMITIVE)))
      out.push(`${PRIMITIVE}: no merge-gate note write found; this rule no longer sees landings`)
    if (!routes) out.push('no landing route found; this rule no longer sees landings')
    return out
  },
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      'scripts/other-land.mjs': GUARDED_TS.replace(/findUnlandedUpstreams\(at\).*null : /, ''),
      'scripts/other-land.sh': `# node lib/${GUARD}\n${NOTE}`,
    },
  },
}
