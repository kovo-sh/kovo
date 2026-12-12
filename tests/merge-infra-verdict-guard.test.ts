/**
 * Static guard (failure class: merge infra reads a fault as a final verdict). In the merge-infra modules
 * (scripts/merge-batch.mjs, scripts/lib/merge-batch-*.mts, scripts/lib/merge-train-*.m*,
 * scripts/lib/kovo-dispatch-repair-claim.mts) every point that observes how a child process / owner ended —
 *   - a `.on|.once('close' | 'exit', …)` handler,
 *   - a `.signal` / non-`process` `.exitCode` read, or an `'ETIMEDOUT'` comparison,
 *   - a `claimReleased` owner-probe implementation —
 * must sit in a top-level declaration that uses scripts/lib/merge-infra-verdict.mts, so a crash / spawn failure /
 * timeout / missing result can only become `inconclusive`, never a terminal status. Pre-existing sites with their
 * own fault union are listed in REVIEWED with the reason; a stale entry fails too (prune on fix).
 * Parser-only (`ts.createSourceFile`), < 1 s.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PRIMITIVE = 'merge-infra-verdict.mts'
const SCOPE_RE = /^(merge-batch-.+\.mts|merge-train-.+\.m[jt]s|kovo-dispatch-repair-claim\.mts)$/

/** `file::top-level declaration` -> why its exit observation is not a fault-to-terminal mapping. */
const REVIEWED: Readonly<Record<string, string>> = {
  'scripts/merge-batch.mjs::runLogged':
    'gate runner rc; a killed / unparseable gate is settled by settleFail + main-red classify (follow-up: childVerdict)',
  'scripts/lib/merge-batch-landing.mts::runLandingChecks':
    "own lane|infra union: conclusive only on an `OK` / `FAILED` verdict line, every other exit is fault='infra'",
  'scripts/lib/merge-batch-publish.mts::hookAbort':
    'push / fetch hook abort -> PushOutcome failed (retryable landing failure, never a branch verdict)',
  'scripts/lib/merge-train-kernel-review.mts::runChild':
    'operator-approved fail-closed checker wall clock; land() routes review failures through blameVerdict',
  'scripts/lib/merge-train-manifest-conflict.mts::runTool': 'diagnostic message text only',
}

function scopeFiles(): string[] {
  const lib = readdirSync(join(ROOT, 'scripts', 'lib'))
    .filter(f => SCOPE_RE.test(f) && !f.endsWith('.d.mts'))
    .map(f => `scripts/lib/${f}`)
  return ['scripts/merge-batch.mjs', ...lib].sort()
}

function topName(st: ts.Statement): string {
  if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) && st.name) return st.name.text
  if (ts.isVariableStatement(st))
    return st.declarationList.declarations.map(d => d.name.getText()).join(',')
  return `<statement@${st.pos}>`
}

/** Exit-observation points of one node (empty when none). */
function observation(n: ts.Node): string {
  if (
    ts.isCallExpression(n) &&
    ts.isPropertyAccessExpression(n.expression) &&
    (n.expression.name.text === 'on' || n.expression.name.text === 'once')
  ) {
    const ev = n.arguments[0]
    if (ev && ts.isStringLiteral(ev) && (ev.text === 'close' || ev.text === 'exit'))
      return `.${n.expression.name.text}('${ev.text}')`
  }
  if (ts.isStringLiteral(n) && n.text === 'ETIMEDOUT') return "'ETIMEDOUT'"
  if (ts.isPropertyAccessExpression(n) && n.name.text === 'signal') return '.signal'
  if (
    ts.isPropertyAccessExpression(n) &&
    n.name.text === 'exitCode' &&
    n.expression.getText() !== 'process'
  )
    return '.exitCode'
  if (
    (ts.isPropertyAssignment(n) || ts.isMethodDeclaration(n)) &&
    n.name.getText() === 'claimReleased'
  )
    return 'claimReleased'
  return ''
}

/** Identifiers imported from the primitive by this file. */
function primitiveImports(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>()
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
    if (!st.moduleSpecifier.text.endsWith(`/${PRIMITIVE}`)) continue
    const b = st.importClause?.namedBindings
    if (b && ts.isNamedImports(b)) for (const e of b.elements) names.add(e.name.text)
  }
  return names
}

function usesAny(node: ts.Node, names: ReadonlySet<string>): boolean {
  let hit = false
  const walk = (n: ts.Node): void => {
    if (hit) return
    if (ts.isIdentifier(n) && names.has(n.text) && !ts.isImportSpecifier(n.parent)) hit = true
    else ts.forEachChild(n, walk)
  }
  walk(node)
  return hit
}

/** `file::top` -> observation kinds, for every top-level declaration NOT using the primitive. */
function unrouted(): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const rel of scopeFiles()) {
    const text = readFileSync(join(ROOT, rel), 'utf8')
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
    const imported = primitiveImports(sf)
    for (const st of sf.statements) {
      const seen: string[] = []
      const walk = (n: ts.Node): void => {
        const o = observation(n)
        if (o) seen.push(o)
        ts.forEachChild(n, walk)
      }
      walk(st)
      if (seen.length && !usesAny(st, imported)) out.set(`${rel}::${topName(st)}`, seen)
    }
  }
  return out
}

test('merge-infra exit observations route through merge-infra-verdict (or are reviewed)', () => {
  const found = unrouted()
  const fresh = [...found]
    .filter(([k]) => !(k in REVIEWED))
    .map(([k, v]) => `${k} (${v.join(', ')})`)
  assert.deepEqual(
    fresh,
    [],
    'map child exits / owner probes with scripts/lib/merge-infra-verdict.mts (childVerdict, foldInfraVerdict, …): ' +
      'a crash, spawn failure, timeout or missing result must be inconclusive, never a terminal status',
  )
  const stale = Object.keys(REVIEWED).filter(k => !found.has(k))
  assert.deepEqual(
    stale,
    [],
    'prune REVIEWED entries that now route through the primitive or no longer exist',
  )
})

test('the three fixed sites stay routed through the primitive', () => {
  const found = unrouted()
  for (const site of [
    'scripts/lib/merge-batch-main-red.mts::rerunTestsOnBase',
    'scripts/lib/merge-batch-remote-rerun.mts::makeRemoteRerunOnBase',
    'scripts/lib/kovo-dispatch-repair-claim.mts::awaitRepairOwnedLanding',
  ])
    assert.equal(found.has(site), false, site)
  assert.ok(scopeFiles().includes('scripts/lib/kovo-dispatch-repair-claim.mts'))
})

test('detector self-check: an unrouted close handler in scope shape is flagged', () => {
  const src = `export function run(child) { child.on('close', code => done(code ?? 1)) }`
  const sf = ts.createSourceFile('x.mts', src, ts.ScriptTarget.Latest, true)
  const kinds: string[] = []
  const walk = (n: ts.Node): void => {
    const o = observation(n)
    if (o) kinds.push(o)
    ts.forEachChild(n, walk)
  }
  walk(sf)
  assert.deepEqual(kinds, [".on('close')"])
  assert.equal(usesAny(sf.statements[0]!, primitiveImports(sf)), false)
})
