// @kernel
/**
 * C-BIND-1 static guard: every oracle evaluator registered in the confirmation kernel binds its evidence through
 * `bindEvidence` (`src/server/kernel/support/evidence-binding.ts`) or is listed in the down-only baseline
 * `scripts/evidence-binding-baseline.json`.
 *
 * The evaluator list is derived, never hand-written: every `evaluate*` export the generated kernel manifest records
 * (export-signature registry + `CONFIRMATION_ENTRY_ROOTS`). Binding is read from the module AST: the module imports
 * `bindEvidence` from the evidence-binding module and calls it. The baseline must equal the unbound set exactly (a
 * migrated or deleted evaluator must be pruned) and may never grow relative to the merge base.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join, posix, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { CONFIRMATION_ENTRY_ROOTS } from '../scripts/gen-kernel-manifest.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BASELINE_REL = 'scripts/evidence-binding-baseline.json'
const BINDING_MODULE = 'src/server/kernel/support/evidence-binding.ts'
const EVALUATOR_EXPORT_RE = /^evaluate[A-Z]\w*$/

interface ManifestEntry {
  readonly file: string
  readonly matchedExports: readonly string[]
}
interface Baseline {
  readonly unbound: readonly string[]
}

const parseBaseline = (text: string): Baseline => {
  const raw = JSON.parse(text) as { unbound?: unknown }
  assert.ok(Array.isArray(raw.unbound), 'baseline.unbound must be an array')
  assert.ok(
    raw.unbound.every(x => typeof x === 'string'),
    'baseline.unbound must hold strings',
  )
  return { unbound: raw.unbound as string[] }
}

function registeredEvaluators(): string[] {
  const manifest = JSON.parse(
    readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8'),
  ) as {
    entries: ManifestEntry[]
  }
  const ids = new Set<string>()
  for (const e of manifest.entries)
    for (const sym of e.matchedExports)
      if (EVALUATOR_EXPORT_RE.test(sym)) ids.add(`${e.file}::${sym}`)
  return [...ids].sort()
}

/** True when the module imports `bindEvidence` from the evidence-binding module and calls the imported binding. */
function callsBindEvidence(file: string): boolean {
  const sf = ts.createSourceFile(
    file,
    readFileSync(join(REPO_ROOT, file), 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  )
  const locals = new Set<string>()
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
    const target = posix.normalize(posix.join(posix.dirname(file), stmt.moduleSpecifier.text))
    const named = stmt.importClause?.namedBindings
    if (
      target !== BINDING_MODULE ||
      !named ||
      !ts.isNamedImports(named) ||
      stmt.importClause?.isTypeOnly
    )
      continue
    for (const el of named.elements)
      if (!el.isTypeOnly && (el.propertyName ?? el.name).text === 'bindEvidence')
        locals.add(el.name.text)
  }
  let called = false
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      locals.has(node.expression.text)
    )
      called = true
    if (!called) ts.forEachChild(node, visit)
  }
  visit(sf)
  return called
}

function baseBaseline(): Baseline | null {
  const git = (...args: string[]) =>
    spawnSync('git', ['-C', REPO_ROOT, ...args], { encoding: 'utf8' })
  if (git('rev-parse', '--is-inside-work-tree').stdout.trim() !== 'true') return null
  const explicit = process.env.KOVO_GATE_BASE_REF?.trim()
  const ref = git('rev-parse', '--verify', '--quiet', `${explicit || 'main'}^{commit}`)
  if (ref.status !== 0) {
    assert.ok(!explicit, `KOVO_GATE_BASE_REF ${explicit} does not resolve to a commit`)
    return null
  }
  const shown = git('show', `${ref.stdout.trim()}:${BASELINE_REL}`)
  return shown.status === 0 ? parseBaseline(shown.stdout) : null
}

describe('kernel evidence-binding coverage ratchet (@kernel)', () => {
  const evaluators = registeredEvaluators()
  const baseline = parseBaseline(readFileSync(join(REPO_ROOT, BASELINE_REL), 'utf8'))
  const binding = evaluators.filter(id => callsBindEvidence(id.split('::')[0]!))

  it('derives every kernel oracle evaluator from the manifest and its entry-root registry', () => {
    assert.ok(evaluators.length >= 10, `manifest yielded only ${evaluators.length} evaluators`)
    for (const root of CONFIRMATION_ENTRY_ROOTS)
      for (const sym of root.symbols.filter(s => EVALUATOR_EXPORT_RE.test(s)))
        assert.ok(
          evaluators.includes(`${root.file}::${sym}`),
          `${root.file}::${sym} missing from manifest`,
        )
    assert.ok(
      binding.includes('src/server/kernel/oracles/anti-abuse-parity.ts::evaluateAntiAbuseParity'),
      'anti_abuse_parity binds its burst/control operation through bindEvidence',
    )
  })

  it('lists exactly the evaluators that do not call bindEvidence (new oracles must bind; migrated ones are pruned)', () => {
    const unbound = evaluators.filter(id => !binding.includes(id))
    const listed = [...baseline.unbound].sort()
    assert.equal(new Set(listed).size, listed.length, 'baseline entries are unique')
    assert.deepEqual(
      unbound.filter(id => !listed.includes(id)),
      [],
      'evaluators that neither call bindEvidence nor are baselined (bind them; never grow the baseline)',
    )
    assert.deepEqual(
      listed.filter(id => !unbound.includes(id)),
      [],
      `stale ${BASELINE_REL} entries (migrated or deleted): prune them`,
    )
  })

  it('never grows the baseline relative to the merge base', () => {
    const base = baseBaseline()
    if (base === null) return
    assert.deepEqual(
      baseline.unbound.filter(id => !base.unbound.includes(id)),
      [],
      `${BASELINE_REL} may only shrink`,
    )
  })
})
