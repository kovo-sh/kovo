// Static guard: every kovo-dispatch landing primitive (merge-train enqueue/remerge, --target-branch fast-merge,
// auto-repair remerge incl. merge-batch.mjs, merge-stream.sh, blocked-red-main re-merge) is reached ONLY from
// inside the `land` callback of the one pre-landing lease gate, `landWithLeaseGate`. A new landing path that
// skips the gate fails here.

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE = 'landWithLeaseGate'
const GATE_LAND_ARG = 4 // landWithLeaseGate(row, planJob, plan, gate, land)
/** Functions that land a branch (move main or the integration target). */
const LANDING_FUNCTIONS = new Set([
  'fastMergeOntoTarget',
  'runRepairMerge',
  'runMergeStream',
  'runMergeStreamOffLoop',
  'waitRedMainThenRemerge',
])
/** Merge-train methods that land a ticket. */
const TRAIN_METHODS = new Set(['enqueue', 'remerge', 'resume'])
/**
 * Reviewed exemptions (enclosing function or assignment target):
 * - promoteTargetToMain: lands the --target-branch integration ref, never a DAG node branch; every node
 *   reached that ref through the gated fast-merge.
 * - host.remerge: the red-main lander handed to runDagDispatch; it only runs via waitRedMainThenRemerge,
 *   which this guard pins inside the gate.
 */
const EXEMPT = new Set(['promoteTargetToMain', 'host.remerge'])

function dispatchFiles() {
  const lib = readdirSync(join(REPO_ROOT, 'scripts/lib'))
    .filter(f => /^kovo-dispatch-.*\.m[jt]s$/.test(f))
    .map(f => `scripts/lib/${f}`)
  return ['scripts/kovo-dispatch.mjs', ...lib]
}

function landingName(node: ts.Node): string | null {
  if (ts.isIdentifier(node) && LANDING_FUNCTIONS.has(node.text)) return node.text
  if (ts.isPropertyAccessExpression(node) && TRAIN_METHODS.has(node.name.text)) {
    const owner = node.expression
    const ownerName = ts.isIdentifier(owner)
      ? owner.text
      : ts.isPropertyAccessExpression(owner)
        ? owner.name.text
        : ''
    if (ownerName === 'mergeTrain') return `mergeTrain.${node.name.text}`
  }
  return null
}

/** Declaration-name positions (imports, exports, the primitive's own definition) are not uses. */
function isDeclarationName(node: ts.Node): boolean {
  const p = node.parent
  return (
    ts.isImportSpecifier(p) ||
    ts.isExportSpecifier(p) ||
    ts.isImportClause(p) ||
    (ts.isFunctionDeclaration(p) && p.name === node)
  )
}

/** Why `node` is allowed: inside a gate `land` callback, a primitive's own body, or a reviewed exemption. */
function allowance(node: ts.Node): string | null {
  for (let cur: ts.Node = node; cur.parent; cur = cur.parent) {
    const p = cur.parent
    if (
      ts.isCallExpression(p) &&
      ts.isIdentifier(p.expression) &&
      p.expression.text === GATE &&
      p.arguments[GATE_LAND_ARG] === cur
    )
      return 'gated'
    if (ts.isFunctionDeclaration(p) && p.name) {
      if (LANDING_FUNCTIONS.has(p.name.text)) return 'primitive-body'
      if (EXEMPT.has(p.name.text)) return `exempt:${p.name.text}`
    }
    if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      if (EXEMPT.has(p.left.getText())) return `exempt:${p.left.getText()}`
    }
  }
  return null
}

/** Every landing-primitive use in `text`: `{ name, line, allowed }`. */
function scanLandingUses(file: string, text: string) {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const uses: Array<{ file: string; name: string; line: number; allowed: string | null }> = []
  const visit = (node: ts.Node) => {
    const name = landingName(node)
    const counted =
      name &&
      !isDeclarationName(node) &&
      !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)
    if (counted) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      uses.push({ file, name, line, allowed: allowance(node) })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return uses
}

const allUses = () =>
  dispatchFiles().flatMap(f => scanLandingUses(f, readFileSync(join(REPO_ROOT, f), 'utf8')))

describe('kovo-dispatch landing paths all pass landWithLeaseGate', () => {
  it('no landing primitive is reached outside the lease gate', () => {
    const ungated = allUses().filter(u => !u.allowed)
    assert.deepEqual(
      ungated.map(u => `${u.file}:${u.line} ${u.name}`),
      [],
      `route these landings through ${GATE}(row, planJob, plan, gate, land)`,
    )
  })

  it('the known landing paths are found inside the gate (the guard is not vacuous)', () => {
    const gated = allUses().filter(u => u.allowed === 'gated')
    const at = (file: string, name: string) => gated.some(u => u.file === file && u.name === name)
    assert.ok(
      at('scripts/lib/kovo-dispatch-execute.mts', 'mergeTrain.enqueue'),
      'merge-train settle',
    )
    assert.ok(
      at('scripts/lib/kovo-dispatch-target-landing.mts', 'fastMergeOntoTarget'),
      '--target-branch fast-merge',
    )
    assert.ok(
      at('scripts/lib/kovo-dispatch-dag-repair.mts', 'runRepairMerge'),
      'auto-repair remerge',
    )
    assert.ok(
      at('scripts/lib/kovo-dispatch-dag-repair.mts', 'mergeTrain.remerge'),
      'tip-keyed train re-merge',
    )
    assert.ok(
      at('scripts/lib/kovo-dispatch-dag.mjs', 'waitRedMainThenRemerge'),
      'red-main re-merge',
    )
    const exempt = new Set(allUses().map(u => u.allowed))
    for (const e of EXEMPT)
      assert.ok(exempt.has(`exempt:${e}`), `exemption ${e} still matches a site`)
  })

  it('flags an ungated landing and accepts the gated twin', () => {
    const ungated = scanLandingUses(
      'x.mjs',
      'async function settle(row, deps) { return deps.mergeTrain.enqueue(row.branch) }',
    )
    assert.deepEqual(
      ungated.map(u => [u.name, u.allowed]),
      [['mergeTrain.enqueue', null]],
    )
    const viaValue = scanLandingUses('x.mjs', 'const deps = { remerge: runMergeStream }')
    assert.deepEqual(
      viaValue.map(u => u.allowed),
      [null],
      'passing a lander as a value is a use',
    )
    const gated = scanLandingUses(
      'x.mjs',
      'const r = landWithLeaseGate(row, j, plan, gate, () => runRepairMerge(row.branch, {}))',
    )
    assert.deepEqual(
      gated.map(u => u.allowed),
      ['gated'],
    )
    const wrongArg = scanLandingUses(
      'x.mjs',
      'const r = landWithLeaseGate(row, j, plan, { say: () => runMergeStream(b) }, () => null)',
    )
    assert.deepEqual(
      wrongArg.map(u => u.allowed),
      [null],
      'only the land callback is gated',
    )
  })
})
