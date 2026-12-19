/**
 * Cross-consumer contract for the patch Gate-1 syntax plan: the static AST check, the offline syntax run, and the
 * unparsed (build-required) partition in `verifyPatchApplicability` all agree with `patchSyntaxPlan` for one path.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { patchSyntaxPlan } from '../src/server/remediation/patch-syntax-plan.ts'
import {
  verifyPatchApplicability,
  verifyStaticAstPostPatch,
} from '../src/server/remediation/patch-workflow-validate.ts'

function tempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-path-contract-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function oneLineDiff(file: string, before: string, after: string): string {
  return [`--- a/${file}`, `+++ b/${file}`, '@@ -1,1 +1,1 @@', `-${before}`, `+${after}`, ''].join(
    '\n',
  )
}

async function gate1(
  t: { after: (fn: () => void) => void },
  file: string,
  before: string,
  after: string,
) {
  const repoRoot = tempDir(t, 'repo')
  mkdirSync(dirname(join(repoRoot, file)), { recursive: true })
  writeFileSync(join(repoRoot, file), `${before}\n`)
  return verifyPatchApplicability({
    registryPolicy: 'offline_only',
    repoRoot,
    repo: 'svc',
    diff: oneLineDiff(file, before, after),
    fixBefore: before,
    fixAfter: after,
    codeLocations: [{ repo: 'svc', file, startLine: 1, endLine: 1 }],
  })
}

test('valid sources: parsed plans pass Gate 1, build_required plans are refused as unverified', async t => {
  const cases: ReadonlyArray<readonly [string, string, string]> = [
    ['src/a.mjs', 'export const x = 1', 'export const x = 2'],
    ['src/A.TSX', 'export const x = <b />', 'export const x = <i />'],
    ['cfg/a.json', '{"a": 1}', '{"a": 2}'],
    ['cfg/a.jsonc', '{"a": 1}', '{"a": 2}'],
    ['src/a.es6', 'export const x = 1', 'export const x = 2'],
  ]
  for (const [file, before, after] of cases) {
    const plan = patchSyntaxPlan(file)
    const res = await gate1(t, file, before, after)
    assert.equal(res.applicable, true, file)
    if (plan.kind === 'build_required') {
      assert.equal(res.syntaxCheck.kind, 'toolchain_unavailable', file)
      const reason = res.syntaxCheck.kind === 'toolchain_unavailable' ? res.syntaxCheck.reason : ''
      assert.ok(reason.includes(`${plan.extension}:${file}`), `${file}: ${reason}`)
    } else assert.equal(res.syntaxCheck.kind, 'passed', `${file}: ${res.error ?? ''}`)
  }
})

test('broken sources: the static AST check fires exactly for native-parser plans', t => {
  const dir = tempDir(t, 'ast')
  const broken = ['bad.CJS', 'bad.mts', 'bad.json', 'bad.jsonc', 'bad.es6']
  for (const rel of broken) writeFileSync(join(dir, rel), '{"a": (')
  const out = verifyStaticAstPostPatch(dir, broken)
  const flagged = out.issues.map(i => i.split(':')[0])
  const expected = broken.filter(rel => {
    const kind = patchSyntaxPlan(rel).kind
    return kind === 'javascript' || kind === 'typescript' || kind === 'json'
  })
  assert.deepEqual(flagged, expected)
})
