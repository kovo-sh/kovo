/**
 * `patchSyntaxPlan` is the one extension → syntax-check plan table for patch Gate 1: native parsers for JS/TS/Python/
 * JSON only; every other extension (rare spellings included) is `build_required`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { patchSyntaxPlan } from '../src/server/remediation/patch-syntax-plan.ts'

test('JS / TS / Python / JSON map to their host-local parser plans (case-insensitive)', () => {
  const cases: ReadonlyArray<readonly [string, string]> = [
    ['src/a.js', 'javascript'],
    ['src/a.cjs', 'javascript'],
    ['src/a.mjs', 'javascript'],
    ['SRC/A.JS', 'javascript'],
    ['src/a.ts', 'typescript'],
    ['src/a.d.ts', 'typescript'],
    ['src/a.cts', 'typescript'],
    ['src/a.mts', 'typescript'],
    ['src/a.tsx', 'typescript'],
    ['src/a.jsx', 'typescript'],
    ['app/views.py', 'python'],
    ['app/VIEWS.PY', 'python'],
    ['cfg/settings.json', 'json'],
  ]
  for (const [rel, kind] of cases) assert.equal(patchSyntaxPlan(rel).kind, kind, rel)
})

test('rare and unlisted extensions fail closed to build_required with their extension', () => {
  const cases: ReadonlyArray<readonly [string, string]> = [
    ['src/lib.rs', 'rs'],
    ['src/view.vue', 'vue'],
    ['src/settings.jsonc', 'jsonc'],
    ['src/data.json5', 'json5'],
    ['src/legacy.pyw', 'pyw'],
    ['src/types.pyi', 'pyi'],
    ['src/old.es6', 'es6'],
    ['Gemfile', ''],
    ['.json', ''],
    ['src/a.ts.orig', 'orig'],
  ]
  for (const [rel, extension] of cases)
    assert.deepEqual(patchSyntaxPlan(rel), { kind: 'build_required', extension }, rel)
})
