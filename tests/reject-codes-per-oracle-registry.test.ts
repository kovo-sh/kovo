/**
 * Rung-1 (<5s, $0) guard for the per-oracle reject-code registries (`src/server/verify/leads/reject-codes/`): every
 * module is registered, every code is registered exactly once across all tables of all registries (load fails closed on
 * a duplicate), the merged lattice tables classify every registered code to its registry class, and the central
 * `reject-lattice.ts` / `refuted-reject-codes.ts` stay thin aggregators (no inline code tables to collide on).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

import {
  assertRejectCodeRegistriesDisjoint,
  mergeRejectCodeTable,
  ORACLE_REJECT_CODE_REGISTRIES,
} from '../src/server/verify/leads/reject-codes/registry.ts'
import type { OracleRejectCodes } from '../src/server/verify/leads/reject-codes/types.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { REFUTED_KERNEL_REJECT_CODES } from '../src/server/verify/leads/refuted-reject-codes.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const LEADS = join(ROOT, 'src/server/verify/leads')
const REGISTRY_DIR = join(LEADS, 'reject-codes')
const INFRA_MODULES = new Set(['registry.ts', 'types.ts'])
const CODE_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/

const registry = (
  id: string,
  tables: Partial<Omit<OracleRejectCodes, 'registry'>>,
): OracleRejectCodes => ({
  registry: id,
  kernel: tables.kernel ?? {},
  host: tables.host ?? {},
  refuted: tables.refuted ?? {},
})

test('every reject-codes module is registered once under its file stem', () => {
  const stems = readdirSync(REGISTRY_DIR)
    .filter(f => f.endsWith('.ts') && !INFRA_MODULES.has(f))
    .map(f => f.slice(0, -'.ts'.length))
    .sort()
  const ids = ORACLE_REJECT_CODE_REGISTRIES.map(r => r.registry)
  assert.deepEqual([...ids].sort(), stems)
  assert.deepEqual(ids, [...ids].sort(), 'registries merge in fixed sorted id order')
  assert.ok(Object.isFrozen(ORACLE_REJECT_CODE_REGISTRIES))
})

test('registries are disjoint, codes are snake_case, and no class value is refuted', () => {
  assert.doesNotThrow(() => assertRejectCodeRegistriesDisjoint(ORACLE_REJECT_CODE_REGISTRIES))
  for (const r of ORACLE_REJECT_CODE_REGISTRIES) {
    for (const table of ['kernel', 'host', 'refuted'] as const) {
      for (const [code, value] of Object.entries(r[table])) {
        assert.ok(CODE_RE.test(code), `${r.registry}.${table}: ${code}`)
        if (table === 'refuted')
          assert.ok(
            ['target_safe', 'actor_entitled', 'attempt_defect'].includes(value),
            `${r.registry}.refuted: ${code}`,
          )
        else assert.notEqual(value, 'refuted', `${r.registry}.${table}: ${code} belongs in refuted`)
      }
    }
  }
})

test('a code or registry id registered twice fails closed', () => {
  const cases: readonly (readonly OracleRejectCodes[])[] = [
    [
      registry('a', { kernel: { dup_code: 'script_defect' } }),
      registry('b', { kernel: { dup_code: 'glue' } }),
    ],
    [
      registry('a', { kernel: { dup_code: 'script_defect' } }),
      registry('b', { refuted: { dup_code: 'attempt_defect' } }),
    ],
    [registry('a', { host: { dup_code: 'glue' }, refuted: { dup_code: 'attempt_defect' } })],
    [registry('a', { kernel: { x_code: 'glue' } }), registry('a', { kernel: { y_code: 'glue' } })],
  ]
  for (const regs of cases)
    assert.throws(() => assertRejectCodeRegistriesDisjoint(regs), /reject-code registries overlap/)
})

test('merged tables are frozen, lossless, and classify every registered code to its registry class', () => {
  for (const table of ['kernel', 'host', 'refuted'] as const) {
    const merged = mergeRejectCodeTable(table)
    assert.ok(Object.isFrozen(merged), table)
    const total = ORACLE_REJECT_CODE_REGISTRIES.reduce(
      (n, r) => n + Object.keys(r[table]).length,
      0,
    )
    assert.equal(Object.keys(merged).length, total, `${table} merge dropped codes`)
  }
  assert.deepEqual(REFUTED_KERNEL_REJECT_CODES, mergeRejectCodeTable('refuted'))
  assert.ok(Object.keys(REFUTED_KERNEL_REJECT_CODES).length > 400)
  for (const r of ORACLE_REJECT_CODE_REGISTRIES) {
    for (const [code, cls] of [...Object.entries(r.kernel), ...Object.entries(r.host)]) {
      assert.ok(isClassifiedRejectCode(code), code)
      const folded = cls === 'script_defect' || cls === 'provenance_taint' ? 'integrity' : cls
      assert.equal(classifyKernelRejectCode(code), folded, `${r.registry}: ${code}`)
      assert.equal(isKernelRefutation(code), false, code)
    }
    for (const code of Object.keys(r.refuted)) {
      assert.equal(classifyKernelRejectCode(code), 'refuted', `${r.registry}: ${code}`)
      assert.equal(isKernelRefutation(code), true, code)
    }
  }
})

/** Classification-logic literals that legitimately stay central (misuse kinds, protocol-state prefix ids). */
const CENTRAL_LOGIC_TABLES = new Set([
  'PROVE_SANDBOX_MISUSE_KIND',
  'MISUSE_KIND_CLASS',
  'PREFIXED_ORACLE_IDS',
])

test('reject-lattice.ts / refuted-reject-codes.ts hold no inline code tables, only registry merges', () => {
  const merged = new Map<string, string>()
  const inline: string[] = []
  for (const file of ['reject-lattice.ts', 'refuted-reject-codes.ts']) {
    const text = readFileSync(join(LEADS, file), 'utf8')
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
    const visit = (n: ts.Node): void => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
        if (CENTRAL_LOGIC_TABLES.has(n.name.text)) return
        const init = n.initializer
        if (
          init &&
          ts.isCallExpression(init) &&
          ts.isIdentifier(init.expression) &&
          init.expression.text === 'mergeRejectCodeTable'
        )
          merged.set(n.name.text, init.arguments[0]!.getText())
      }
      if (ts.isObjectLiteralExpression(n)) {
        for (const p of n.properties)
          if (
            p.name &&
            ts.isIdentifier(p.name) &&
            CODE_RE.test(p.name.text) &&
            p.name.text.includes('_')
          )
            inline.push(`${file}: ${p.name.text}`)
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }
  assert.deepEqual(
    inline,
    [],
    'register reject codes in reject-codes/<oracle>.ts, not the central aggregators',
  )
  assert.deepEqual(Object.fromEntries(merged), {
    KERNEL_CODE_CLASS: "'kernel'",
    HOST_CODE_CLASS: "'host'",
    REFUTED_KERNEL_REJECT_CODES: "'refuted'",
  })
})
