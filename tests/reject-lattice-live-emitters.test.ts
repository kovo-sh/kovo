/**
 * Rung-1 (<5s, $0) reverse totality for the closed reject lattice: every code keyed in a per-oracle registry's
 * `kernel` / `host` table (`verify/leads/reject-codes/*.ts`, merged into `reject-lattice.ts`'s `KERNEL_CODE_CLASS` /
 * `HOST_CODE_CLASS`) must still have a live emitter, i.e. appear as a string literal in some non-registry `src/` or
 * `worker/` module. A key with no emitter is a dead compiler-era code that silently keeps a classification
 * alive for a code nothing can produce. Templated codes (prefix + literal assembled at runtime) are allowlisted.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
} from '../src/server/verify/leads/reject-lattice.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const LATTICE = join(ROOT, 'src/server/verify/leads/reject-lattice.ts')
const REFUTED = join(ROOT, 'src/server/verify/leads/refuted-reject-codes.ts')
const REGISTRY_DIR = join(ROOT, 'src/server/verify/leads/reject-codes')

/**
 * Codes emitted only through a runtime prefix (`anti_abuse_` + the oracle's `custody_unbound` literal, or + the C-BIND-1
 * `evidenceBindingRejectSuffix` template `<dimension>_unobserved`; C-BIND-2B: the terminal registry's `<family>_` prefix).
 * Protocol-state `<oracleId>_` codes need no keys: the lattice classifies them by their kernel literal (BH76).
 * W0-econ: the kernel `checkRecord` templates (`missing_<label>_record`, ...) over the `ECON_ROLES` readback labels.
 */
const TEMPLATED_CODES = new Set([
  'anti_abuse_custody_unbound',
  'anti_abuse_operation_unobserved',
  'dual_tenant_abac_principal_unobserved',
  ...['baseline_readback', 'final_readback'].flatMap(l => [
    `missing_${l}_record`,
    `empty_${l}_id`,
    `unsigned_${l}_record`,
    `invalid_${l}_timestamp`,
    `invalid_${l}_signature`,
  ]),
])

function latticeTableKeys(): string[] {
  return ORACLE_REJECT_CODE_REGISTRIES.flatMap(r => [
    ...Object.keys(r.kernel),
    ...Object.keys(r.host),
  ])
}

function emittedStringLiterals(): Set<string> {
  const out = new Set<string>()
  const collect = (n: ts.Node): void => {
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) out.add(n.text)
    ts.forEachChild(n, collect)
  }
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name)
      if (e.isDirectory()) {
        if (e.name !== 'node_modules' && p !== REGISTRY_DIR) walk(p)
      } else if (/\.m?ts$/.test(e.name) && p !== LATTICE && p !== REFUTED) {
        collect(ts.createSourceFile(p, readFileSync(p, 'utf8'), ts.ScriptTarget.Latest, false))
      }
    }
  }
  walk(join(ROOT, 'src'))
  walk(join(ROOT, 'worker'))
  return out
}

test('every reject-lattice table key has a live src/ emitter (templated codes allowlisted)', () => {
  const keys = new Set(latticeTableKeys())
  assert.ok(keys.size > 150, `extractor found only ${keys.size} lattice keys`)
  assert.ok(keys.has('fact_log_unbound') && keys.has('graph_integrity'))
  const emitted = emittedStringLiterals()
  const dead = [...keys].filter(k => !emitted.has(k) && !TEMPLATED_CODES.has(k))
  assert.deepEqual(dead, [], 'lattice keys without a live src/ emitter')
  for (const k of TEMPLATED_CODES) assert.ok(keys.has(k), `stale templated allowlist entry ${k}`)
})

test('deleted compiler-era codes are no longer classified and fail safe to inconclusive', () => {
  for (const code of [
    'trace_compile_failed',
    'v9_no_matched_host_exchanges',
    'singleton_destructive_unprovable',
    'premise_not_applicable',
    'priv_control_marker_conflict',
    'downgraded_role_control_invalid',
  ]) {
    assert.equal(isClassifiedRejectCode(code), false, code)
    assert.equal(classifyKernelRejectCode(code), 'inconclusive', code)
  }
})
