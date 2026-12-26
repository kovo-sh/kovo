/**
 * Read-only isolation of `evaluateSnapshot` (`verify/replay/kis-evaluate-snapshot.ts`): its transitive import closure
 * never reaches the diagnostic counterfactual edit lattice, it never writes to the capsule it replays, and the same
 * capsule always yields the same verdict. Capsules are the recorded parity corpus (read-only).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'
import { createKernel } from '../src/server/kernel/index.ts'
import * as diagnostics from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CORPUS_DIR = join(ROOT, 'tests/parity/corpus')
const EVALUATOR = 'src/server/verify/replay/kis-evaluate-snapshot.ts'
const DIAGNOSTICS_DIR = 'src/server/verify/diagnostics/'

/** Repo-relative transitive closure of relative imports (type-only, re-export and literal dynamic imports included). */
function importClosure(entry: string): Set<string> {
  const seen = new Set([entry])
  for (const file of seen) {
    if (!file.endsWith('.ts')) continue
    const { importedFiles } = ts.preProcessFile(readFileSync(join(ROOT, file), 'utf8'), true, true)
    for (const { fileName } of importedFiles) {
      if (fileName.startsWith('.')) seen.add(relative(ROOT, resolve(ROOT, dirname(file), fileName)))
    }
  }
  return seen
}
const diagnosticsIn = (closure: Set<string>): string[] =>
  [...closure].filter(f => f.startsWith(DIAGNOSTICS_DIR))

function deepFreeze<T>(v: T): T {
  if (typeof v === 'object' && v !== null && !Object.isFrozen(v)) {
    Object.freeze(v)
    for (const child of Object.values(v)) deepFreeze(child)
  }
  return v
}

interface CorpusFile {
  readonly id: string
  readonly expected: { readonly confirmed: boolean }
  readonly rbacSnapshotPins?: readonly { readonly id: string; readonly snapshot: unknown }[]
  readonly tenancyPin?: unknown
}

/** The first recorded capsule of each stratum: a rejected RBAC pin, a confirmed and a rejected tenancy case. */
function recordedCapsules(): Map<string, KernelInputSnapshotV1> {
  const kernel = createKernel()
  const out = new Map<string, KernelInputSnapshotV1>()
  for (const name of readdirSync(CORPUS_DIR).sort()) {
    if (!name.endsWith('.json')) continue
    const text = readFileSync(join(CORPUS_DIR, name), 'utf8')
    if (!text.includes('"rbacSnapshotPins"') && !text.includes('"tenancyPin"')) continue
    const c = JSON.parse(text) as CorpusFile
    const pin = c.rbacSnapshotPins?.[0]
    if (pin && !out.has('rbac:rejected')) {
      const read = readKernelInputSnapshot(
        JSON.stringify(pin.snapshot),
        kisInsertExchangeResolver([]),
      )
      assert.ok(read.ok, `${c.id}/${pin.id}: recorded capsule must read back`)
      out.set('rbac:rejected', read.snapshot)
    }
    const key = `tenancy:${c.expected.confirmed ? 'confirmed' : 'rejected'}`
    if (c.tenancyPin !== undefined && !out.has(key)) {
      const input = corpusTenancyInput(c as unknown as PinnedCorpusCase)
      const meta = input.bindingLedger ? { bindingLedger: input.bindingLedger } : {}
      out.set(key, captureTenancyCanarySnapshot(input, kernel.evaluateTenancyCanary(input), meta))
    }
    if (out.size === 3) break
  }
  return out
}

test('the evaluator import closure never reaches the diagnostic snapshot mutators', () => {
  const closure = importClosure(EVALUATOR)
  assert.ok(closure.has('src/server/kernel/index.ts'), 'the walk must follow real imports')
  assert.deepEqual(diagnosticsIn(closure), [])
  // Positive control: the same walk does find the mutators from a module that imports them.
  assert.ok(diagnosticsIn(importClosure('src/server/session-query/joins.ts')).length > 0)
})

test('the diagnostic module re-exports the one evaluator', () => {
  assert.equal(diagnostics.evaluateSnapshot, evaluateSnapshot)
})

test('replays deeply frozen recorded capsules deterministically, without writing to them', () => {
  const capsules = recordedCapsules()
  assert.deepEqual([...capsules.keys()].sort(), [
    'rbac:rejected',
    'tenancy:confirmed',
    'tenancy:rejected',
  ])
  for (const [key, snapshot] of capsules) {
    const before = JSON.stringify(snapshot)
    const first = evaluateSnapshot(deepFreeze(snapshot))
    assert.ok(first, `${key}: must have an offline replay arm`)
    assert.equal(first.confirmed, key.endsWith(':confirmed'), key)
    assert.deepEqual(evaluateSnapshot(snapshot), first, `${key}: a second replay must agree`)
    assert.deepEqual(
      evaluateSnapshot(structuredClone(snapshot)),
      first,
      `${key}: a copy must agree`,
    )
    assert.equal(JSON.stringify(snapshot), before, `${key}: replay must not edit the capsule`)
  }
})
