/**
 * Fact-graph id brands (`src/server/kernel/fact-graph/types.ts`): exchange, operation, actor and object ids are distinct
 * types. The `@ts-expect-error` lines are checked by `tsc`: a brand widened back to `string` leaves one unused and fails
 * the typecheck. The runtime cases pin the zero-emit proof and the `BARE_BRANDED_ID` guard on the real file.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, runInvariants } from '../scripts/check-repo-invariants.mts'
import {
  emitCompilerOptions,
  verifyTypeOnlyEmitPair,
} from '../scripts/lib/kernel-emit-equivalence.ts'
import { invariant } from '../scripts/static-invariants/dead-witness-fields.mts'
import type {
  EvidenceFactGraph,
  FactExchange,
  PublicAccessVetoQuery,
} from '../src/server/kernel/fact-graph/types.ts'

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const TYPES = 'src/server/kernel/fact-graph/types.ts'
const source = readFileSync(join(ROOT, TYPES), 'utf8')

/** Type-only (never called): each cross-space mix-up is one compile error beside its positive control. */
export function idSpaceContracts(graph: EvidenceFactGraph, ex: FactExchange, raw: string): void {
  graph.exchangesById.get(ex.exchangeId)
  graph.exchangesById.get(raw)
  // @ts-expect-error an operation key names no exchange
  graph.exchangesById.get(ex.operationKey)
  // @ts-expect-error an object id names no exchange
  graph.exchangesById.get(ex.objectIds[0]!)
  // @ts-expect-error an exchange id names no object
  graph.objectIds.get(ex.exchangeId)
  const ok: PublicAccessVetoQuery = {
    probeExchangeId: ex.exchangeId,
    targetObjectId: ex.objectIds[0]!,
  }
  // @ts-expect-error an actor is not a veto target object
  const actorAsTarget: PublicAccessVetoQuery = { ...ok, targetObjectId: ex.canonicalActor }
  // @ts-expect-error an object id is not the probe exchange
  const objectAsProbe: PublicAccessVetoQuery = { ...ok, probeExchangeId: ex.objectIds[0]! }
  void [actorAsTarget, objectAsProbe]
}

test('the brands are erased: types.ts emits the same JavaScript as its brand-free spelling', () => {
  const options = emitCompilerOptions(readFileSync(join(ROOT, 'tsconfig.json'), 'utf8'))
  assert.ok(options.ok)
  const unbranded = source
    .replace(/^declare const FACT_ID_BRAND.*\n/m, '')
    .replace(/^type Fact\w*Id\b.*\n|^type FactOperationKey\b.*\n/gm, '')
    .replace(/\bFact(?:Exchange|Actor|Object)Id\b|\bFactOperationKey\b/g, 'string')
  assert.ok(!unbranded.includes('FACT_ID_BRAND'))
  assert.notEqual(unbranded, source)
  assert.deepEqual(verifyTypeOnlyEmitPair(TYPES, unbranded, source, options.value), {
    ok: true,
    value: null,
  })
})

const scratch = mkdtempSync(join(tmpdir(), 'kovo-fact-brands-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

function bareIds(name: string, text: string): readonly string[] {
  const root = join(scratch, name)
  mkdirSync(dirname(join(root, TYPES)), { recursive: true })
  writeFileSync(join(root, TYPES), text)
  const { violations } = runInvariants([invariant], createRepoContext(root)).rules[0]!
  assert.ok(!violations.some(v => v.startsWith('threw:')), violations.join('\n'))
  return violations.filter(v => v.startsWith('BARE_BRANDED_ID'))
}

test('the real types.ts spells every branded id with its brand; one bare member is flagged', () => {
  assert.deepEqual(bareIds('real', source), [])
  const member = 'readonly probeExchangeId: FactExchangeId'
  const control =
    'readonly exchangeId: FactExchangeId\n  readonly seq: number\n  readonly origin: string'
  assert.ok(source.includes(member) && source.includes(control))
  const drifted = source.replace(control, control.replace('FactExchangeId', 'string'))
  const v = bareIds('drifted', drifted)
  assert.equal(v.length, 1, v.join('\n'))
  assert.match(v[0]!, /ControlFact\.exchangeId is a bare string .* use FactExchangeId/)
})
