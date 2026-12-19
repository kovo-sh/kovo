/**
 * Rung-1 (<5s, $0) `protocol_state` settlement reject-code lattice totality (post-merge P0 pmr-a8e0c8d340c6): every
 * host reject code `settleProtocolState` relays (a `reject(...)` literal or a shaper `reasonCode:` literal) is
 * explicitly classified and never `'refuted'`. An unclassified host code falls through to `'refuted'`, and the
 * seam-kernel-port rejection tap then poisons the lead escrow for the run, so a caller that merely omitted a param it
 * can supply (e.g. the mass-assign `benignReadPath`) would see the lead permanently suppressed as refuted.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript-v6'

import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const SETTLEMENT = new URL(
  '../src/server/verify/coding-prove/prove-protocol-state-settlement.ts',
  import.meta.url,
)

/** `reject('<code>', ...)` first args + `reasonCode: '<code>'` shaper outcomes in the settlement source. */
function settlementRejectCodes(): Set<string> {
  const sf = ts.createSourceFile(
    'settlement.ts',
    readFileSync(SETTLEMENT, 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  )
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'reject') {
      const arg = n.arguments[0]
      if (arg && ts.isStringLiteralLike(arg)) out.add(arg.text)
    }
    if (
      ts.isPropertyAssignment(n) &&
      ts.isIdentifier(n.name) &&
      n.name.text === 'reasonCode' &&
      ts.isStringLiteralLike(n.initializer)
    )
      out.add(n.initializer.text)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

test('every protocol_state settlement reject code is classified and never a refutation', () => {
  const codes = settlementRejectCodes()
  assert.ok(codes.has('protocol_state_benign_read_path_unresolved'), [...codes].join(','))
  assert.ok(codes.size >= 6, `extractor found only ${codes.size} codes`)
  const bad = [...codes].filter(
    c => !isClassifiedRejectCode(c) || classifyKernelRejectCode(c) === 'refuted',
  )
  assert.deepEqual(bad, [], 'unclassified / refuted protocol_state settlement codes')
  for (const c of codes) assert.equal(isKernelRefutation(c), false, c)
})

test('an unresolved benign read path is flash-suppliable, never a refutation', () => {
  const code = 'protocol_state_benign_read_path_unresolved'
  assert.equal(classifyKernelRejectCode(code), 'flash_suppliable')
  assert.equal(classifyKernelRejectCode('public_resource'), 'refuted')
})
