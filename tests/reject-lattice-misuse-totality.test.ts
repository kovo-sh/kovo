/**
 * Rung-1 (<5s, $0) forward totality for prove-sandbox misuse codes (C56 M4b): every `reasonCode` a
 * `ProveSandboxApiMisuseError` can carry (literal 3rd argument, a resolved const, a forwarding wrapper's call sites and
 * default, or a `ProveHttpBodyError` pass-through) must be a member of the typed `ProveSandboxMisuseCode` union and
 * classify as `integrity` (script defect) or `glue` (environment), never fall through to `'refuted'` (which poisons the
 * lead escrow). The real prove host narrows emitted misuse codes at its seam and keeps `errorClass: 'script_error'`.
 * The producer-side totality scan over `src/` + `worker/` is `scripts/static-invariants/reject-lattice-misuse-totality.mts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
  isProveSandboxMisuseCode,
} from '../src/server/verify/leads/reject-lattice.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const LATTICE = join(ROOT, 'src/server/verify/leads/reject-lattice.ts')
const MISUSE_CLASS = 'ProveSandboxMisuseCode'
const ENVIRONMENT_CODES = new Set([
  'browser_unavailable',
  'browser_scratch_unavailable',
  'fs_sentinel_unavailable',
  'fs_sentinel_read_only',
  'burst_not_quiesced',
  'burst_arm_unstable',
  'fork_unavailable',
])

function unionMembers(): Set<string> {
  const sf = ts.createSourceFile(
    'l.ts',
    readFileSync(LATTICE, 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  )
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (
      ts.isTypeAliasDeclaration(n) &&
      n.name.text === MISUSE_CLASS &&
      ts.isUnionTypeNode(n.type)
    ) {
      for (const t of n.type.types)
        if (ts.isLiteralTypeNode(t) && ts.isStringLiteral(t.literal)) out.add(t.literal.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

test('misuse codes classify as integrity (script defect) or glue (environment), never refuted', () => {
  for (const code of unionMembers()) {
    assert.equal(isProveSandboxMisuseCode(code), true, code)
    assert.equal(isClassifiedRejectCode(code), true, code)
    assert.equal(isKernelRefutation(code), false, code)
    const expected = ENVIRONMENT_CODES.has(code) ? 'glue' : 'integrity'
    assert.equal(classifyKernelRejectCode(code), expected, code)
  }
  assert.equal(isProveSandboxMisuseCode('not_a_misuse_code'), false)
  assert.equal(classifyKernelRejectCode('not_a_misuse_code'), 'inconclusive')
})

test('the real prove host emits registered misuse codes as script_error rejections', async () => {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'misuse-totality',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'org_a', tenant: 'tenant-a', role: 'owner', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: () => {},
    send: async (_persona, req) => {
      sent.push(req.url)
      return { status: 404, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  const prove = (script: string) =>
    host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  const persona = await prove(
    `const id = ['no', 'body'].join(''); await kovo.fetchPageBundles(id, '/api/x')`,
  )
  assert.equal(persona.reasonCode, 'unknown_persona', JSON.stringify(persona))
  assert.equal(persona.errorClass, 'script_error')
  assert.equal(sent.length, 0, 'an unknown persona never reaches the wire')
  for (const out of [persona]) {
    assert.equal(classifyKernelRejectCode(out.reasonCode ?? ''), 'integrity')
    assert.equal(isKernelRefutation(out.reasonCode ?? ''), false)
  }
})
