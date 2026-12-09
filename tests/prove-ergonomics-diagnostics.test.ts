/**
 * Universal prove ergonomics + diagnostics (no verdict change): `kovo.<verb>` fails fast on a dropped 4th argument,
 * a premise-gap white-box re-check rejection surfaces its own failure code + next hint, and the Coordinator doctrine
 * names `message_worker` for source-only workers.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import type {
  VerifyFindingArgs,
  VerifyFindingOutcome,
} from '../src/server/engine/tools/verify-finding.ts'
import { COORDINATOR_WORKFLOW_LINE } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { kovoHttpVerbs } from '../src/server/verify/coding-prove/prove-explore.ts'
import type { CodingProveRejection } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { createHostFactLog } from '../src/server/verify/compiler/trace-to-kernel.ts'

test('kovo.<verb> with a 4th argument fails fast naming the 3-arg signature (never silently dropped)', async () => {
  const calls: unknown[][] = []
  const verbs = kovoHttpVerbs(async (...a: unknown[]) => void calls.push(a), null)
  for (const name of ['get', 'post', 'put', 'patch', 'delete'] as const) {
    assert.throws(
      () => verbs[name]('alice', '/api/x', { json: {} }, { role: 'probe' }),
      (err: unknown) =>
        err instanceof ProveSandboxApiMisuseError &&
        err.reasonCode === 'sandbox_api_misuse' &&
        err.message.includes(`kovo.${name}(persona, url, { json, headers, role })`) &&
        err.message.includes('called with 4 arguments'),
    )
  }
  assert.equal(calls.length, 0, 'a misused call never reaches the wire')
  await verbs.post('alice', '/api/x', { json: { a: 1 }, role: 'probe' })
  assert.deepEqual(calls, [['alice', '/api/x', { json: { a: 1 }, role: 'probe', method: 'POST' }]])
})

const origin = 'http://127.0.0.1:1'

function premiseGapHarness(t: TestContext, verify: VerifyFindingOutcome) {
  const rejection: CodingProveRejection = {
    oracle: 'intra_tenant_rbac_bfla',
    mode: null,
    round: 1,
    reasonCode: 'missing_role_restriction_premise',
    failedStage: 'kernel',
    probe: { exchangeId: 'r1-probe', origin, method: 'POST', path: '/admin/x' },
    exchangeIds: ['r1-control', 'r1-probe'],
  }
  const host: ProofScriptOutcome = {
    confirmed: false,
    oracle: 'intra_tenant_rbac_bfla',
    round: 1,
    reasonCode: 'missing_role_restriction_premise',
    hint: 'host hint',
  }
  t.mock.method(
    CodingProveHost.prototype,
    'runProofScriptDecisive',
    async function (this: CodingProveHost): ReturnType<CodingProveHost['runProofScriptDecisive']> {
      ;(this as unknown as { onRejected: (r: CodingProveRejection) => void }).onRejected(rejection)
      return { outcome: host, probeExchangeId: 'r1-probe' }
    },
  )
  const verifyCalls: VerifyFindingArgs[] = []
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        browser: null,
        storage: {
          event() {},
          listEndpoints: () => [],
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        hostRolePremises: [],
        swarmRuntime: {
          factLog: createHostFactLog(),
          verifyFinding: async args => (verifyCalls.push(args), verify),
        },
      },
      bump: () => {},
    },
    async () => {
      throw new Error('Unexpected network request')
    },
    [origin],
    [],
  )
  const input: ProofScriptInput = { oracle: 'intra_tenant_rbac_bfla', script: 'await 0' }
  return { run: () => kernel.runProofScript(input), verifyCalls }
}

test('premise-gap white-box rejection appends whitebox_premise:<failureCode> + nextHint; verdict unchanged', async t => {
  const h = premiseGapHarness(t, {
    verified: false,
    mode: 'A',
    failureCode: 'unverified_role_restriction_premise',
    rejectedBy: 'kernel:intra_tenant_rbac_bfla',
    offendingKey: null,
    responsePreview: '',
    nextHint: 'Cite a privileged-persona control exchange.',
    round: 1,
  })
  const out = await h.run()
  assert.equal(h.verifyCalls.length, 1, 'the premise gap re-settles through verifyFinding')
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'missing_role_restriction_premise')
  assert.equal(
    out.hint,
    'host hint\nwhitebox_premise:unverified_role_restriction_premise Cite a privileged-persona control exchange.',
  )
})

test('Coordinator workflow doctrine steers source-only workers via message_worker (telemetry facts, no cap)', () => {
  assert.match(COORDINATOR_WORKFLOW_LINE, /many sourceReads with liveProbes: 0, message_worker it/)
  assert.match(COORDINATOR_WORKFLOW_LINE, /resolve live IDs and probe via kovo-run/)
})
