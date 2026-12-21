/**
 * Universal prove ergonomics + diagnostics (no verdict change): a host RBAC premise rejection is the final verdict
 * (C46 single settlement: no `verifyFinding` re-check), and the Coordinator doctrine names `message_worker` for
 * source-only workers.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'

const origin = 'http://127.0.0.1:1'

function premiseGapHarness(t: TestContext) {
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
    async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
      outcome: host,
      probeExchangeId: 'r1-probe',
    }),
  )
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9AdjudicatorTransportOf: () => () =>
          Promise.reject(new Error('fixture: no adjudicator egress')),
        storage: {
          event() {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {}, // no durable run board in this harness
          factLog: createHostFactLog(),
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
  return { run: () => kernel.runProofScript(input) }
}

test('C46 single settlement: a host premise rejection is final (no verifyFinding re-check, hint verbatim)', async t => {
  const h = premiseGapHarness(t)
  const out = await h.run()
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'missing_role_restriction_premise')
  assert.equal(out.hint, 'host hint')
})
