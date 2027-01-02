/**
 * Class-level guards for two Layer-1/Layer-2 flip-gate failures of the coding swarm on multi-origin scans:
 *   (a) a pre-broker `V9BrokerPolicyRejection` (persona outside its `originAllowlist`, broker-owned header) surfaces
 *       through the seam bridge as a structured `SeamBrokerRefusal`, while enforcement stays intact (zero wire bytes for the refused send);
 *   (b) origin-scoped personas are carried on `rt.personas`;
 *   (c) the seam LLM port carries provider reasoning (`thinking`) to the worker's durable transcript record.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { V9BrokerPolicyRejection } from '../src/server/engine/broker-policy.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import type { EngineHttpRequest } from '../src/server/engine/engine-contracts.ts'
import type { V9Option7ExecutionSeam, V9SeamLlm } from '../src/server/engine/index.ts'
import { assertV9BrokerAdmissible } from '../src/server/engine/live-seam-helpers.ts'
import { attachAssistantOutput } from '../src/server/engine/live-transcript-writer.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { ok as served } from '../src/server/core/fx/result.ts'

const APP = 'http://app.scope.test:8080'
const API = 'http://api.scope.test:8080'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** Grant personas: `alice` scoped to the app origin only, `bob` to both origins. */
const grantPersona = (id: string, originAllowlist: string[]): ResolvedPersona => ({
  id,
  handle: id,
  roleLabel: 'member',
  originAllowlist,
  authKind: 'header',
  headerName: 'x-api-key',
  secret: `secret-${id}`,
  canaryMarkers: [],
})
const GRANT = new Map([
  ['alice', grantPersona('alice', [APP])],
  ['bob', grantPersona('bob', [`${APP}/`, API.toUpperCase()])],
])

/** Stub seam whose transport applies the production pre-broker admission gate before any wire write. */
function scopedSeam(): { seam: V9Option7ExecutionSeam; wire: EngineHttpRequest[] } {
  const dir = mkdtempSync(join(tmpdir(), 'swarm-scope-'))
  dirs.push(dir)
  const wire: EngineHttpRequest[] = []
  let n = 0
  const seam = createTestExecutionSeam({
    storage: {
      event: () => undefined,
      recordProofAttempt: () => {},
      run: id => ({ id, approvedPersonaIds: [], budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: async req => {
      assertV9BrokerAdmissible(GRANT, req.origin, req.principalId, req.headers ?? {})
      wire.push(req)
      n += 1
      return served({ status: 200, exchangeId: `ex-${n}`, headers: {}, bodyText: '{}' })
    },
    allowedOrigins: [APP, API],
    principals: [],
    swarmRuntime: {
      persistSwarmLead: () => {}, // no durable run board in this harness
      // Empty run log: a proof over it fails closed, never a crash.
      factLog: new HostFactLog(),
      personas: GRANT,
      hostBreaker: { check: () => ({ quarantined: false }) },
    },
    transcript: { directory: dir, sessionId: 'scope-1' },
  })
  return { seam, wire }
}

async function refusalOf(p: Promise<unknown>): Promise<unknown> {
  try {
    await p
  } catch (err) {
    return err
  }
  return assert.fail('expected a structured broker refusal')
}

describe('coding swarm multi-origin persona scope', () => {
  it('maps pre-broker policy rejections to structured refusals with zero wire bytes', async () => {
    const { seam, wire } = scopedSeam()
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-scope' })
    const scoped = await refusalOf(
      bridge.runtime.broker.send('alice', {
        method: 'GET',
        url: `${API}/v1/items`,
        round: { kind: 'no_round', reason: 'test' },
      }),
    )
    assert.ok(scoped instanceof SeamBrokerRefusal)
    assert.equal(scoped.error, 'PRINCIPAL_SCOPE_DENIED')
    assert.equal(scoped.reasonCode, 'origin_not_in_persona_allowlist')
    assert.ok(
      scoped.cause instanceof V9BrokerPolicyRejection,
      'the policy rejection stays on the cause chain',
    )
    const header = await refusalOf(
      bridge.runtime.broker.send('bob', {
        round: { kind: 'no_round', reason: 'test' },
        method: 'GET',
        url: `${API}/v1/items`,
        headers: { Cookie: 'a=b' },
      }),
    )
    assert.ok(header instanceof SeamBrokerRefusal)
    assert.equal(header.error, 'BROKER_DENIED')
    assert.equal(wire.length, 0, 'refused sends never reach the wire')
    const snap = await bridge.close()
    assert.equal(snap.brokerRefusals['PRINCIPAL_SCOPE_DENIED'], 1)
    assert.equal(snap.brokerRefusals['BROKER_DENIED'], 1)
  })

  it('carries each persona origin scope on rt.personas', async () => {
    const { seam } = scopedSeam()
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-scope' })
    const byId = new Map(bridge.runtime.personas.map(p => [p.id, p]))
    assert.equal(byId.get('anonymous')?.originAllowlist, undefined, 'anonymous is unscoped')
    assert.deepEqual(byId.get('alice')?.originAllowlist, [APP])
    assert.deepEqual(
      byId.get('bob')?.originAllowlist,
      [APP, API],
      'normalized broker-enforced scope',
    )
    await bridge.close()
  })
})

describe('seam LLM port reasoning', () => {
  it('returns the driver-attached thinking beside the prose so the worker can persist it durably', async () => {
    const llm: V9SeamLlm = {
      model: 'm',
      contextWindow: 8000,
      turnDriver: async () =>
        ok(
          attachAssistantOutput([{ tool: 'bash', command: 'ls', callId: 'c1' }], {
            thinking: 'control first, then variant',
            text: 'probing',
          }),
        ),
    }
    const port = createSeamLlmPort(llm, () => undefined)
    const res = await port.complete({
      messages: [{ role: 'user', content: 'go' }],
      conversation: { id: 'w1', turn: 0 },
    })
    assert.equal(res.thinking, 'control first, then variant')
    assert.equal(res.text, 'probing')
    assert.equal(res.toolCalls.length, 1)
  })
})
