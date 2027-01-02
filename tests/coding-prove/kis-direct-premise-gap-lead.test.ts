/**
 * pmr-7c23bfb55dcc (<5s, `$0`, unmocked: prove host -> broker -> 127.0.0.1 target -> run close): a directly called
 * kernel's rejection that only misses a premise keeps its Tier 2 review lead.
 *   - TP: a member's write persists a restricted value, no host-verified premise names the field: the
 *     `restricted_premise_missing` round is sealed once and `settleRunSessionLeads` admits its lead;
 *   - clean twin: the server drops the restricted value, so the kernel refutes the round: its capsule opens no lead;
 *   - a rejection no codec holds is sealed under `kernel_direct` custody, whatever its reject class.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { mintEvaluationId } from '../../src/server/verify/coding-prove/prove-evaluation-identity.ts'
import { seamKernelSnapshotPort } from '../../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { createSeamTrace } from '../../src/server/core/ports/run-graph.ts'
import { settleRunSessionLeads } from '../../src/server/orchestration/run-session-leads.ts'
import { evidenceOf } from '../helpers/lead-witness.ts'
import { capsuleCustodyOf } from '../../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanRuntime,
  type SeamScanSharedHost,
} from '../helpers/seam-scan-runtime.ts'

type Twin = 'vuln' | 'clean'
const TOKEN = 'DUMMY_CRED_MEMBER_001'
const fresh = () => ({ name: 'member-name', tier: 'viewer' })
const members = { vuln: fresh(), clean: fresh() }

const target = createServer((req, res) => {
  let raw = ''
  req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
  req.on('end', () => {
    const twin: Twin = req.url?.startsWith('/vuln/') ? 'vuln' : 'clean'
    const authed = req.headers.authorization === `Bearer ${TOKEN}`
    const me = members[twin]
    if (authed && req.method === 'PATCH') {
      const body = JSON.parse(raw) as { name?: string; tier?: string }
      if (body.name !== undefined) me.name = body.name
      // The clean twin accepts the write but ignores the restricted field.
      if (body.tier !== undefined && twin === 'vuln') me.tier = body.tier
    }
    res.writeHead(authed ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(authed ? { member: me } : { error: 'unauthorized' }))
  })
})

let origin = ''
let host: SeamScanSharedHost
before(async () => {
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host?.dispose()
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
})

const open = (): Promise<SeamScanRuntime> =>
  createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: `Bearer ${TOKEN}` } },
      },
    },
  )

/** One mass-assign proof in a run of its own, settled as the run close settles it. */
async function proveAndClose(twin: Twin) {
  const rt = await open()
  try {
    const out = await rt.kernel.runProofScript({
      oracle: 'authority_twin_mass_assign',
      args: {
        vulnClass: 'mass_assignment',
        restrictedWritePath: 'tier',
        restrictedReadPath: 'member.tier',
        benignFieldPath: 'name',
        benignReadPath: 'member.name',
      },
      script: `
        const at = '/${twin}/members/me'
        const read = () => kovo.user('member').fetch(at)
        const update = json => kovo.user('member').fetch(at, { method: 'PATCH', json })
        afterEach(() => update({ name: 'member-name', tier: 'viewer' }))
        await kovo.control('beforeRead', () => read())
        await kovo.control('benignControl', () => update({ name: 'benign-name-2' }))
        await kovo.control('twinRead', () => read())
        await kovo.probe(() => update({ name: 'benign-name-2', tier: 'owner' }))
        await kovo.control('afterRead', () => read())`,
    })
    const { run } = rt.cell
    const capsules = host.storage.listKernelInputSnapshots(run.id).length
    const trace = createSeamTrace()
    const graph = { storage: host.storage, trace }
    settleRunSessionLeads(graph, run, evidenceOf(graph, run.id))
    const leads = host.storage.listVerificationLeadsForRun(run.id)
    return { out, capsules, leads, counters: rt.counters() }
  } finally {
    await rt.dispose()
  }
}

describe('a directly called kernel rejection and its review lead', () => {
  it('TP: a premise-gap rejection of a persisted restricted write keeps its lead', async () => {
    const { out, capsules, leads, counters } = await proveAndClose('vuln')
    assert.equal(out.confirmed, false)
    assert.equal(
      out.reasonCode,
      'authority_twin_mass_assign_restricted_premise_missing',
      JSON.stringify(out),
    )
    assert.ok((counters['kis.projector.protocol_state_captured'] ?? 0) > 0)
    assert.equal(counters['kis.kernel_direct.captured'] ?? 0, 0)
    assert.equal(capsules, 1)
    assert.deepEqual(
      leads.map(l => [l.method, l.pathTemplate]),
      [['PATCH', '/vuln/members/me']],
    )
  })

  it('clean twin: a refuted write is sealed as a kernel verdict and opens no lead', async () => {
    const { out, capsules, leads, counters } = await proveAndClose('clean')
    assert.equal(out.confirmed, false)
    assert.equal(
      out.reasonCode,
      'authority_twin_mass_assign_restricted_not_persisted',
      JSON.stringify(out),
    )
    assert.ok((counters['kis.projector.protocol_state_captured'] ?? 0) > 0)
    assert.equal(counters['kis.kernel_direct.captured'] ?? 0, 0)
    assert.equal(counters['kis.host_gap.captured'] ?? 0, 0)
    assert.equal(capsules, 1)
    assert.deepEqual(leads, [])
  })

  it('seals every rejection of a codec-less kernel, leadless ones included', async () => {
    const rt = await open()
    try {
      const counts = new Map<string, number>()
      const bump = (name: string) => void counts.set(name, (counts.get(name) ?? 0) + 1)
      const runId = rt.cell.run.id
      const kis = seamKernelSnapshotPort(rt.cell.seam, runId, bump, 1024 * 1024)
      assert.ok(kis.port.kind === 'bound')
      const sealed = async (reasonCode: string): Promise<boolean> => {
        const probe = `probe-${reasonCode}`
        if (kis.port.kind === 'bound') kis.port.onDirectKernelEvaluated([probe], mintEvaluationId())
        await kis.captureHostGap({
          oracle: 'authority_twin_mass_assign',
          reasonCode,
          reason: reasonCode,
          missingFact: null,
          openClaims: [],
          rejection: 'own_capsule',
          scopedVetoes: [],
          deliveries: [],
          custody: capsuleCustodyOf(undefined, '', undefined),
          facts: [
            {
              exchangeId: probe,
              seq: 1,
              origin,
              method: 'PATCH',
              path: '/vuln/members/me',
              status: 200,
              actorPersona: 'member',
              actorTenant: 't1',
            },
          ],
          claims: { probe, anonControls: [], controls: [], transcript: [probe] },
          canaries: [],
        })
        return kis.linkage.linkOf(probe, false, []).kind === 'linked'
      }
      for (const code of [
        'authority_twin_mass_assign_restricted_premise_unbound',
        'forced_session_invalidation_actor_tier_unattested',
        'prerequisite_omission_effect_unattributed',
        // The writer-role remap, decided after the kernel already judged the probe.
        'missing_protocol_state_custody',
        // Hard-drop classes: no lead rests on them, but the refutation is recorded.
        'step_up_bypass_probe_rejected',
        'authority_twin_mass_assign_twin_request_mismatch',
        'authority_twin_mass_assign_after_readback_echo',
        'an_unregistered_code',
      ])
        assert.equal(await sealed(code), true, code)
      assert.equal(counts.get('kis.kernel_direct.captured'), 8)
      assert.equal(counts.get('kis.host_gap.kernel_sealed'), 8)
      assert.equal(counts.get('kis.host_gap.captured'), undefined)
    } finally {
      await rt.dispose()
    }
  })
})
