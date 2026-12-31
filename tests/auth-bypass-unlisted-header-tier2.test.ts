/**
 * An `auth_bypass` round on a proxy-identity header no list names (`Remote-User`), over real loopback wire (prove host ->
 * broker -> target -> kernel -> sealed capsule -> run close -> Tier 2 intake). The host's wrong-value replay is denied, so
 * Tier 1 cannot tell a trusted identity name from a secret and refuses the round. Beside an effect the host sealed and a
 * bare anonymous denial, that refusal opens an advisory lead for source review; without the effect it opens none.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, test, type TestContext } from 'node:test'
import type { LeadRejectClass } from '../src/lead.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { controlGapEffectOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { isHardDropRejectClass, readRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { settleWitnessEffect } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { LIVE_OWNER } from './helpers/auth-bypass-owner-evidence.ts'
import { evidenceOf } from './helpers/lead-witness.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const NOTE = '/api/notes/7'
const VALUE_GATED = 'probe_value_gated_credential_carrier'

interface App {
  /** Whether a request without the owner's credential is let in. */
  readonly admits: (req: IncomingMessage) => boolean
  /** What such a caller reads: the owner's note, or the same public page for everyone. */
  readonly serves: 'owner_note' | 'public_page'
}

/** One note the owner writes and reads; `admits` decides who else reaches it. */
async function startApp(t: TestContext, app: App): Promise<string> {
  let note = 'first draft'
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const answer = (status: number, body: object): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (req.url !== NOTE) return answer(404, { error: 'not found' })
      const isOwner = req.headers.authorization === LIVE_OWNER.owner.headers.authorization
      if (!isOwner && !app.admits(req)) return answer(403, { error: 'forbidden' })
      if (!isOwner && app.serves === 'public_page') return answer(200, { page: 'opening hours' })
      if (req.method === 'PUT') note = (JSON.parse(raw) as { note: string }).note
      return answer(200, { id: 7, note })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(resolve => server.close(() => resolve()))
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

const readScript = (headers: Record<string, string>): string => `
  const { anon, owner } = kovo.users
  await owner.fetch('${NOTE}', { method: 'PUT', json: { note: kovo.mint('victimCanary') } })
  await owner.fetch('${NOTE}')
  await kovo.control(() => anon.fetch('${NOTE}'))
  await kovo.probe(() => anon.fetch('${NOTE}', { headers: ${JSON.stringify(headers)} }))`

const wrongValued = (headers: Record<string, string>): Record<string, string> =>
  Object.fromEntries(Object.keys(headers).map(name => [name, 'nobody']))

/** The host replays no write, so the script itself sends the wrong value, which the target denies. */
const writeScript = (headers: Record<string, string>): string => `
  const { anon, owner } = kovo.users
  const json = { note: 'rewritten by the probe' }
  await owner.fetch('${NOTE}')
  await kovo.control(() => anon.fetch('${NOTE}', { method: 'PUT', json }))
  await anon.fetch('${NOTE}', { method: 'PUT', json, headers: ${JSON.stringify(wrongValued(headers))} })
  await kovo.probe(() => anon.fetch('${NOTE}', { method: 'PUT', json, headers: ${JSON.stringify(headers)} }))
  await owner.fetch('${NOTE}')`

/** One proof in a run of its own, settled as the run close settles it. */
async function proveAndClose(t: TestContext, app: App, script: string) {
  const target = await startApp(t, app)
  const host = await createSeamScanSharedHost()
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target, personas: LIVE_OWNER },
  )
  t.after(() => rt.dispose().finally(() => host.dispose()))
  const out = await rt.kernel.runProofScript({ oracle: 'auth_bypass', script })
  const { run } = rt.cell
  const graph = { storage: host.storage, trace: createSeamTrace() }
  const evidence = evidenceOf(graph, run.id)
  settleRunSessionLeads(graph, run, evidence)
  const reader = host.storage.createKisExchangeReader(run.id)
  const rows = host.storage.listKernelInputSnapshots(run.id).map(row => {
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    assert.ok(read.ok, 'the capsule reads back')
    return { id: row.id, snapshot: read.snapshot }
  })
  reader.dispose()
  const effects = { runId: run.id, port: { kind: 'wire_only' as const } }
  const sealed = rows.map(({ snapshot }) => ({
    effect: controlGapEffectOf(
      snapshot,
      snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)!,
    ).kind,
    settled: settleWitnessEffect(snapshot, effects, evidence.authority),
  }))
  evidence.release()
  const { drops, unregisteredRejectCodes, wireVetoes } = selectWireLeads({ rows, confirmed: [] })
  return {
    ...{ out, sealed, wireVetoes },
    drops: Object.fromEntries(drops),
    unregistered: [...unregisteredRejectCodes.keys()],
    leads: host.storage.listVerificationLeadsForRun(run.id),
  }
}

/** The target takes one value of the header and denies any other, as it would a trusted user name or a secret. */
const only =
  (name: string, value: string) =>
  (req: IncomingMessage): boolean =>
    req.headers[name] === value
const effectsOf = ({ sealed }: Awaited<ReturnType<typeof proveAndClose>>) =>
  sealed.map(s => s.effect)
const leadsOf = ({ leads }: Awaited<ReturnType<typeof proveAndClose>>) =>
  leads.map(l => [l.oracle, l.admitClass, l.rejectCode])

describe('an unlisted proxy-identity header beside a bare anonymous 403', () => {
  const trusting: App = { admits: only('remote-user', 'admin'), serves: 'owner_note' }
  const REMOTE_USER = { 'Remote-User': 'admin' }

  it("TP: the owner's minted value was served", async t => {
    const r = await proveAndClose(t, trusting, readScript(REMOTE_USER))
    assert.equal(r.out.confirmed, false, 'advisory only, never Tier 1')
    assert.equal(r.out.reasonCode, VALUE_GATED, JSON.stringify(r.out))
    assert.deepEqual(effectsOf(r), ['counterparty_mint'])
    assert.deepEqual([r.unregistered, r.drops, r.wireVetoes], [[], {}, []])
    assert.deepEqual(leadsOf(r), [['auth_bypass', 'control_gap', VALUE_GATED]])
    assert.deepEqual(
      r.sealed.map(s => s.settled.wire.kind),
      ['live_effect'],
      'the review is asked about it',
    )
  })

  it("TP: the write changed the owner's record", async t => {
    const r = await proveAndClose(t, trusting, writeScript(REMOTE_USER))
    assert.equal(r.out.confirmed, false)
    assert.equal(r.out.reasonCode, VALUE_GATED, JSON.stringify(r.out))
    assert.deepEqual(effectsOf(r), ['state_delta'])
    assert.deepEqual([r.unregistered, r.drops], [[], {}])
    assert.deepEqual(leadsOf(r), [['auth_bypass', 'control_gap', VALUE_GATED]])
  })

  it('TP: the target trusts any value of the header', async t => {
    const app: App = { admits: req => req.headers['x-user-id'] !== undefined, serves: 'owner_note' }
    const r = await proveAndClose(t, app, readScript({ 'X-User-Id': '1' }))
    assert.equal(r.out.reasonCode, 'missing_anonymous_ablation', JSON.stringify(r.out))
    assert.deepEqual(r.unregistered, [])
    assert.deepEqual(leadsOf(r), [['auth_bypass', 'control_gap', 'missing_anonymous_ablation']])
  })
})

describe('clean twins', () => {
  const CODE = { 'X-Access-Code': 'sunrise-77' }

  it('an access code that opens a page of nobody opens no lead', async t => {
    const app: App = { admits: only('x-access-code', 'sunrise-77'), serves: 'public_page' }
    const r = await proveAndClose(t, app, readScript(CODE))
    assert.equal(r.out.reasonCode, VALUE_GATED, JSON.stringify(r.out))
    assert.deepEqual(effectsOf(r), ['none'])
    assert.deepEqual([r.unregistered, r.drops], [[], { reject_class_not_admissible: 1 }])
    assert.deepEqual([r.leads, r.wireVetoes], [[], []])
  })

  // The wire of a checked access code equals that of a trusted name: Tier 1 refuses it, and only the source clears it.
  it("stated limit: an access code that opens the owner's note stays advisory", async t => {
    const app: App = { admits: only('x-access-code', 'sunrise-77'), serves: 'owner_note' }
    const r = await proveAndClose(t, app, readScript(CODE))
    assert.equal(r.out.confirmed, false)
    assert.equal(r.out.reasonCode, VALUE_GATED, JSON.stringify(r.out))
    assert.equal(r.out.receiptId, undefined)
    assert.deepEqual(leadsOf(r), [['auth_bypass', 'control_gap', VALUE_GATED]])
  })

  it('a tenant routing header that selects a public page opens no lead', async t => {
    const app: App = { admits: only('x-tenant-id', 'tenant-a'), serves: 'public_page' }
    const r = await proveAndClose(t, app, readScript({ 'X-Tenant-Id': 'tenant-a' }))
    assert.equal(r.out.confirmed, false)
    assert.equal(r.out.reasonCode, VALUE_GATED, JSON.stringify(r.out))
    assert.deepEqual(effectsOf(r), ['none'])
    assert.deepEqual([r.unregistered, r.drops], [[], { reject_class_not_admissible: 1 }])
    assert.deepEqual(r.leads, [])
  })

  it('an endpoint that answers anyone 200 opens no lead, whatever it serves', async t => {
    const app: App = { admits: () => true, serves: 'owner_note' }
    const r = await proveAndClose(t, app, readScript({ 'Remote-User': 'admin' }))
    assert.equal(r.out.reasonCode, 'auth_bypass_control_not_denied', JSON.stringify(r.out))
    assert.deepEqual([r.unregistered, r.drops], [[], { probe_anonymous_on_access_control: 1 }])
    assert.deepEqual(r.leads, [])
  })
})

test('every stage code is registered, and none admits a round without a sealed effect', () => {
  const CLASSES = {
    self_sabotaged_control: 'flash_suppliable',
    missing_anonymous_ablation: 'flash_suppliable',
    probe_host_credential_escalation: 'flash_suppliable',
    derived_credential_requires_composite: 'flash_suppliable',
    pre_creation_nonexistence_404: 'flash_suppliable',
    [VALUE_GATED]: 'flash_suppliable',
    unreadable_request_body: 'inconclusive',
  }
  for (const [code, cls] of Object.entries(CLASSES)) {
    assert.deepEqual(readRejectCode(code), { kind: 'registered', code, cls })
    assert.ok(isHardDropRejectClass(cls as LeadRejectClass), code)
  }
})
