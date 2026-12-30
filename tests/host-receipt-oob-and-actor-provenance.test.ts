/**
 * Host-receipt OOB + actor provenance contract (Rung-1, hermetic, <5s): a kernel-confirmed `HostConfirmedProofReceipt`
 * projects onto `KernelCustodyReceiptInput` / the persisted receipt row WITHOUT erasing its kernel-cited OOB event ids
 * or the host-resolved actor of the decisive probe. An authenticated OOB confirmation therefore persists non-empty
 * `oobEventIds` plus `requiredRole`, and its CVSS is `PR:L` (never the anonymous `PR:N` 8.6); the anonymous twin (the
 * broker-signed wire provenance proves zero credential) persists `actorTier: 'unauthenticated'` and stays `PR:N`; a
 * probe with no wire attestation is `unattested` and fails closed to `PR:L`; an OOB id absent from the run fact log
 * fails closed. The 2-round seam threads round receipts' OOB ids: a real 127.0.0.1 fetcher confirms `oob_custody`
 * through the production in-process seam (`createSeamScanRuntime` -> `CodingProveHost` -> untouched kernel) and a REAL
 * listening `CanaryBroker`, and the receipt persisted in the run's sqlite Store keeps the cited callback ids + actor.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it } from 'node:test'

import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import {
  bindHostReceiptPersistence,
  type HostConfirmedProofReceipt,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import '../src/server/storage/oob-relay.ts'
import { Store } from '../src/server/store.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { confirmedCvssOf } from '../src/server/verify/confirmed-finding-copy.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'http://127.0.0.1:1'
const OOB_ID = 'oob:tok-1:1700000000500'

/** Broker-signed wire provenance of a request that transmitted no credential at all. */
const CREDENTIAL_FREE_WIRE: WireCredentialProvenance = {
  authenticated: false,
  source: 'none',
  sources: [],
  personaHandle: null,
  session: null,
  headerNames: [],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}

type ActorFixture =
  | 'authenticated'
  | 'anonymous'
  | 'unattested'
  | 'cookie_without_actor'
  | 'unrecorded_plane'

function oobLog(actor: ActorFixture): HostFactLog {
  const log = new HostFactLog({ runId: 'run-1' })
  for (const [exchangeId, pathAndQuery] of [
    ['r1-probe', '/fetch?url=canary-1'],
    ['r2-probe', '/fetch?url=canary-2'],
  ] as const) {
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery,
      status: 200,
      timestampMs: 1_700_000_000_000,
      ...(actor === 'authenticated' ? { actor: 'alice', actorPrivilege: 'member' as const } : {}),
      // The broker records the request header plane; an unrecorded plane never proves credential-free.
      ...(actor === 'anonymous'
        ? { wireCredentialProvenance: CREDENTIAL_FREE_WIRE, requestHeaders: {} }
        : {}),
      ...(actor === 'unrecorded_plane' ? { wireCredentialProvenance: CREDENTIAL_FREE_WIRE } : {}),
      ...(actor === 'cookie_without_actor'
        ? { wireCredentialProvenance: CREDENTIAL_FREE_WIRE, requestHeaders: { Cookie: 'sid=1' } }
        : {}),
    })
  }
  log.recordOobEvent({
    id: OOB_ID,
    token: 'tok-1',
    targetOrigin: ORIGIN,
    delivered: true,
    stage: 'immediate',
    receivedAtMs: 1_700_000_000_500,
  })
  return log
}

function sinkOf(confirms: ConfirmedOutcome[]): FindingSink {
  return {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
}

const receipt = (
  overrides: Partial<HostConfirmedProofReceipt> = {},
): HostConfirmedProofReceipt => ({
  oracle: 'oob_custody',
  vulnClass: 'ssrf',
  confirmed: true,
  reasonCode: 'kernel_confirmed',
  exchangeIds: ['r1-probe', 'r2-probe'],
  oobEventIds: [OOB_ID],
  target: { kind: 'probe_exchange', exchangeId: 'r2-probe' },
  settlement: 'two_round',
  ...overrides,
})

function persistedCvss(c: ConfirmedOutcome) {
  return confirmedCvssOf({
    kind: 'single_hop',
    vulnClass: c.vulnClass,
    receipt: c.receipt,
    hostCustody: true,
  })
}

describe('host receipt -> kernel custody receipt keeps OOB + actor provenance', () => {
  it('authenticated OOB confirmation: finding copy and receipt agree on oobEventIds, actor and PR:L', () => {
    const confirms: ConfirmedOutcome[] = []
    const persist = bindHostReceiptPersistence({
      sink: sinkOf(confirms),
      factLog: oobLog('authenticated'),
      secrets: [],
    })
    assert.deepEqual(persist(receipt()), {
      findingId: 'finding-1',
      created: true,
      calibration: { severity: 'high', cvssScore: 7.7, primitive: 'ssrf' },
      mutation: { kind: 'unrecorded' },
    })
    const c = confirms[0]!
    assert.equal(c.kind, 'kernel')
    assert.deepEqual(c.receipt.receipt.oobEventIds, [OOB_ID])
    assert.equal(c.receipt.receipt.requiredRole, 'member', 'host-resolved actor privilege')
    assert.equal(c.receipt.receipt.actorTier, 'low_privilege')
    assert.deepEqual((c.artifact.payload as { oobEventIds: unknown }).oobEventIds, [OOB_ID])
    const cvss = persistedCvss(c)
    assert.ok(cvss, 'ssrf has a calibrated profile')
    assert.match(cvss.vector, /\/PR:L\//)
    assert.doesNotMatch(cvss.vector, /\/PR:N\//)
    assert.notEqual(cvss.score, 8.6)
    assert.equal(c.finding.severity, cvss.severity, 'stored finding band == sink-calibrated band')
    assert.ok(typeof c.replaySpec !== 'function', 'kernel custody hands a built replay spec')
    assert.equal(c.replaySpec.severity, cvss.severity)
  })

  it('host-attested anonymous twin: credential-free wire persists actorTier unauthenticated and PR:N', () => {
    const confirms: ConfirmedOutcome[] = []
    const persist = bindHostReceiptPersistence({
      sink: sinkOf(confirms),
      factLog: oobLog('anonymous'),
      secrets: [],
    })
    assert.ok(persist(receipt()))
    const c = confirms[0]!
    assert.deepEqual(c.receipt.receipt.oobEventIds, [OOB_ID])
    assert.equal(c.receipt.receipt.requiredRole, undefined)
    assert.equal(c.receipt.receipt.actorTier, 'unauthenticated')
    const cvss = persistedCvss(c)!
    assert.match(cvss.vector, /\/PR:N\//)
    assert.equal(cvss.score, 8.6)
  })

  it('unattested twins: no wire attestation, or a credential header, is ambiguity, never anonymity (PR:L)', () => {
    for (const actor of ['unattested', 'cookie_without_actor', 'unrecorded_plane'] as const) {
      const confirms: ConfirmedOutcome[] = []
      const persist = bindHostReceiptPersistence({
        sink: sinkOf(confirms),
        factLog: oobLog(actor),
        secrets: [],
      })
      assert.ok(persist(receipt()))
      const c = confirms[0]!
      assert.equal(c.receipt.receipt.requiredRole, undefined)
      assert.equal(c.receipt.receipt.actorTier, 'unattested', actor)
      assert.match(persistedCvss(c)!.vector, /\/PR:L\//)
      assert.equal(c.finding.severity, persistedCvss(c)!.severity)
    }
  })

  it('an OOB event id absent from the run fact log fails closed (null, 0 rows)', () => {
    const confirms: ConfirmedOutcome[] = []
    const persist = bindHostReceiptPersistence({
      sink: sinkOf(confirms),
      factLog: oobLog('authenticated'),
      secrets: [],
    })
    assert.equal(persist(receipt({ oobEventIds: [OOB_ID, 'oob:forged:1'] })), null)
    assert.equal(confirms.length, 0)
  })
})

const OOB_SCRIPT = `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: inert } }))
  await kovo.probe(() => kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: live } }))
`

/** A 127.0.0.1 preview endpoint that fetches any absolute URL server-side and echoes it (the vulnerable fetcher). */
async function fetcherTarget(t: { after: (fn: () => Promise<void>) => void }): Promise<string> {
  const target = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      void (async () => {
        const url = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
        let fetched = ''
        // A few ms of server work keeps the loopback callback past the probe's own start millisecond.
        if (/^https?:\/\//.test(url)) {
          await new Promise(resolve => setTimeout(resolve, 5))
          fetched = await (await fetch(url, { signal: AbortSignal.timeout(2_000) })).text()
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true, preview: fetched }))
      })().catch(err => {
        if (!res.headersSent) res.statusCode = 500
        res.end(String(err))
      })
    })
  })
  await new Promise<void>(resolve => target.listen(0, '127.0.0.1', resolve))
  t.after(async () => {
    target.closeAllConnections()
    await new Promise<void>(resolve => target.close(() => resolve()))
  })
  return `http://127.0.0.1:${(target.address() as AddressInfo).port}`
}

describe('2-round seam threads the round receipts OOB ids into the persisted receipt', () => {
  it('kernel-cited round oobEventIds + host-resolved probe actor reach the persisted receipt', async t => {
    const narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(1_000)
    t.after(() => narrowed[Symbol.dispose]())
    const broker = new CanaryBroker()
    await broker.startListener({ host: '127.0.0.1', port: 0 })
    t.after(async () => {
      await broker.stopListener()
      broker.closeOob()
    })
    const origin = await fetcherTarget(t)
    const rt = await createSeamScanRuntime({
      target: origin,
      personas: {
        alice: {
          headers: { authorization: 'Bearer alice-oob-token' },
          tenant: 't-a',
          role: 'member',
        },
      },
      canaryBroker: broker,
    })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({ oracle: 'oob_custody', script: OOB_SCRIPT })
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint ?? ''}`)
    const rounds = (['round1', 'round2'] as const).map(
      k => out.receipt?.[k] as Record<string, unknown> | undefined,
    )
    const round = (rounds[1] ?? rounds[0])!
    for (const r of rounds) {
      if (r)
        assert.equal((r['oobEventIds'] as string[]).length, 1, 'each round cites its own callback')
    }
    // The persisted receipt threads every round's kernel-cited callback ids (round order, de-duplicated).
    const cited = [
      ...new Set(rounds.flatMap(r => (r?.['oobEventIds'] as string[] | undefined) ?? [])),
    ]

    const store = rt.cell.seam.storage
    assert.ok(store instanceof Store, 'the in-process seam persists into a real sqlite Store')
    const runId = rt.cell.run.id
    const db = new DatabaseSync(join(store.directory, 'kovo.sqlite'), { readOnly: true })
    const findings = db
      .prepare("SELECT finding FROM findings WHERE run_id = ? AND status = 'confirmed'")
      .all(runId)
      .map(r => JSON.parse(String(r.finding)) as { replaySpecId?: string; severity: string })
    db.close()
    assert.equal(findings.length, 1, 'one confirmed finding persisted')
    const finding = findings[0]!
    assert.ok(finding.replaySpecId, 'the finding cites its inline-verified replay spec')
    const proof = store.replaySpecProof(runId, finding.replaySpecId)
    const row = proof?.receipt
    assert.ok(row, 'the persisted replay spec carries the kernel custody receipt')
    assert.deepEqual(
      row.receipt.oobEventIds,
      cited,
      'persisted oobEventIds == kernel-cited round ids',
    )
    // Host-resolved actor of the decisive probe: the in-process cell declares alice's role label but no grant
    // `privilege`, so the bearer-authenticated probe is `unattested` (ambiguity fails closed to PR:L), never the
    // anonymous PR:N tier. The attested-privilege projection (`requiredRole`) is pinned over a real fact log above.
    assert.equal(row.receipt.actorTier, 'unattested', JSON.stringify(row.receipt))
    assert.equal(row.receipt.requiredRole, undefined)
    const cvss = confirmedCvssOf({
      kind: 'single_hop',
      vulnClass: String(round['vulnClass']),
      receipt: row,
      hostCustody: true,
    })
    assert.ok(cvss, `${String(round['vulnClass'])} has a calibrated profile`)
    assert.match(cvss.vector, /\/PR:L\//)
    assert.doesNotMatch(cvss.vector, /\/PR:N\//)
    assert.equal(finding.severity, cvss.severity, 'stored finding band == sink-calibrated band')
  })
})
