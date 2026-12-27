/**
 * Council #53 Move 2 (SE-53-07) prove-host tenancy wiring guard (<5s, pure host selectors + 127.0.0.1 loopback twins):
 *   a) every run-wide prior-grant candidate and every settling-round exchange carries the host fact log's own `seq`
 *      (`factLogSeq`); a forged / disagreeing exchange id carries none, and the
 *      candidate set stays run-wide (an earlier round of the same proof is never excluded);
 *   b) CFVC: an attributed formatted (`slug`) victimCanary enters the kernel ledger as a `victim_seed` stamped with its
 *      host draw (the kernel's seed bar + pre-birth custody read it); bound as the baseline id it is never also a seed;
 *   c) a delete-mode probe gets its same-object anonymous control on the wire BEFORE the destructive probe, with the
 *      victim id intact: the vulnerable twin confirms, the clean twin rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ProveEvidenceBinding } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { roundRunAxisStamps } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  hostMintLedgerOf,
  type ProveCanaryMint,
  type OwnerBaselineBinding,
} from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const ORIGIN = 'http://127.0.0.1:1'
const dir = {
  personaInfoOf: (p: string) => ({ tenant: p === 'org_a' ? 'tenant-a' : 'tenant-b', role: null }),
  credentialFingerprintOf: (p: string) => `fp-${p}`,
}

function runLog(): ProveEvidenceBinding {
  const factLog = new HostFactLog({})
  const rec = (exchangeId: string, actor: string, path: string, sessionId: string | null) =>
    factLog.recordExchange({
      exchangeId,
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: path,
      status: 200,
      actor,
      actorTenant: dir.personaInfoOf(actor).tenant,
      sessionId,
    })
  rec('r1-share', 'org_a', '/api/share', 'r1:1')
  rec('sibling', 'org_b', '/api/other', null)
  rec('r2-probe', 'org_b', '/api/notes/1', 'r2:1')
  return { kind: 'recorded', factLog, recordedIds: new Set() }
}

describe('a) host fact-log stamps ride run-wide prior grants and round exchanges', () => {
  it('stamps factLogSeq and keeps an earlier round of the same proof (run-wide)', () => {
    const evidence = runLog()
    const { priorRunGrants } = provePriorRunGrantsWithCustody(
      evidence,
      [{ exchangeId: 'r2-probe' }],
      dir,
    )
    assert.deepEqual(
      priorRunGrants.map(g => [g.exchangeId, g.factLogSeq]),
      [
        ['r1-share', 1],
        ['sibling', 2],
      ],
    )
  })

  it('a round exchange is stamped only when its fact agrees on method / origin / path', () => {
    const evidence = runLog()
    const probe = { exchangeId: 'r2-probe', method: 'post', origin: ORIGIN, path: '/api/notes/1' }
    const tick = { sentOrder: 1, doneOrder: 2 }
    const unattested = { stateUniverse: { kind: 'unattested' } }
    const unstamped = { sentOrder: null, doneOrder: null, ...unattested }
    assert.equal(roundRunAxisStamps(evidence, probe, tick).factLogSeq, 3)
    assert.deepEqual(
      roundRunAxisStamps(evidence, { ...probe, path: '/api/notes/2' }, tick),
      unstamped,
    )
    assert.deepEqual(
      roundRunAxisStamps(evidence, { ...probe, exchangeId: 'forged' }, tick),
      unstamped,
    )
    assert.deepEqual(roundRunAxisStamps({ kind: 'unbound', reason: 'unit' }, probe, tick), {
      ...tick,
      ...unattested,
    })
  })
})

describe('b) CFVC: an attributed formatted victimCanary binds as a kernel victim_seed with its host draw', () => {
  it('the ledger records the seed with its formatted draw, and drops it when it IS the bound baseline id', () => {
    const slug = '3f9a1c7e5b2d4086a1e9c3b75d20f4e8'
    const canaries: ProveCanaryMint[] = [
      {
        handle: slug,
        kind: 'victimCanary',
        plaintext: slug,
        format: 'slug',
        ownerPersona: 'org_a' as ProveCanaryMint['ownerPersona'],
        ownerTenant: 'tenant-a',
        mintedInExchangeId: 'create',
        mintedSeq: 1,
      },
    ]
    assert.deepEqual(hostMintLedgerOf(canaries, null), [
      {
        canary: slug,
        ownerPersona: 'org_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'create',
        mintedSeq: 1,
        draw: { kind: 'formatted_mint', format: 'slug' },
      },
    ])
    // Bound as the read baseline id (a probe-addressed slug): the baseline record only, never a shadowing seed.
    const baseline: OwnerBaselineBinding<RecordedProveExchange> = {
      canary: slug,
      anchor: { exchangeId: 'read', seq: 2 } as RecordedProveExchange,
      ownerPersona: canaries[0]!.ownerPersona!,
      ownerTenant: 'tenant-a',
      draw: { kind: 'formatted_mint', format: 'slug' },
    }
    assert.deepEqual(
      hostMintLedgerOf(canaries, baseline).map(m => [m.canary, m.purpose]),
      [[slug, 'victim_baseline_id']],
    )
  })
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Notes API: `vulnerable` lets any tenant read / delete any note; `clean` enforces ownership. Anonymous: 401. */
async function startNotesApp(clean: boolean) {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const wire: string[] = []
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    const url = new URL(req.url ?? '/', 'http://loopback')
    wire.push(`${tenant ?? 'anon'} ${req.method} ${url.pathname}`)
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
      const note = { id: randomUUID(), tenant, body }
      notes.set(note.id, note)
      return send(res, 201, note)
    }
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (clean && note.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
    if (req.method === 'DELETE') {
      notes.delete(note.id)
      return send(res, 200, { deleted: note.id })
    }
    return send(res, 200, note)
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  const prove = (script: string, mode: 'read' | 'delete') =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { prove, wire }
}

describe('c) loopback twins (0 FP)', () => {
  it('c) delete mode: the anonymous same-object control precedes the destructive probe', async () => {
    const script = `
      const canary = kovo.mint('victimCanary');
      const created = (await (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: canary } }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
      kovo.bind({ beforeRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id }) });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'DELETE', url: '/api/notes/' + created.id }) });
      kovo.bind({ afterRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id }) });
    `
    const vulnerableApp = await startNotesApp(false)
    const vulnerable = await vulnerableApp.prove(script, 'delete')
    assert.equal(vulnerable.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable))
    // Every proof round: the anon DELETE of the same object hits the wire right before the cross-tenant probe.
    const wire = vulnerableApp.wire
    const probes = wire.flatMap((l, i) => (l.startsWith('tenant-b DELETE ') ? [i] : []))
    assert.ok(probes.length >= 1, wire.join('\n'))
    for (const i of probes) {
      assert.equal(wire[i - 1], wire[i]!.replace(/^tenant-b/, 'anon'), wire.join('\n'))
    }
    const clean = await (await startNotesApp(true)).prove(script, 'delete')
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })
})
