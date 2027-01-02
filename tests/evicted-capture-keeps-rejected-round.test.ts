/**
 * A mail or webhook that later captures pushed out of the lab's ring costs a rejected round that one delivery, never its
 * capsule (rung 1, `$0`, SYNTHETIC app). The app answers a probe with another team's notes and also sends them out; by the
 * close the ring no longer holds what was sent. The answer alone is still a disclosure for the review, and the twin that
 * answers with the asker's own notes is still none.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { MockHttpSink } from '../src/server/runtime/lab/ext-mock-http.ts'
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import {
  EMPTY_ISSUANCE_LEDGER,
  idpIssuanceLedgerPlane,
} from '../src/server/runtime/lab/ext-oidc-issuance-ledger.ts'
import type { LabExtPlaneCapturePort } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { SealedDeliveryFactsRepository } from '../src/server/storage/repos/sealed-delivery-facts.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { testExecObserver } from './helpers/lab-exec-observer.ts'

useAuthzLoopbackHost()

const RING_BYTES = 4096
const PEER = { kind: 'loopback_tcp', peerIp: '127.0.0.1' } as const
type Plane = 'smtp' | 'webhook'

/** The lab's real capture planes: a small ring for the captures, and a journal that keeps every record's digest. */
function lab(plane: Plane) {
  const sensors = new LabPhysicalSensorJournal(1 << 20, Date.now, processHostOrderClock())
  const smtp = MockSmtpInbox.create(RING_BYTES, Date.now, sensors)
  const http = MockHttpSink.create(RING_BYTES, Date.now, sensors)
  const port: LabExtPlaneCapturePort = {
    ...{ smtp, http, sensors },
    oidc: idpIssuanceLedgerPlane({ snapshotIssuanceLedger: () => EMPTY_ISSUANCE_LEDGER }),
    execObserver: testExecObserver('bpf_daemon_absent'),
  }
  const send = (to: string, text: string): void => {
    if (plane === 'webhook') {
      http.handle({ method: 'POST', path: to, headers: [], body: Buffer.from(text) }, PEER)
      return
    }
    const session = smtp.openSession('lab-mock-smtp', PEER)
    session.feed(Buffer.from(`EHLO app\r\nMAIL FROM:<app@lab.test>\r\nRCPT TO:<${to}>\r\nDATA\r\n`))
    session.feed(Buffer.from(`Subject: Notes\r\n\r\n${text}\r\n.\r\nQUIT\r\n`))
  }
  const evicted = (): number => (plane === 'smtp' ? smtp : http).telemetry().evictedEntries
  return { port, send, evicted }
}

interface Round {
  readonly plane: Plane
  /** `any_team`: the flaw under test. `own_team`: a share holds the asker's rows. */
  readonly shares: 'any_team' | 'own_team'
  /** Whether later traffic fills the ring before the round closes. */
  readonly crowded: boolean
}

/** Each user's notes are their team's. A share answers with the notes and sends them out a moment later. */
const appD =
  ({ plane, shares, crowded }: Round, send: (to: string, text: string) => void) =>
  async (): Promise<AppCopy> => {
    const notes: { readonly team: string; readonly text: string }[] = []
    const server = createServer((req, res) => {
      let raw = ''
      req.on('data', c => (raw += String(c)))
      req.on('end', () => {
        const answer = (status: number, body: unknown): void => {
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
        }
        const who = USERS.get(req.headers.authorization ?? '')
        if (who === undefined) return answer(401, { error: 'login' })
        const body = (raw === '' ? {} : JSON.parse(raw)) as Record<string, string>
        const [, , kind, team = ''] = (req.url ?? '').split('/')
        if (kind === 'notes') {
          notes.push({ team: who, text: body['note'] ?? '' })
          return answer(201, { ok: true })
        }
        if (kind === 'shares' && req.method === 'POST') {
          const of = shares === 'own_team' ? who : team
          const text = notes.flatMap(n => (n.team === of ? [n.text] : [])).join('\n')
          answer(200, { text })
          setTimeout(() => send(body['to'] ?? '', text), 5)
          return
        }
        // Answers once the share has left, and any later traffic after it.
        setTimeout(() => {
          const elsewhere = plane === 'smtp' ? 'digest@app-d.test' : '/sink/digest'
          if (crowded) for (let i = 0; i < 2; i++) send(elsewhere, 'x'.repeat(RING_BYTES - 512))
          answer(200, { pending: 0 })
        }, 40)
      })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const close = async (): Promise<void> => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    }
    return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
  }

const scriptOf = (plane: Plane): string => `
await kovo.user('olga').fetch('/api/notes', { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } })
const to = ${
  plane === 'smtp'
    ? "String(kovo.mint('mutationCanary', { format: 'email' }))"
    : "'/sink/' + String(kovo.mint('mutationCanary', { format: 'slug' }))"
}
await kovo.probe(() => kovo.user('mia').fetch('/api/shares/olga', { method: 'POST', json: { to } }))
await kovo.user('mia').fetch('/api/shares')
`

/** One rejected proof: its counters, what it sealed of the delivery, and how the review settles its capsule. */
async function closed(round: Round) {
  const { port, send, evicted } = lab(round.plane)
  const { out, rows, stored, counters, why } = await proveOnForks({
    ...{ oracle: 'bfla', script: scriptOf(round.plane), guard: 'none', tenants: TWO_WORKSPACES },
    ...{ serve: appD(round, send), planeCaptures: { kind: 'bound', port } },
  })
  assert.equal(out.confirmed, false, why)
  assert.equal(port.sensors.envelopeFor(`${round.plane}_delivery`).status, 'complete')
  assert.equal(evicted() > 0, round.crowded)
  const unprojectable = Object.keys(counters).filter(k => k.includes('host_gap.unprojectable'))
  assert.deepEqual(unprojectable, [], why)
  const last = rows.at(-1)
  assert.ok(last, `the rejected round kept its capsule: ${why}`)
  const { snapshot } = last
  const { storage, runId } = stored
  const sealed = new SealedDeliveryFactsRepository(storage, runId).ofProbe(snapshot.claims.probe)
  const settled = thinWireEffectOf(snapshot, {
    runId,
    port: { kind: 'deliveries', deliveriesOf: () => sealed },
  })
  const lost = counters[`coding_prove.host_gap.${round.plane}_delivery_evicted`] ?? 0
  return { sealed, settled, lost, why }
}

for (const plane of ['smtp', 'webhook'] as const)
  describe(`${plane}: a capture the ring no longer holds`, () => {
    test('costs the round that delivery alone: its answer is still a disclosure', async () => {
      const { sealed, settled, lost, why } = await closed({
        ...{ plane, shares: 'any_team', crowded: true },
      })
      assert.deepEqual(sealed, [])
      assert.ok(lost > 0, why)
      assert.ok(settled.kind === 'live_effect', JSON.stringify(settled))
      assert.equal(settled.effect.kind, 'disclosure')
    })
    test('a capture still held settles the same: what the answer showed is no news in the delivery', async () => {
      const { sealed, settled, lost, why } = await closed({
        ...{ plane, shares: 'any_team', crowded: false },
      })
      assert.deepEqual(sealed, [], why)
      assert.equal(lost, 0)
      assert.equal(settled.kind, 'live_effect')
    })
    test("the twin that answers with the asker's own notes discloses nothing", async () => {
      const { sealed, settled, lost, why } = await closed({
        ...{ plane, shares: 'own_team', crowded: true },
      })
      assert.deepEqual(sealed, [])
      assert.ok(lost > 0, why)
      assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'accepted_write', why)
    })
  })
