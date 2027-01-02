/**
 * What a run recorded beside the answers reaches the review of its open leads (rung 1, `$0`, SYNTHETIC app): a mail or webhook
 * that is the only proof of a lead, and a right the run itself gave away. Every test is one whole run (`reviewed-run.ts`) under
 * a model that convicts every case that shows an effect, so a safe twin that showed one would be a stored false finding.
 *
 * One lead alone is decided in the pass of the close, several are decided before it: both are run.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { connect } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import type { LabExternalEndpoint } from '../src/server/runtime/lab/lab-external-host.ts'
import { SealedDeliveryFactsRepository } from '../src/server/storage/repos/sealed-delivery-facts.ts'
import {
  NO_CHANGE_SEEN,
  reviewedRun,
  type AgentStep,
  type ScriptedApp,
} from './helpers/reviewed-run.ts'

const SOURCE = `export const exportNotes = (req, res) => queue(notes.filter(n => n.team === req.params.team))
export const listNotes = (req, res) => res.json(notes.filter(n => n.team === req.user.team))
`
const ACCOUNTS = {
  olga: { team: 'team-a', role: 'member' },
  mia: { team: 'team-b', role: 'member' },
} as const

const portOf = ({ loopback }: LabExternalEndpoint): number => {
  assert.ok(loopback)
  return loopback.port
}
/** As a mail library sends it: the text is an attached file, whose bytes never spell it. Ends once the server took it. */
async function mail(smtp: LabExternalEndpoint, to: string, text: string): Promise<void> {
  const type = 'Content-Type: text/csv\r\nContent-Transfer-Encoding: base64'
  const message = `Subject: Export\r\n${type}\r\n\r\n${Buffer.from(text).toString('base64')}\r\n.`
  const lines = ['EHLO app', 'MAIL FROM:<app@lab.test>', `RCPT TO:<${to}>`, 'DATA', message, 'QUIT']
  const socket = connect(portOf(smtp), '127.0.0.1')
  socket.on('data', () => {
    const line = lines.shift()
    if (line !== undefined) socket.write(`${line}\r\n`)
  })
  await once(socket, 'close')
}

/**
 * Notes belong to one user. `open`: the flaw under test, an export or a read of anybody's notes. `guarded`: an export holds the
 * asker's own, and a read needs a share. An export leaves a moment after its `202`.
 */
const appC =
  (twin: 'open' | 'guarded'): ScriptedApp =>
  ({ smtp, http }) => {
    const notes = new Map<string, string>()
    const readers = new Set<string>()
    const queue: Promise<unknown>[] = []
    return async ({ who, op, id, body: { note = '', to = '' } }) => {
      const text = notes.get(twin === 'open' ? id : who) ?? ''
      switch (op) {
        case 'POST notes':
          notes.set(who, note)
          return [201, { ok: true }]
        case 'POST shares':
          readers.add(`${to} reads ${who}`)
          return [201, { ok: true }]
        case 'GET notes':
          return twin === 'open' || readers.has(`${who} reads ${id}`)
            ? [200, { text: notes.get(id) ?? '' }]
            : [403, { error: 'forbidden' }]
        case 'POST mails':
          queue.push(delay(5).then(() => mail(smtp, to, text)))
          return [202, { queued: true }]
        case 'POST hooks': {
          const url = `http://127.0.0.1:${portOf(http)}${to}`
          const sent = { method: 'POST', body: JSON.stringify({ text }) }
          queue.push(delay(5).then(() => fetch(url, sent)))
          return [202, { queued: true }]
        }
        case 'GET queue': // answers once what was queued has left
          await Promise.all(queue)
          return [200, { pending: 0 }]
        default:
          return [404, { error: 'not_found' }]
      }
    }
  }

const proof = (steps: string) => ({
  oracle: 'bfla',
  script: `
const post = json => ({ method: 'POST', json })
await kovo.user('olga').fetch('/api/notes', post({ note: String(kovo.mint('victimCanary')) }))
${steps}`,
})
const MAILED = proof(`
const to = String(kovo.mint('mutationCanary', { format: 'email' }))
await kovo.probe(() => kovo.user('mia').fetch('/api/mails/olga', post({ to })))
await kovo.user('mia').fetch('/api/queue')`)
const POSTED = proof(`
const to = '/sink/' + String(kovo.mint('mutationCanary', { format: 'slug' }))
await kovo.probe(() => kovo.user('mia').fetch('/api/hooks/olga', post({ to })))
await kovo.user('mia').fetch('/api/queue')`)
/** In the guarded app the run itself gives the right: the live app refused the read, and a copy serves it after a share. */
const REFUSED = { who: 'mia', reads: '/api/notes/olga' }
const SHARED = proof(`
await kovo.user('olga').fetch('/api/shares', post({ to: 'mia' }))
await kovo.probe(() => kovo.user('mia').fetch('/api/notes/olga'))`)

const run = (t: TestContext, twin: 'open' | 'guarded', ...scripts: readonly AgentStep[]) =>
  reviewedRun(t, { app: appC(twin), accounts: ACCOUNTS, source: SOURCE, scripts })
type Run = Awaited<ReturnType<typeof run>>

/** The model is shown that the app sent `what` to an address of the prober, and the conviction rests on that one delivery. */
function restsOnDelivery({ storage, runId, asked }: Run, operation: string, what: string): void {
  const judged = storage
    .eventsAfter(runId, 0)
    .filter(e => e.kind === TIER2_JUDGED_EVENT.leadJudged && e.detail['operation'] === operation)
  assert.equal(judged.length, 1)
  const effect = judged[0]!.detail['effect'] as { readonly probeExchangeId: string }
  const { probeExchangeId } = effect
  const sealed = new SealedDeliveryFactsRepository(storage, runId).ofProbe(probeExchangeId)
  assert.equal(sealed.length, 1)
  const [delivery] = sealed
  const probe = storage.client.prepare('SELECT fork_id FROM broker_exchanges WHERE id = ?')
  assert.equal(delivery!.forkId, probe.get(probeExchangeId)?.['fork_id'], 'on the same copy')
  assert.deepEqual(effect, {
    ...{ kind: 'disclosure', probeExchangeId },
    bearing: { kind: 'principal', mint: 'counterparty' },
    carrier: { kind: 'sealed_delivery', delivery },
  })
  const line = `the application sent ${what}; it went to an address no other recorded request sent`
  const shown = asked.filter(body => body.includes(line))
  assert.equal(shown.length, 1, `one case shows ${what}`)
  assert.equal(shown[0]!.split('delivery the probe caused').length, 2)
  for (const id of [probeExchangeId, delivery!.forkId, delivery!.deliveryId])
    assert.ok(!shown[0]!.includes(id), 'no id of the host is shown')
}

/** The accepted writes alone are argued, `cases` of them: each is told as such, with no delivery, and none is convicted. */
function showsNoEffect({ judged, asked }: Run, cases: number): void {
  assert.equal(asked.length, cases)
  for (const body of asked) {
    assert.ok(body.includes(NO_CHANGE_SEEN))
    assert.ok(!body.includes('delivery the probe caused'))
  }
  assert.deepEqual(judged, [])
}

describe('what a run recorded reaches the review', { concurrency: true }, () => {
  test('one open lead, proved by a mail alone: judged', async t => {
    const r = await run(t, 'open', MAILED)
    assert.deepEqual(r.judged, ['POST /api/mails/olga'])
    restsOnDelivery(r, 'POST /api/mails/olga', 'a mail')
    assert.ok(!r.hints.join().includes('NOT yet sealed'), 'the agent hears that it is sealed')
  })

  test("CLEAN: one open lead, and the mail holds the asker's own notes", async t => {
    const r = await run(t, 'guarded', MAILED)
    assert.deepEqual(r.operations, ['POST /api/mails/olga'], 'there is a lead to review')
    showsNoEffect(r, 1)
    assert.ok(r.hints.join().includes('NOT yet sealed'))
  })

  const THREE = ['GET /api/notes/olga', 'POST /api/hooks/olga', 'POST /api/mails/olga']
  test('several open leads, two of them proved by a delivery alone: all judged', async t => {
    const r = await run(t, 'open', MAILED, POSTED, REFUSED, SHARED)
    assert.deepEqual(r.operations, THREE, r.hints.join('\n'))
    assert.deepEqual(r.judged, THREE)
    restsOnDelivery(r, 'POST /api/mails/olga', 'a mail')
    restsOnDelivery(r, 'POST /api/hooks/olga', 'an HTTP callback')
  })

  test('CLEAN: own notes alone are sent, and the run itself gave the right to read: no case shows an effect', async t => {
    const r = await run(t, 'guarded', MAILED, POSTED, REFUSED, SHARED)
    assert.deepEqual(r.operations, THREE, r.hints.join('\n'))
    showsNoEffect(r, 2)
    const settled = r.storage
      .eventsAfter(r.runId, 0)
      .filter(e => e.kind === TIER2_JUDGED_EVENT.settled)
    assert.deepEqual(
      settled.map(e => e.detail['outcomes']),
      [{ 'abstain.label_intentionally_open': 2, 'source_excluded.state_pollution': 1 }],
    )
  })
})
