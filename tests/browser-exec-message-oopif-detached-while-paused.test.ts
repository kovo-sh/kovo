/**
 * An OOPIF removed while its witness is still being installed was never resumed, so no script of it ran: the message log
 * stays `complete`. One that ran, or may have run, without the witness still leaves it `partial`. The real bus and frame
 * witness consume CDP events here; only the CDP transport is faked.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { attachCdpWitnessBus } from '../src/server/boundary/browser/browser-witness-cdp.ts'
import {
  attachCrossSiteCdpWitness,
  type CrossSiteWitnessExecution,
} from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import { createHostExecutionAttestor } from '../src/server/boundary/browser/scoped-browser-attestor.ts'

const URL_ = 'https://app.example.test/embed'
type Params = Record<string, unknown>
/** What the child does with one command: answer it, refuse it, or be removed before it answers. */
type Outcome = 'answer' | 'refuse' | 'detach'

/** The real witness of a page whose one OOPIF attached; resolves once that attach settled. */
async function witnessedPage(
  waitingForDebugger: boolean,
  onCommand: (method: string) => Outcome,
  execution: CrossSiteWitnessExecution = { kind: 'unarmed' },
) {
  const listeners = new Map<string, (p: unknown) => void>()
  const emit = (event: string, params: Params) => listeners.get(event)?.(params)
  const commands: string[] = []
  const frame = (id: string, url: string) => ({ frameTree: { frame: { id, url } } })
  const detach = () => emit('Target.detachedFromTarget', { sessionId: 'S-1' })
  let gone = false
  const cdp = {
    send: async (method: string, params: Params = {}) => {
      if (method === 'Page.getFrameTree') return frame('F-0', 'https://embedder.example.test/')
      if (method !== 'Target.sendMessageToTarget') return {}
      if (gone) throw new Error('No session with given id')
      const command = JSON.parse(String(params['message']))
      commands.push(command.method)
      const outcome = onCommand(command.method)
      if (outcome === 'detach') {
        gone = true
        queueMicrotask(detach)
        return {}
      }
      const answer =
        outcome === 'refuse'
          ? { error: { message: 'refused' } }
          : { result: command.method === 'Page.getFrameTree' ? frame('F-1', URL_) : {} }
      queueMicrotask(() =>
        emit('Target.receivedMessageFromTarget', {
          sessionId: 'S-1',
          message: JSON.stringify({ id: command.id, ...answer }),
        }),
      )
      return {}
    },
    on: (event: string, listener: (p: unknown) => void) => void listeners.set(event, listener),
  }
  const bus = await attachCdpWitnessBus(cdp, 'ctx-1', v => v, [])
  const witness = await attachCrossSiteCdpWitness(bus, execution)
  emit('Target.attachedToTarget', {
    sessionId: 'S-1',
    waitingForDebugger,
    targetInfo: { targetId: 'T-1', type: 'iframe', url: URL_ },
  })
  assert.deepEqual(await bus.attachesSettled(new AbortController().signal), { kind: 'settled' })
  return { witness, bus, commands, detach }
}

const on =
  (method: string, outcome: Outcome) =>
  (sent: string): Outcome =>
    sent === method ? outcome : 'answer'

const COMPLETE = { kind: 'complete', messages: [] }
const gapOf = (detail: string) => ({
  kind: 'partial',
  messages: [],
  gaps: [{ kind: 'frame_uninstrumented', targetId: 'T-1', url: URL_, detail }],
  omitted: 0,
})

for (const method of ['Page.enable', 'Runtime.addBinding'])
  test(`TP: an OOPIF detached while paused (at ${method}) leaves the log complete`, async () => {
    const { witness, bus, commands } = await witnessedPage(true, on(method, 'detach'))
    assert.ok(commands.includes(method))
    assert.ok(!commands.includes('Runtime.runIfWaitingForDebugger'))
    assert.deepEqual(witness.messageLog(), COMPLETE)
    assert.equal(witness.omitted(), 0)
    assert.equal(bus.wireLog().kind, 'lossless')
  })

test('TP: the same detach while the execution attestor is being installed', async () => {
  const attestor = createHostExecutionAttestor({
    nonce: 'kovo-nonce-0f1e2d3c4b5a69788796a5b4c3d2e1f0',
    expectedOrigin: 'https://app.example.test',
    priorNonces: { standingOf: () => null },
    now: () => 0,
  })
  const { witness } = await witnessedPage(true, on('Runtime.addBinding', 'detach'), {
    kind: 'armed',
    attestor,
  })
  assert.deepEqual(witness.messageLog(), COMPLETE)
})

test('0 FP: an OOPIF Chromium started on its own, detached mid-install, may have run unseen', async () => {
  const { witness } = await witnessedPage(false, on('Runtime.addBinding', 'detach'))
  assert.deepEqual(witness.messageLog(), gapOf('cross_site_oopif_detached'))
})

test('0 FP: an OOPIF that refused the witness, ran and was then detached keeps its gap', async () => {
  const { witness, commands, detach } = await witnessedPage(
    true,
    on('Runtime.addBinding', 'refuse'),
  )
  assert.ok(commands.includes('Runtime.runIfWaitingForDebugger'))
  detach()
  assert.deepEqual(witness.messageLog(), gapOf('{"message":"refused"}'))
})

test('0 FP: a resumed OOPIF detached while a later reader is being installed ran without it', async () => {
  let installs = 0
  const { bus } = await witnessedPage(true, method =>
    method === 'Runtime.addBinding' && ++installs > 2 ? 'detach' : 'answer',
  )
  const late = await attachCrossSiteCdpWitness(bus, { kind: 'unarmed' })
  assert.deepEqual(late.messageLog(), gapOf('cross_site_oopif_detached'))
})
