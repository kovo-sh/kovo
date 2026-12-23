/**
 * Live-page witness seal is bounded and the lease teardown always completes (`scoped-browser-live-attest.ts`,
 * `scoped-browser-attestor.ts` `settleShortBinding`, `scoped-browser-live-page-teardown.ts`).
 *
 * Hermetic (no Chromium): the REAL host C-8 attestor armed on a structural page whose `page.evaluate` and
 * `page.content()` never settle. With a short injected seal deadline the seal resolves fail closed (short alias
 * `collided`, `domHtml: null`) and the teardown still aborts the lifetime, closes the context and proxy, releases the
 * jar and resolves `closed`; a seal that throws still runs every teardown step and the error reaches the closer.
 */
import assert from 'node:assert/strict'
import { getEventListeners } from 'node:events'
import { describe, test } from 'node:test'

import type { PlaywrightLivePage } from '../src/server/boundary/browser/launch.ts'
import {
  createHostExecutionAttestor,
  NO_PRIOR_NONCES,
} from '../src/server/boundary/browser/scoped-browser-attestor.ts'
import {
  LiveExecAttestation,
  liveExecWitnessOf,
} from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import type { LiveNavCustody } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { tearDownLivePage } from '../src/server/boundary/browser/scoped-browser-live-page-teardown.ts'
import { readBeforeAbort } from '../src/server/boundary/browser/page-read-deadline.ts'

const NONCE = 'liveSealDeadlineNonce0123456789abcdef'
/** Injected test override of `LIVE_PAGE_SEAL_DEADLINE_MS`. */
const TEST_SEAL_DEADLINE_MS = 20

/** A structural page whose CDP binding installs but whose `evaluate` / `content()` never settle. */
function wedgedPage(): { page: PlaywrightLivePage; reads: string[] } {
  const reads: string[] = []
  const session = { send: async () => undefined, on: () => undefined }
  const page = {
    context: () => ({ newCDPSession: async () => session }),
    isClosed: () => false,
    url: () => 'http://127.0.0.1:9/feed',
    evaluate: () => {
      reads.push('evaluate')
      return new Promise<never>(() => undefined)
    },
    content: () => {
      reads.push('content')
      return new Promise<never>(() => undefined)
    },
  }
  return { page: page as unknown as PlaywrightLivePage, reads }
}

function armedLease(signal: AbortSignal): LiveExecAttestation {
  return new LiveExecAttestation({
    nonces: [NONCE],
    helpers: {
      createHostExecutionAttestor: opts =>
        createHostExecutionAttestor({ ...opts, priorNonces: NO_PRIOR_NONCES, now: Date.now }),
    },
    scrub: t => t,
    signal,
    sealDeadlineMs: TEST_SEAL_DEADLINE_MS,
  })
}

/** Records every teardown step the lease ran, in order. */
function recordingSteps(seal: () => Promise<void>) {
  const ran: string[] = []
  const lifetime = new AbortController()
  let markClosed!: () => void
  const closed = new Promise<void>(resolve => {
    markClosed = resolve
  })
  const steps = {
    seal,
    abortLifetime: () => {
      ran.push('abortLifetime')
      lifetime.abort(new DOMException('live page closed', 'AbortError'))
    },
    flushState: () => void ran.push('flushState'),
    closeContext: async () => void ran.push('closeContext'),
    closeProxy: async () => void ran.push('closeProxy'),
    releaseJar: () => void ran.push('releaseJar'),
    markClosed: () => {
      ran.push('markClosed')
      markClosed()
    },
  }
  return { steps, ran, lifetime, closed }
}

const ALL_STEPS = [
  'abortLifetime',
  'flushState',
  'closeContext',
  'closeProxy',
  'releaseJar',
  'markClosed',
]

describe('live-page witness seal deadline + guaranteed teardown', () => {
  test('a wedged page seals fail closed and the teardown completes every step', async () => {
    const { page, reads } = wedgedPage()
    const lease = armedLease(new AbortController().signal)
    await lease.attach(page)
    const custody = {} as LiveNavCustody
    lease.register(custody)
    const witness = liveExecWitnessOf(custody)
    assert.equal(witness.kind, 'armed')

    const { steps, ran, lifetime, closed } = recordingSteps(() => lease.sealBeforeClose())
    await tearDownLivePage(steps)
    await closed
    assert.deepEqual(ran, ALL_STEPS)
    assert.equal(lifetime.signal.aborted, true)
    assert.deepEqual(reads, ['evaluate'])

    if (witness.kind !== 'armed') return
    const snap = await witness.seal()
    assert.equal(snap.domHtml, null)
    assert.equal(snap.attestation.shortAlias.status, 'collided')
    assert.equal(snap.attestation.verified, false)
    assert.equal(snap.attestation.callbackCount, 0)
  })

  test('a lease signal already aborted fails the alias closed without reading the page', async () => {
    const { page, reads } = wedgedPage()
    const owner = new AbortController()
    const lease = armedLease(owner.signal)
    await lease.attach(page)
    const custody = {} as LiveNavCustody
    lease.register(custody)
    owner.abort()
    const witness = liveExecWitnessOf(custody)
    if (witness.kind !== 'armed') assert.fail('lease must be armed')
    const snap = await witness.seal()
    assert.deepEqual(reads, [])
    assert.equal(snap.domHtml, null)
    assert.equal(snap.attestation.shortAlias.status, 'collided')
  })

  test('a throwing seal still runs every teardown step and surfaces the error', async () => {
    const { steps, ran, closed } = recordingSteps(async () => {
      throw new Error('seal exploded')
    })
    await assert.rejects(tearDownLivePage(steps), /seal exploded/)
    await closed
    assert.deepEqual(ran, ALL_STEPS)
  })

  test('a throwing state flush or context close never strands the proxy, jar or closed promise', async () => {
    const { steps, ran, closed } = recordingSteps(async () => undefined)
    await assert.rejects(
      tearDownLivePage({
        ...steps,
        flushState: () => {
          ran.push('flushState')
          throw new Error('flush exploded')
        },
        closeContext: async () => {
          ran.push('closeContext')
          throw new Error('context close exploded')
        },
      }),
      /flush exploded/,
    )
    await closed
    assert.deepEqual(ran, ALL_STEPS)
  })

  test('readBeforeAbort maps a rejected read and leaves no abort listener behind', async () => {
    const ctl = new AbortController()
    const failed = await readBeforeAbort(() => Promise.reject(new Error('detached')), ctl.signal)
    assert.equal(failed.kind, 'failed')
    const read = await readBeforeAbort(async () => 'html', ctl.signal)
    assert.deepEqual(read, { kind: 'read', value: 'html' })
    assert.equal(getEventListeners(ctl.signal, 'abort').length, 0)
    const pending = readBeforeAbort(() => new Promise<never>(() => undefined), ctl.signal)
    ctl.abort()
    assert.deepEqual(await pending, { kind: 'aborted' })
  })
})
