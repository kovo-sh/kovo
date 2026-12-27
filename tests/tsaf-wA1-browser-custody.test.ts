/**
 * Rung-1 (<5s, no mocks of Kovo seams): a failed browser / sign-in custody step reaches its reader as a typed arm.
 *   - the C-8 attestor's install receipt is `attached | failed`, rides its snapshot, and decides `bindingInstalled`;
 *   - 0 FP: a clean twin on a page the binding never reached is no clean twin (single-hop settlement and chain pivot),
 *     while the same round with an installed binding still confirms;
 *   - a sign-in snapshot names every storage plane it could not read, and a refresh never empties a stored one;
 *   - a best-effort step reports its failure, and stays silent only when its target was already gone.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  AuthBrowserContext,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import {
  carryUnreadPlanes,
  readContextStorageState,
} from '../src/server/boundary/auth/context-storage-state.ts'
import { reportCustodyFailure } from '../src/server/boundary/browser/browser-custody-failure.ts'
import { NO_PRIOR_NONCES } from '../src/server/boundary/browser/scoped-browser-nonce-ledger.ts'
import { createHostExecutionAttestor } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightStorageState } from '../src/server/boundary/custody/vault-types.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import type { RuntimeBrowserBindingAttachment } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { PAYLOAD, composites, runPivot } from './helpers/chain-browser-pivot-harness.ts'
import { liveRound } from './helpers/live-witness-round.ts'
import { FakeCdpBrowserPage } from './helpers/scoped-browser-port-fake.ts'

const APP = requireCanonicalOrigin('https://app-a.example')
const DEAF: RuntimeBrowserBindingAttachment = {
  kind: 'failed',
  reason: 'install_rejected',
  detail: 'session closed',
}

const newAttestor = () =>
  createHostExecutionAttestor({
    now: Date.now,
    expectedOrigin: APP,
    priorNonces: NO_PRIOR_NONCES,
  })

describe('C-8 install receipt', () => {
  it('names why a page was not armed, and the snapshot carries the same receipt', async t => {
    t.mock.method(console, 'warn', () => undefined)
    for (const mode of ['absent', 'throws'] as const) {
      const attestor = newAttestor()
      const page = new FakeCdpBrowserPage({ url: APP, securityOrigin: APP }, mode).page()
      const receipt = await attestor.attachToPage(page)
      assert.equal(receipt.kind === 'failed' && receipt.reason, 'no_cdp_session', mode)
      assert.deepEqual(attestor.snapshot().binding, receipt, mode)
    }
    const rejecting = newAttestor()
    const session = { on: () => undefined, send: () => Promise.reject(new Error('gone\nlog')) }
    const receipt = await rejecting.attachToCdp(session, 'page')
    assert.deepEqual(receipt, { kind: 'failed', reason: 'install_rejected', detail: 'gone' })
    assert.deepEqual(rejecting.snapshot().binding, receipt)
  })

  it('reads never_attached before any install, attached after one, and a popup never speaks for the page', async () => {
    const attestor = newAttestor()
    const session = { on: () => undefined, send: async () => ({}) }
    await attestor.attachToCdp(session, 'popup')
    const before = attestor.snapshot().binding
    assert.equal(before.kind === 'failed' && before.reason, 'never_attached')
    await attestor.attachToCdp(session, 'page')
    assert.deepEqual(attestor.snapshot().binding, { kind: 'attached' })
  })
})

describe('browser_exec settles on the observed install, never an assumed one', () => {
  const round = (twin?: RuntimeBrowserBindingAttachment, probe?: RuntimeBrowserBindingAttachment) =>
    liveRound([], 0, undefined, {
      manualTwin: { persona: 'bob', when: 'before_write', ...(twin ? { binding: twin } : {}) },
      manualProbe: { persona: 'bob', calls: 1, ...(probe ? { binding: probe } : {}) },
    })

  it('confirms when both pages were armed (TP)', async () => {
    const { out } = await round()
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  it('rejects a silent clean twin whose binding never installed (0 FP)', async () => {
    const { out } = await round(DEAF)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'clean_twin_binding_absent')
  })

  it('rejects a probe whose binding never installed, naming the install failure', async () => {
    const { out } = await round(undefined, DEAF)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'probe_binding_absent')
    assert.match(out.hint ?? '', /bindingInstall=install_rejected \(session closed\)/)
  })

  it('a chain pivot has no pre-plant clean twin on a page the binding never reached (0 FP)', async () => {
    const script = `
      kovo.chain()
      const n = kovo.mint('browserExecNonce')
      await kovo.browser.visit('root', '/notes/100', { attestationNonce: n, role: 'control' })
      const w = await kovo.user('alice').fetch('/notes', { method: 'POST', json: { text: ${PAYLOAD('n')} } })
      kovo.hop(w)
      await kovo.browser.visit('root', '/notes/' + (await w.json()).id, { attestationNonce: n, role: 'probe' })
    `
    const armed = await runPivot('raw', script)
    assert.equal(composites(armed.kernelCalls).length, 1, 'the armed twin builds the composite')
    const deaf = await runPivot('raw', script, DEAF)
    assert.equal(composites(deaf.kernelCalls).length, 0)
    assert.equal(deaf.out.confirmed, false)
  })
})

describe('sign-in storage custody', () => {
  const entry = (name: string) => [{ name, value: `${name}-value` }]
  const context: Pick<AuthBrowserContext, 'storageState'> = {
    storageState: async () => ({
      cookies: [],
      origins: [{ origin: APP, localStorage: entry('fresh') }],
    }),
  }
  const pageOf = (evaluate: () => Promise<unknown>): Pick<AuthBrowserPage, 'evaluate' | 'url'> => ({
    url: () => `${APP}/home`,
    evaluate: evaluate as AuthBrowserPage['evaluate'],
  })
  const prior: PlaywrightStorageState = {
    cookies: [],
    origins: [{ origin: APP, localStorage: entry('old'), sessionStorage: entry('held') }],
  }

  it('an unread sessionStorage is named, and a refresh keeps the stored plane', async t => {
    t.mock.method(console, 'warn', () => undefined)
    const crashed = pageOf(() => Promise.reject(new Error('Execution context destroyed')))
    const read = await readContextStorageState(context, crashed)
    assert.deepEqual(read.unread, [
      {
        plane: 'session_storage',
        scope: 'origin',
        origin: APP,
        detail: 'Execution context destroyed',
      },
    ])
    const [own] = carryUnreadPlanes(read, prior, APP).origins
    assert.deepEqual(own?.sessionStorage, entry('held'))
    assert.deepEqual(own?.localStorage, entry('fresh'), 'a plane that was read always wins')
  })

  it('an empty sessionStorage that WAS read stays empty (clean twin)', async () => {
    const read = await readContextStorageState(
      context,
      pageOf(async () => ({})),
    )
    assert.deepEqual(read.unread, [])
    assert.equal(carryUnreadPlanes(read, prior, APP).origins[0]?.sessionStorage, undefined)
  })
})

it('a best-effort step reports its scrubbed failure and stays silent only for a target already gone', t => {
  const warn = t.mock.method(console, 'warn', () => undefined)
  const gone = Object.assign(new Error('Target page has been closed'), {
    name: 'TargetClosedError',
  })
  assert.equal(reportCustodyFailure('route_abort')(gone), undefined)
  assert.equal(warn.mock.callCount(), 0)
  const scrub = (text: string) => text.replaceAll('s3cret', '[redacted]')
  reportCustodyFailure('cookie_mirror', scrub)(new Error('bad cookie s3cret\ncall log: /?t=x'))
  assert.deepEqual(JSON.parse(String(warn.mock.calls[0]?.arguments[0])), {
    ...{ type: 'browser.custody.failed', op: 'cookie_mirror', detail: 'bad cookie [redacted]' },
  })
})
