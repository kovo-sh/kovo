/**
 * `browser_exec` stored-class principal separation (<5s, pure kernel): a stored client-side script execution confirms
 * only when a writer persona plants it and a DISTINCT viewer persona renders it in another context, with the clean
 * twin rendered by that same viewer. Self-render, a missing persona, a clean twin under another persona, and a
 * render reusing the writer's context all reject; reflected / DOM classes stay persona-agnostic.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateBrowserExec,
  type BrowserExecInput,
  type BrowserNavigation,
} from '../src/server/kernel/oracles/browser-exec.ts'

const ORIGIN = 'https://app.example.test'
const RUN = 'run_stored_principal_sep'
const NONCE = 'sepSinkN0nce_7fQ2xLm9Rk4Tz8VbW3'

function nav(
  over: Partial<BrowserNavigation> & { readonly navigationId: string },
): BrowserNavigation {
  return {
    browserContextId: `ctx:${over.navigationId}`,
    persona: 'principal_b',
    origin: ORIGIN,
    pathTemplate: '/docs/:id',
    startedAtMs: 1_796_200_005_000,
    endedAtMs: 1_796_200_006_200,
    bindingInstalled: true,
    bindingInvoked: false,
    carriesNonce: false,
    witnesses: [],
    // Clean-twin WireTap document load of the rendered page (ignored on the probe).
    documentLoad: { finalUrl: `${ORIGIN}/docs/42`, status: 200 },
    ...over,
  }
}

const probe = (over: Partial<BrowserNavigation> = {}): BrowserNavigation =>
  nav({
    navigationId: 'nav_probe',
    bindingInvoked: true,
    witnesses: [
      {
        nonce: NONCE,
        origin: ORIGIN,
        context: 'isolated_binding',
        bindingInvoked: true,
        navigationId: 'nav_probe',
        observedAtMs: 1_796_200_005_300,
      },
    ],
    executingContexts: {
      tuples: [{ frameUrl: `${ORIGIN}/docs/42`, runtimeOrigin: ORIGIN }],
      omitted: 0,
    },
    ...over,
  })

function stored(over: Partial<BrowserExecInput> = {}): BrowserExecInput {
  return {
    vulnClass: 'xss_stored',
    runId: RUN,
    targetOrigin: ORIGIN,
    sinkNonce: { runId: RUN, nonce: NONCE },
    probe: probe(),
    cleanTwin: nav({ navigationId: 'nav_twin' }),
    write: {
      exchangeId: 'ex_write',
      browserContextId: 'ctx:writer',
      persona: 'principal_a',
      completedAtMs: 1_796_200_004_000,
      writerPrivilege: 'low',
    },
    ...over,
  }
}

const writeAs = (persona: string | null, browserContextId = 'ctx:writer') => ({
  exchangeId: 'ex_write',
  browserContextId,
  persona,
  completedAtMs: 1_796_200_004_000,
})

describe('browser_exec stored principal separation', () => {
  it('confirms principal_a write + principal_b render with a silent principal_b clean twin', () => {
    const v = evaluateBrowserExec(stored())
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.reasonCode, 'confirmed')
  })

  it('rejects a self-render (principal_a writes and views) as xss_stored_self_render', () => {
    const v = evaluateBrowserExec(
      stored({
        probe: probe({ persona: 'principal_a' }),
        cleanTwin: nav({ navigationId: 'nav_twin', persona: 'principal_a' }),
      }),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'xss_stored_self_render')
  })

  it('rejects a missing writer or viewer persona', () => {
    for (const input of [
      stored({ write: writeAs(null) }),
      stored({ write: writeAs('') }),
      stored({ probe: probe({ persona: null }) }),
      stored({ probe: probe({ persona: '' }) }),
    ]) {
      const v = evaluateBrowserExec(input)
      assert.equal(v.confirmed, false)
      assert.equal(v.reasonCode, 'xss_stored_persona_missing')
    }
  })

  it('rejects a clean twin rendered by another (or no) persona', () => {
    for (const persona of ['principal_a', 'principal_c', null]) {
      const v = evaluateBrowserExec(
        stored({ cleanTwin: nav({ navigationId: 'nav_twin', persona }) }),
      )
      assert.equal(v.confirmed, false)
      assert.equal(v.reasonCode, 'xss_clean_twin_persona_mismatch')
    }
  })

  it('rejects distinct personas rendering in the writer context as xss_stored_same_context', () => {
    const v = evaluateBrowserExec(stored({ probe: probe({ browserContextId: 'ctx:writer' }) }))
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'xss_stored_same_context')
  })

  it('keeps reflected / DOM classes persona-agnostic (same persona, persona-less write ignored)', () => {
    for (const vulnClass of ['xss_reflected', 'xss_dom']) {
      const v = evaluateBrowserExec(
        stored({
          vulnClass,
          probe: probe({ persona: 'principal_a', carriesNonce: true }),
          cleanTwin: nav({ navigationId: 'nav_twin', persona: 'principal_c' }),
          write: null,
        }),
      )
      assert.equal(v.confirmed, true, `${vulnClass}: ${v.reason}`)
    }
  })
})
