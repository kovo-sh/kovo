/**
 * Required seam ADTs (`seam-contracts.ts`): every variant of `RunTimeHorizon`, `TargetMode`, `RunBrowserPort` and
 * `RunRepoPort` resolves from the live seam fields, consumers switch exhaustively (`assertNever` throws on an
 * out-of-contract value), and the ONE canonical test factory only builds legal, internally consistent seams.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  assertNever,
  horizonEngineBounds,
  resolveCodingSwarmSeamContract,
  seamContractCounters,
  targetModeRepoRoot,
  type TargetMode,
} from '../src/server/engine/coding-swarm/seam-contracts.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import {
  createTestCodingSwarmSeam,
  seamFieldsFor,
  TEST_LIVE_BASE_URL,
} from './helpers/seam-test-factory.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

/** A seam that declares no plain deadline / signal pair. */
const UNDECLARED = { deadlineMs: null, signal: null } as const

const BROWSER: ScopedBrowserRuntime = {
  openLivePage: unexpectedRuntimeLivePage,
  visitPage: async () => {
    throw new Error('not launched')
  },
  runSession: async () => {
    throw new Error('not launched')
  },
}

describe('RunTimeHorizon', () => {
  it('bounded: deadline and signal travel together', () => {
    const signal = new AbortController().signal
    const c = resolveCodingSwarmSeamContract(
      { deadlineMs: 5_000, signal, browser: null },
      TEST_LIVE_BASE_URL,
    )
    assert.deepEqual(c.horizon, { kind: 'bounded', deadlineMs: 5_000, signal })
  })

  it('unbounded_test: names every missing half (a partial horizon is never "bounded")', () => {
    const none = resolveCodingSwarmSeamContract(
      { ...UNDECLARED, browser: null },
      TEST_LIVE_BASE_URL,
    )
    assert.deepEqual(none.horizon, {
      kind: 'unbounded_test',
      reason: 'seam declares no deadlineMs / signal',
    })
    const signalOnly = resolveCodingSwarmSeamContract(
      { deadlineMs: null, signal: new AbortController().signal, browser: null },
      TEST_LIVE_BASE_URL,
    )
    assert.deepEqual(signalOnly.horizon, {
      kind: 'unbounded_test',
      reason: 'seam declares no deadlineMs',
    })
    const badDeadline = resolveCodingSwarmSeamContract(
      { deadlineMs: Number.NaN, signal: new AbortController().signal, browser: null },
      TEST_LIVE_BASE_URL,
    )
    assert.equal(badDeadline.horizon.kind, 'unbounded_test')
  })
})

describe('horizonEngineBounds (engine config projection)', () => {
  it('bounded hands over both halves; unbounded_test never drops a declared half', () => {
    const signal = new AbortController().signal
    const bounded = { kind: 'bounded', deadlineMs: 7, signal } as const
    assert.deepEqual(horizonEngineBounds(bounded, UNDECLARED), { deadlineMs: 7, signal })
    const partial = { kind: 'unbounded_test', reason: 'unit_test' } as const
    assert.deepEqual(horizonEngineBounds(partial, { deadlineMs: 9, signal: null }), {
      deadlineMs: 9,
      signal: undefined,
    })
    assert.deepEqual(horizonEngineBounds(partial, { deadlineMs: null, signal }), {
      deadlineMs: undefined,
      signal,
    })
    assert.deepEqual(horizonEngineBounds(partial, { deadlineMs: -1, signal: null }), {
      deadlineMs: undefined,
      signal: undefined,
    })
  })
})

describe('TargetMode + RunRepoPort', () => {
  it('whitebox: a mounted repo (trimmed) under container /repos', () => {
    const c = resolveCodingSwarmSeamContract(
      { ...UNDECLARED, browser: null, v9RepoDir: ' /tmp/app ' },
      TEST_LIVE_BASE_URL,
    )
    assert.deepEqual(c.repo, { kind: 'mounted', repoRoot: '/tmp/app', containerPath: '/repos' })
    assert.deepEqual(c.targetMode, {
      kind: 'whitebox',
      repoRoot: '/tmp/app',
      liveBaseUrl: TEST_LIVE_BASE_URL,
    })
    assert.equal(targetModeRepoRoot(c.targetMode), '/tmp/app')
  })

  it('blackbox: no / blank repo dir is an explicit absence', () => {
    for (const v9RepoDir of [undefined, null, '', '   ']) {
      const c = resolveCodingSwarmSeamContract(
        { ...UNDECLARED, browser: null, v9RepoDir },
        TEST_LIVE_BASE_URL,
      )
      assert.deepEqual(c.repo, { kind: 'absent_blackbox' })
      assert.deepEqual(c.targetMode, { kind: 'blackbox', liveBaseUrl: TEST_LIVE_BASE_URL })
      assert.equal(targetModeRepoRoot(c.targetMode), null)
    }
  })

  it('hybrid: reads its source root like whitebox', () => {
    const hybrid: TargetMode = { kind: 'hybrid', repoRoot: '/src', liveBaseUrl: TEST_LIVE_BASE_URL }
    assert.equal(targetModeRepoRoot(hybrid), '/src')
  })
})

describe('RunBrowserPort', () => {
  it('available: the bound ScopedBrowser itself', () => {
    const c = resolveCodingSwarmSeamContract(
      { ...UNDECLARED, browser: BROWSER },
      TEST_LIVE_BASE_URL,
    )
    assert.equal(c.browser.kind, 'available')
    assert.equal(c.browser.kind === 'available' && c.browser.browser, BROWSER)
  })

  it('unavailable: a run composed without a browser names its reason', () => {
    const c = resolveCodingSwarmSeamContract({ ...UNDECLARED, browser: null }, TEST_LIVE_BASE_URL)
    assert.deepEqual(c.browser, { kind: 'unavailable', reason: 'disabled_by_config' })
  })
})

describe('exhaustive switching', () => {
  it('assertNever fails closed on an out-of-contract variant', () => {
    assert.throws(
      () => assertNever('bogus' as never, 'RunRepoPort'),
      /unhandled RunRepoPort variant: "bogus"/,
    )
    const rogue = { kind: 'greybox', liveBaseUrl: TEST_LIVE_BASE_URL } as unknown as TargetMode
    assert.throws(() => targetModeRepoRoot(rogue), /unhandled TargetMode variant/)
  })

  it('one structured counter per contract member', () => {
    const signal = new AbortController().signal
    const bounded = resolveCodingSwarmSeamContract(
      { deadlineMs: 1, signal, browser: BROWSER, v9RepoDir: '/r' },
      TEST_LIVE_BASE_URL,
    )
    assert.deepEqual(seamContractCounters(bounded), [
      'seam.horizon.bounded',
      'seam.target_mode.whitebox',
      'seam.browser.available',
      'seam.repo.mounted',
    ])
    assert.deepEqual(seamContractCounters(createTestCodingSwarmSeam()), [
      'seam.horizon.unbounded_test',
      'seam.target_mode.whitebox',
      'seam.browser.unavailable.unit_test',
      'seam.repo.mounted',
    ])
  })
})

describe('createTestCodingSwarmSeam (canonical factory)', () => {
  it('defaults to legal explicit variants', () => {
    const seam = createTestCodingSwarmSeam()
    assert.deepEqual(seam.horizon, { kind: 'unbounded_test', reason: 'unit_test' })
    assert.deepEqual(seam.browser, { kind: 'unavailable', reason: 'unit_test' })
    assert.deepEqual(seam.repo, {
      kind: 'mounted',
      repoRoot: SOURCE_REPO_DIR,
      containerPath: '/repos',
    })
    assert.deepEqual(seam.llm, { kind: 'live' })
  })

  it('derives the repo port from the target mode (no white-box target over an absent repo)', () => {
    for (const kind of ['whitebox', 'hybrid'] as const) {
      const seam = createTestCodingSwarmSeam({
        targetMode: { kind, repoRoot: '/repo', liveBaseUrl: TEST_LIVE_BASE_URL },
      })
      assert.deepEqual(seam.repo, { kind: 'mounted', repoRoot: '/repo', containerPath: '/repos' })
    }
  })

  it('round-trips through the live-seam projection', () => {
    const signal = new AbortController().signal
    const seam = createTestCodingSwarmSeam({
      horizon: { kind: 'bounded', deadlineMs: 42, signal },
      targetMode: { kind: 'whitebox', repoRoot: '/repo', liveBaseUrl: TEST_LIVE_BASE_URL },
      browser: { kind: 'available', browser: BROWSER },
    })
    const resolved = resolveCodingSwarmSeamContract(seamFieldsFor(seam), TEST_LIVE_BASE_URL)
    const { llm: _llm, ...contract } = seam
    assert.deepEqual(resolved, contract)
  })
})
