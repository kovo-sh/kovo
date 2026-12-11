/**
 * Structured category family / coverage key, and the retired deferred code-audit suspect chain: unconverted
 * `code_audit_suspect` facts never hold the open-chain stop (nothing converts them into steps), and the dead
 * `greybox-coverage.ts` module stays deleted. Hermetic, no network.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import {
  confirmedCategoryFamily,
  openChainHoldForRun,
  structuredCoverageKey,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { Run, Store } from '../src/server/store.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

describe('confirmedCategoryFamily maps via the canonical taxonomy', () => {
  test('registered ids and aliases share their dedupe family', () => {
    for (const label of ['bola', 'idor', 'IDOR', 'broken_access_control', 'broken-access-control'])
      assert.equal(confirmedCategoryFamily(label), 'authorization', label)
    assert.equal(confirmedCategoryFamily('command_injection'), 'cmdi')
    assert.equal(confirmedCategoryFamily('cmdi'), 'cmdi')
    assert.equal(confirmedCategoryFamily('stored_xss'), 'xss')
    assert.equal(confirmedCategoryFamily('open_redirect'), 'open_redirect')
  })

  test('unregistered labels keep the engine intent family; substrings never classify', () => {
    assert.equal(confirmedCategoryFamily('workflow'), 'logic')
    assert.equal(confirmedCategoryFamily('traversal'), 'traversal')
    assert.equal(confirmedCategoryFamily('unknown'), 'unknown')
    assert.equal(confirmedCategoryFamily('xss in profile banner'), 'xss in profile banner')
  })

  test('structured coverage key collapses taxonomy aliases on the same target', () => {
    const base = { origin: 'https://app.example.test', method: 'get', route: 'GET /api/items/1' }
    assert.equal(
      structuredCoverageKey({ ...base, vulnClass: 'idor' }),
      structuredCoverageKey({ ...base, vulnClass: 'bola' }),
    )
    assert.notEqual(
      structuredCoverageKey({ ...base, vulnClass: 'idor' }),
      structuredCoverageKey({ ...base, vulnClass: 'sqli' }),
    )
  })
})

describe('open-chain stop hold ignores unconverted code-audit suspects', () => {
  const run = {
    id: 'run_hold',
    goalRevision: 1,
    createdAt: Date.now(),
    spentUsd: 0,
    budgetUsd: 10,
    spentRequests: 0,
    budgetRequests: 100,
  } as unknown as Run
  const suspectFact = {
    id: 'fact_s1',
    kind: 'code_audit_suspect',
    summary: 'Missing owner check on /api/items/:id',
    tainted: false,
    createdAt: 1,
    data: {
      subkind: 'code_audit_suspect',
      file: 'svc/a.ts',
      line: 3,
      routeOrAction: 'GET /api/items/:id',
    },
  }
  const storeWith = (steps: unknown[]) =>
    ({
      listFacts: (_runId: string, opts: { kind?: string }) =>
        opts.kind === 'code_audit_suspect' ? [suspectFact] : [],
      listChainSteps: () => steps,
      capabilityLedger: () => ({ listCausalEdges: () => [], getCapability: () => null }),
    }) as unknown as Store

  test('an open suspect with no converted step releases the queue', () => {
    assert.deepEqual(openChainHoldForRun(storeWith([]), run, { maxDurationMs: 600_000 }), {
      hold: false,
      reason: 'no_open_work',
    })
  })
})

describe('dead greybox-coverage module stays deleted', () => {
  test('the module file is gone and nothing under src/ or worker/ imports it', () => {
    assert.equal(
      existsSync(join(REPO_ROOT, 'src/server/orchestration/planner/greybox-coverage.ts')),
      false,
    )
    const offenders: string[] = []
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        if (name === 'node_modules') continue
        const full = join(dir, name)
        if (statSync(full).isDirectory()) walk(full)
        else if (
          /\.(?:ts|mts|tsx)$/.test(name) &&
          readFileSync(full, 'utf8').includes('greybox-coverage')
        )
          offenders.push(full)
      }
    }
    for (const root of ['src', 'worker'])
      if (existsSync(join(REPO_ROOT, root))) walk(join(REPO_ROOT, root))
    assert.deepEqual(offenders, [])
  })
})
