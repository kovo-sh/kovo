import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import {
  RUN_SAFETY_BUDGET_DEFAULTS,
  RUN_SAFETY_BUDGET_ENV_KEYS,
  RUN_SAFETY_BUDGET_HARD_CEILINGS,
} from '../src/server/run-safety-budgets.ts'
import {
  closeSharedUntrustedComputePool,
  runUntrustedTask,
  type SearchRepoWorkerResult,
} from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import {
  executeSearchRepoScan,
  resolveSearchRepoWorkerRequest,
} from '../src/server/runtime/sandbox/untrusted-compute-pool-search-repo.ts'

const OPERATOR_ENV: Readonly<Record<string, string>> = {
  [RUN_SAFETY_BUDGET_ENV_KEYS.searchRepoMaxFiles]: '2',
  [RUN_SAFETY_BUDGET_ENV_KEYS.searchRepoMaxBytes]: '65536',
  [RUN_SAFETY_BUDGET_ENV_KEYS.searchRepoDeadlineMs]: '4000',
}

let repo = ''
const savedEnv = new Map<string, string | undefined>()

function setOperatorEnv(values: Readonly<Record<string, string | undefined>> = OPERATOR_ENV): void {
  for (const [key, value] of Object.entries(values)) {
    if (!savedEnv.has(key)) savedEnv.set(key, process.env[key])
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
}

function restoreOperatorEnv(): void {
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  savedEnv.clear()
}

const baseRequest = () => ({
  realTarget: repo,
  relPosix: '',
  query: 'needle',
  regex: false,
  caseSensitive: true,
  maxMatches: 50,
})

before(() => {
  repo = mkdtempSync(join(tmpdir(), 'kovo-search-budget-'))
  mkdirSync(join(repo, 'src'))
  for (const name of ['a', 'b', 'c', 'd', 'e']) {
    writeFileSync(join(repo, 'src', `${name}.ts`), `const needle_${name} = 1\n`)
  }
})

after(async () => {
  restoreOperatorEnv()
  rmSync(repo, { recursive: true, force: true })
  await closeSharedUntrustedComputePool()
})

describe('search_repo budgets resolved on the host', () => {
  test('operator env overrides are stamped into the request payload', () => {
    setOperatorEnv()
    try {
      const resolved = resolveSearchRepoWorkerRequest(baseRequest())
      assert.equal(resolved.maxFiles, 2)
      assert.equal(resolved.maxBytes, 65_536)
      assert.equal(resolved.deadlineMs, 4_000)
    } finally {
      restoreOperatorEnv()
    }
  })

  test('registry defaults apply when no operator override is set', () => {
    setOperatorEnv(Object.fromEntries(Object.keys(OPERATOR_ENV).map(key => [key, undefined])))
    const resolved = (() => {
      try {
        return resolveSearchRepoWorkerRequest(baseRequest())
      } finally {
        restoreOperatorEnv()
      }
    })()
    assert.equal(resolved.maxFiles, RUN_SAFETY_BUDGET_DEFAULTS.searchRepoMaxFiles)
    assert.equal(resolved.maxBytes, RUN_SAFETY_BUDGET_DEFAULTS.searchRepoMaxBytes)
    assert.equal(resolved.deadlineMs, RUN_SAFETY_BUDGET_DEFAULTS.searchRepoDeadlineMs)
  })

  test('per-call overrides stay clamped to the registered hard ceilings', () => {
    const resolved = resolveSearchRepoWorkerRequest({ ...baseRequest(), maxFiles: 10_000_000 })
    assert.equal(resolved.maxFiles, RUN_SAFETY_BUDGET_HARD_CEILINGS.searchRepoMaxFiles)
  })

  test('non-object payloads are rejected before dispatch', () => {
    assert.throws(() => resolveSearchRepoWorkerRequest(null), TypeError)
    assert.throws(() => resolveSearchRepoWorkerRequest('needle'), TypeError)
  })
})

describe('search_repo scanner uses only host-resolved budgets', () => {
  test('a resolved maxFiles of 2 truncates the walk after two files with telemetry', () => {
    setOperatorEnv()
    const request = (() => {
      try {
        return resolveSearchRepoWorkerRequest(baseRequest())
      } finally {
        restoreOperatorEnv()
      }
    })()
    const result = executeSearchRepoScan(request)
    assert.equal(result.filesScanned, 2)
    assert.equal(result.truncated, true)
    assert.equal(result.truncationReason, 'max_files')
    assert.equal(result.maxFiles, 2)
    assert.equal(result.matchCount, 2)
  })

  test('a request without resolved budgets fails closed', () => {
    assert.throws(
      () => executeSearchRepoScan(baseRequest()),
      /search_repo_budget_unresolved: deadlineMs/,
    )
    const resolved = resolveSearchRepoWorkerRequest(baseRequest())
    for (const bad of [
      0,
      -1,
      1.5,
      Number.NaN,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.searchRepoMaxFiles + 1,
    ]) {
      assert.throws(
        () => executeSearchRepoScan({ ...resolved, maxFiles: bad }),
        /search_repo_budget_unresolved: maxFiles/,
      )
    }
  })
})

describe('search_repo budgets cross the empty-env worker boundary', () => {
  test('an operator maxFiles override set on the host reaches the worker thread', async () => {
    setOperatorEnv()
    try {
      const result = await runUntrustedTask<SearchRepoWorkerResult>('search_repo', baseRequest())
      assert.equal(result.maxFiles, 2)
      assert.equal(result.maxBytes, 65_536)
      assert.equal(result.deadlineMs, 4_000)
      assert.equal(result.filesScanned, 2)
      assert.equal(result.truncationReason, 'max_files')
    } finally {
      restoreOperatorEnv()
    }
  })
})
