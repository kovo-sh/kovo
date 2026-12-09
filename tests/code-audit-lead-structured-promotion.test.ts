/**
 * Code-audit lead promotion reads structured fields only (kind / data.subkind / data.source / disposition enums /
 * mounted repos / taxonomy vulnClass) and fails closed when that structure is absent. Hermetic, no store or network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  confirmedCategoryFamily,
  isPromotableCodeAuditFact,
  structuredCoverageKey,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  hasActiveSourceAuditContext,
  isClosedOrRefutedAuditFact,
} from '../src/server/orchestration/planner/greybox-coverage.ts'
import type { Store } from '../src/server/store.ts'

const suspect = (
  data: Record<string, unknown>,
  extra: { kind?: string; summary?: string; tainted?: boolean } = {},
) => ({
  kind: extra.kind ?? 'policy_gap',
  summary: extra.summary ?? 'Suspect',
  tainted: extra.tainted ?? false,
  data: {
    subkind: 'code_audit_suspect',
    file: 'svc/a.ts',
    line: 10,
    routeOrAction: '/api/v1/items/:id',
    ...data,
  },
})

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

describe('isClosedOrRefutedAuditFact reads structured closure only', () => {
  test('closure booleans close', () => {
    for (const data of [
      { closed: true },
      { ruledOut: true },
      { vulnerable: false },
      { confirmedSafe: true },
    ])
      assert.equal(isClosedOrRefutedAuditFact({ data }), true, JSON.stringify(data))
  })

  test('closed dispositions and unrecognized recorded dispositions fail closed', () => {
    for (const status of [
      'ruled_out',
      'Ruled-Out',
      'benign',
      'refuted',
      'confirmed_safe',
      'reviewed: guarded upstream',
    ])
      assert.equal(isClosedOrRefutedAuditFact({ data: { status } }), true, status)
    assert.equal(isClosedOrRefutedAuditFact({ data: { verdict: 'hardened' } }), true)
    assert.equal(isClosedOrRefutedAuditFact({ data: { resolution: 'not reproducible' } }), true)
  })

  test('open dispositions and absent dispositions stay open', () => {
    for (const status of [
      'open',
      'Suspected',
      'unverified',
      'needs-verification',
      'vulnerable',
      '  ',
    ])
      assert.equal(isClosedOrRefutedAuditFact({ data: { status } }), false, status)
    assert.equal(isClosedOrRefutedAuditFact({ data: {} }), false)
    assert.equal(isClosedOrRefutedAuditFact({ data: null }), false)
  })
})

describe('isPromotableCodeAuditFact promotes only structured code_audit_suspect leads', () => {
  test('explicit suspects by subkind or kind promote', () => {
    assert.equal(isPromotableCodeAuditFact(suspect({})), true)
    assert.equal(
      isPromotableCodeAuditFact({ kind: 'code_audit_suspect', data: { routeOrAction: '/s/1' } }),
      true,
    )
  })

  test('general facts never promote, whatever their prose says', () => {
    const general = {
      kind: 'policy_gap',
      summary: 'Missing ownership check: IDOR / cross-tenant read via downstream proxy webhook',
      data: {
        file: 'svc/a.ts',
        line: 3,
        endpoint: '/api/v1/a/b',
        sinkKind: 'webhook',
        hypothesis: 'auth bypass',
      },
    }
    assert.equal(isPromotableCodeAuditFact(general), false)
    assert.equal(isPromotableCodeAuditFact({ ...general, kind: 'note' }), false)
  })

  test('taint, unmounted source, engine source, non-defect subkind, and closure all fail closed', () => {
    assert.equal(isPromotableCodeAuditFact(suspect({}, { tainted: true })), false)
    assert.equal(isPromotableCodeAuditFact(suspect({}), { sourceMounted: false }), false)
    assert.equal(isPromotableCodeAuditFact(suspect({ source: 'deterministic_engine' })), false)
    assert.equal(
      isPromotableCodeAuditFact(
        suspect({ subkind: 'hop_checkpoint' }, { kind: 'code_audit_suspect' }),
      ),
      false,
    )
    assert.equal(isPromotableCodeAuditFact(suspect({ status: 'ruled_out' })), false)
    assert.equal(isPromotableCodeAuditFact(suspect({ outcome: 'looked fine after review' })), false)
    assert.equal(isPromotableCodeAuditFact(suspect({ ruledOut: true })), false)
  })
})

describe('hasActiveSourceAuditContext uses mounted repos, never worker titles', () => {
  const withDataDir = (fn: (dir: string) => void) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-src-ctx-'))
    try {
      fn(dir)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
  const codeAuditWorker = { phase: 'threat_model', title: 'Source-First Code Audit' }
  const storeFor = (directory: string) =>
    ({ directory, workerList: () => [codeAuditWorker] }) as unknown as Store
  const run = { id: 'run_ctx', projectId: 'proj_ctx' }

  test('explicit caller flag wins', () => {
    withDataDir(dir => {
      assert.equal(hasActiveSourceAuditContext(storeFor(dir), run, true), true)
      assert.equal(hasActiveSourceAuditContext(storeFor(dir), run, false), false)
    })
  })

  test('a threat_model worker titled as a code audit grants nothing without mounted repos', () => {
    withDataDir(dir => assert.equal(hasActiveSourceAuditContext(storeFor(dir), run), false))
  })

  test('a mounted repo grants source context', () => {
    withDataDir(dir => {
      mkdirSync(join(dir, 'repos', run.projectId, 'acme', 'shop'), { recursive: true })
      assert.equal(hasActiveSourceAuditContext(storeFor(dir), run), true)
    })
  })
})
