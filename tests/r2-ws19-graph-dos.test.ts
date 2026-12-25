/**
 * Static-snapshot abort propagation, and prototype-pollution ingress
 * regression tests (`WS-19` / Move D: R2-H-24, R2-C-2).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { ParamLocation } from '../src/domain.ts'
import { upsertSurfaceParam } from '../src/server/discovery/providers/phase0/surface-classifier.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import { UntrustedComputeAbortedError } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'

/** Wire-safety verdict of the ONE Phase-0 param write (a recording store; `true` = the row was persisted). */
function isUseful(name: string, location: ParamLocation): boolean {
  const storage = { upsertEndpointParam: () => undefined as never }
  return upsertSurfaceParam(storage, { runId: 'r', endpointId: 'e', name, location, source: 'test' })
}

describe('R2-H-24: buildStaticWorkspaceSnapshot abort propagation', () => {
  test('buildStaticWorkspaceSnapshot propagates AbortSignal cleanly', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ws19-snap-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    mkdirSync(join(dir, 'acme', 'svc'), { recursive: true })
    writeFileSync(
      join(dir, 'acme', 'svc', 'app.js'),
      "const app = express(); app.get('/api/ping', (req, res) => res.send('ok'));\n",
    )

    const aborted = new AbortController()
    aborted.abort()
    assert.throws(
      () => buildStaticWorkspaceSnapshot(dir, { signal: aborted.signal, retainSource: () => true }),
      err => err instanceof UntrustedComputeAbortedError,
    )

    const snap = buildStaticWorkspaceSnapshot(dir, { signal: new AbortController().signal, retainSource: () => true })
    assert.ok(snap.sourceByPath.get('acme/svc/app.js')?.includes('/api/ping'))
  })
})

describe('R2-C-2: Prototype-pollution dotted-path ingress rejected by the Phase-0 surface classifier', () => {
  test('rejects __proto__, constructor, prototype in dotted/bracketed parameter paths', () => {
    const evilNames = [
      '__proto__',
      'constructor',
      'prototype',
      '__proto__.allowLocalLab',
      'a.__proto__.polluted',
      'constructor.prototype.allowLocalLab',
      'user.constructor.prototype.isAdmin',
      'items[__proto__].x',
    ]
    for (const name of evilNames) {
      assert.equal(isUseful(name, 'json'), false, `isUseful must reject ${name}`)
    }
    assert.equal(isUseful('filter.name', 'json'), true)
    assert.equal(isUseful('filter.name', 'query'), false, 'dotted paths never travel in a query')
    assert.equal(({} as Record<string, unknown>).allowLocalLab, undefined)
    assert.equal(({} as Record<string, unknown>).polluted, undefined)
  })
})
