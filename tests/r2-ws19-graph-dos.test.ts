/**
 * Static-snapshot abort propagation, and prototype-pollution ingress
 * regression tests (`WS-19` / Move D: R2-H-24, R2-C-2).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { ParamLocation } from '../src/domain.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import { UntrustedComputeAbortedError } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { storedSurfaceParam } from './helpers/stored-surface-param.ts'

const surface = realRunStore(after, { runs: ['r'] })
/** Wire-safety verdict of the ONE Phase-0 param write (`true` = the row was stored). */
const isUseful = (name: string, location: ParamLocation): boolean =>
  storedSurfaceParam(surface, 'r', name, location) !== undefined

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
    assert.equal(isUseful('filter.name', 'query'), true)
    assert.equal(({} as Record<string, unknown>).allowLocalLab, undefined)
    assert.equal(({} as Record<string, unknown>).polluted, undefined)
  })
})
