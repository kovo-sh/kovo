// `kovo-run --guard-anchor` accepts exactly the anchor grammar the authoritative host verifier
// (`verifyCamGuardAnchor`) and `kovo.bind({ guardAnchor })` accept: spaced repo-relative paths and a `:col` suffix
// included, while empty / line-less / zero-line / absolute anchors still reject fail closed.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import {
  parseKovoRunArgv,
  proveGuardAnchorOf,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'

const base = parseKovoRunArgv(['--prove', 'intra_tenant_rbac'])
assert.equal(typeof base, 'object', String(base))
const anchorOf = (anchor: string) =>
  proveGuardAnchorOf({ ...(base as Exclude<typeof base, string>), guardAnchor: anchor })

const ACCEPTED = [
  'src/a.ts:4',
  'app/My Module/views.py:42',
  'lib/space dir/guard file.rb:7',
  '  padded/path.ts:3  ',
  'src/a.ts:4:12',
  'dir:3/file.ts:10',
]
const REJECTED = [
  '',
  '   ',
  'src/a.ts',
  'src/a.ts:0',
  ':4',
  '   :4',
  'src/a.ts:x',
  '/etc/abs path.ts:4',
  'a.ts:4\nb',
]

describe('kovo-run --guard-anchor spaced anchors (one grammar with the host verifier)', () => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-spaced-anchor-'))
  after(() => rmSync(repo, { recursive: true, force: true }))

  it('a quoted spaced argv value parses through to the anchor', () => {
    const p = parseKovoRunArgv([
      '--prove',
      'intra_tenant_rbac',
      '--guard-anchor=app/My Module/views.py:42',
    ])
    assert.equal(typeof p, 'object', String(p))
    assert.deepEqual(proveGuardAnchorOf(p as Exclude<typeof p, string>), {
      guardAnchor: { anchor: 'app/My Module/views.py:42', scope: 'target' },
    })
  })

  it('accepts spaced and standard anchors, trimmed, defaulting scope to target', () => {
    for (const anchor of ACCEPTED)
      assert.deepEqual(
        anchorOf(anchor),
        { guardAnchor: { anchor: anchor.trim(), scope: 'target' } },
        anchor,
      )
  })

  it('rejects malformed anchors fail closed with the usage error', () => {
    for (const anchor of REJECTED) {
      const res = anchorOf(anchor)
      assert.equal(typeof res, 'string', JSON.stringify(anchor))
      assert.match(res as string, /--guard-anchor must be <relPath:line>/)
    }
  })

  it('CLI acceptance matches the host verifier shape check exactly (no dual grammar)', () => {
    for (const anchor of [...ACCEPTED, ...REJECTED]) {
      const host = verifyCamGuardAnchor(repo, { anchor, operationKey: 'PATCH /x' })
      const hostShapeOk = host.verified || host.reason !== 'invalid_anchor'
      assert.equal(typeof anchorOf(anchor) === 'object', hostShapeOk, JSON.stringify(anchor))
    }
  })
})
