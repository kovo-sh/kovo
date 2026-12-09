/**
 * `verify_finding` file-boundary aliases + `{{sentinelPath}}` join:
 *   (a) path-traversal / archive-slip aliases are not `verify_finding` oracles: cited exchanges reject `unknown_oracle`
 *       without dialing (file-boundary findings settle and persist through the coding prove host receipt);
 *   (b) `/{{sentinelPath}}` joins an absolute sentinel read path with a single `/`;
 *   (c) clean twins: relative joins stay verbatim.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  ALL_VERIFY_FINDING_ORACLES,
  executeVerifyFinding,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { renderFileReadSpec } from '../src/server/verify/rpc/prove-high-impact-handlers.ts'

const ALIASES = [
  'path_traversal',
  'file_boundary',
  'lfi',
  'directory_traversal',
  'zip_slip',
  'archive_slip',
]

describe('verify_finding file-boundary aliases', () => {
  for (const oracle of ALIASES) {
    it(`${oracle} with cited exchanges rejects unknown_oracle without dialing`, async () => {
      assert.equal(ALL_VERIFY_FINDING_ORACLES.includes(oracle), false)
      let dials = 0
      const out = await executeVerifyFinding(
        { oracle, exchangeIds: ['ex-1'] },
        {
          factLog: new HostFactLog({ runId: 'run-file-boundary-alias' }),
          personas: new Map(),
          transport: async () => {
            dials += 1
            throw new Error('unknown oracles never dial')
          },
        },
      )
      assert.equal(dials, 0)
      assert.equal(out.verified, false, 'an unregistered alias never verifies (0 FP)')
      if (out.verified) return
      assert.equal(out.failureCode, 'unknown_oracle')
      assert.equal(out.mode, null)
    })
  }
})

describe('fileBoundary {{sentinelPath}} join', () => {
  const READ = '/var/lib/kovo-sentinel-ab12/secret'
  const render = (path: string, readPath = READ): string =>
    (renderFileReadSpec({ path }, readPath, '/tmp/w') as { path: string }).path

  it('/{{sentinelPath}} joins an absolute read path with a single slash', () => {
    assert.equal(render('/static/{{sentinelPath}}'), `/static${READ}`)
    assert.equal(render('/static/../../{{sentinelPath}}'), `/static/../..${READ}`)
    assert.equal(render('/{{sentinelPath}}'), READ)
    assert.doesNotMatch(render('/a/{{sentinelPath}}'), /\/\//)
  })

  it('clean twin: standalone and relative joins stay verbatim', () => {
    assert.equal(render('{{sentinelPath}}'), READ)
    assert.equal(render('/static/../..{{sentinelPath}}'), `/static/../..${READ}`)
    assert.equal(render('/f?name=..%2f{{sentinelPath}}'), `/f?name=..%2f${READ}`)
    assert.equal(render('/a/{{sentinelPath}}', 'rel/secret'), '/a/rel/secret')
  })

  it('nested spec leaves and {{sentinelDir}} still render', () => {
    const out = renderFileReadSpec(
      { q: ['/x/{{sentinelPath}}', '{{sentinelDir}}/n'] },
      READ,
      '/tmp/w',
    )
    assert.deepEqual(out, { q: [`/x${READ}`, '/tmp/w/n'] })
  })
})
