/**
 * Contract: the coding-prove host classifies a sandbox timeout ONLY from typed signals (never message text), and the
 * host's HTML owner-readback id-segment rule is the kernel's own `isIdSegment` (no duplicated host regex).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { normalizePathTemplate } from '../src/server/core/url/path-shape.ts'
import { isIdSegment } from '../src/server/kernel/oracles/tenancy-created-id-html-read.ts'
import { anchorNonJsonBindingFacts } from '../src/server/verify/coding-prove/prove-object-binding-facts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  isProveTimeoutError,
  ProveSandboxTimeoutError,
} from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { ProveHttpTransportError } from '../src/server/verify/coding-prove/prove-transport-error.ts'

describe('typed sandbox-timeout classification', () => {
  it('the host timeout error and the node:vm timeout code classify as sandbox_timeout', () => {
    assert.equal(isProveTimeoutError(new ProveSandboxTimeoutError('round 1 deadline')), true)
    const vmTimeout = Object.assign(new Error('Script execution timed out after 50ms'), {
      code: 'ERR_SCRIPT_EXECUTION_TIMEOUT',
    })
    assert.equal(isProveTimeoutError(vmTimeout), true)
  })

  it('timeout-worded messages without a typed signal are not sandbox timeouts', () => {
    assert.equal(isProveTimeoutError(new Error('upstream timed out')), false)
    const regexFailed = Object.assign(
      new Error('match_regex_failed: pattern evaluation timed out'),
      {
        code: 'match_regex_failed',
      },
    )
    assert.equal(isProveTimeoutError(regexFailed), false)
    assert.equal(isProveTimeoutError({ message: 'timed out' }), false)
    assert.equal(isProveTimeoutError('timed out'), false)
    assert.equal(isProveTimeoutError(null), false)
  })

  it('a brokered-send transport failure is never a sandbox timeout', () => {
    const transport = Object.assign(new ProveHttpTransportError('request timed out', 'timeout'), {
      code: 'ERR_SCRIPT_EXECUTION_TIMEOUT',
    })
    assert.equal(isProveTimeoutError(transport), false)
  })
})

const CANARY = 'kovo_tc_5d1f0a9c2e7b43a8b6c4d2e0f8a1b3c5'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }

const rec = (s: Partial<RecordedProveExchange> & Pick<RecordedProveExchange, 'seq' | 'path'>) =>
  ({
    method: 'GET',
    pathAndQuery: s.path,
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<html></html>',
    actorPersona: OWNER.persona,
    actorTenant: OWNER.tenant,
    credentialFingerprint: 'fp-b',
    roleTag: 'transcript',
    ...s,
  }) as RecordedProveExchange

/** The host fact for a single canary-returning owner HTML read at `readPath`. */
function listingFactFor(readPath: string): boolean {
  const anchor = rec({
    seq: 1,
    method: 'POST',
    path: '/notes',
    requestBody: `body=${CANARY}`,
    roleTag: 'victimSetup',
  })
  const read = rec({ seq: 2, path: readPath, responseBody: `<p>${CANARY}</p>` })
  const probe = rec({ seq: 5, path: '/notes/7', actorPersona: 'principal_a', roleTag: 'probe' })
  return anchorNonJsonBindingFacts([anchor, read, probe], anchor, probe, CANARY).includes(
    'readbackPathNamesNoId=true',
  )
}

describe('host owner-readback id segment = kernel isIdSegment', () => {
  const segments = ['v2', 'a-1', 'x_9', 'Ab3', 'items', '_1', '-7', 'a.1', 'abc', 'Z']
  for (const seg of segments) {
    it(`segment ${JSON.stringify(seg)} binds exactly when the kernel rule does`, () => {
      const path = `/notes/${seg}`
      const templated = normalizePathTemplate(path).split('/').at(-1) === ':id'
      const kernelNamesId = templated || isIdSegment(seg)
      assert.equal(listingFactFor(path), !kernelNamesId)
    })
  }

  it('the actor tenant segment never names an id, and a listing page never binds', () => {
    assert.equal(listingFactFor('/notes'), true)
    assert.equal(isIdSegment('tenant-b'), false)
  })
})
