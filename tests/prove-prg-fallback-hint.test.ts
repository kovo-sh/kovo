/**
 * Rung-1 guard (<5s): the fallback line for a 302 / 303 owner setup with no qualifying readback gives the PRG recipe
 * the redirect-create binder accepts (follow `Location`, then a later 2xx owner read echoing the canary) instead of
 * steering the worker away from 3xx form POSTs. Verdicts unchanged: the recipe binds, a lone first read does not.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { redirectCreatedSetupOf } from '../src/server/verify/coding-prove/prove-redirect-create.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'

const mint = { handle: 'h1', plaintext: 'kovo_tc_1' }
const seed: ProveCanaryMint[] = [{ ...mint, kind: 'victimCanary' }]

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: `x${over.seq ?? 1}`,
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/notes/42',
  pathAndQuery: '/notes/42',
  query: {},
  rawRequestUrl: '/notes/42',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '<p>kovo_tc_1</p>',
  responseJson: undefined,
  actorPersona: 'org_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-a',
  usedHandles: [],
  ...over,
})

const setupOf = (status: number) =>
  ex({
    seq: 1,
    method: 'POST',
    path: '/notes',
    pathAndQuery: '/notes',
    status,
    responseHeaders: { location: '/notes/42' },
    responseBody: '',
    roleTag: 'victimSetup',
    usedHandles: ['h1'],
  })

describe('PRG fallback hint names the PRG recipe', () => {
  for (const status of [302, 303]) {
    it(`${status} setup with no readback -> follow Location, then a 2xx owner read echoing the canary`, () => {
      const out = missingOwnerCanaryDiagnostic(seed, [setupOf(status)], 'write')
      assert.equal(out.reasonCode, 'setup_rejected_non2xx')
      assert.equal(out.hint.split('\n').length, 1, 'one line')
      assert.match(out.hint, new RegExp(`^org_a setup returned HTTP ${status} \\(PRG/redirect`))
      assert.match(
        out.hint,
        /complete the PRG as org_a: send a follow-up GET to the Location target/,
      )
      assert.match(
        out.hint,
        /one more org_a 2xx read of the created object whose response echoes the seeded victimCanary/,
      )
      assert.doesNotMatch(
        out.hint,
        /AJAX|instead of retrying a 3xx form POST/,
        'never steer away from PRG',
      )
    })
  }

  it('a non-PRG 301 / 307 / 308 setup is not sent the PRG recipe', () => {
    for (const status of [301, 307, 308]) {
      const out = missingOwnerCanaryDiagnostic(seed, [setupOf(status)], 'write')
      assert.match(out.hint, new RegExp(`^org_a setup returned HTTP ${status} \\(PRG/redirect`))
      assert.match(out.hint, /is not PRG and never binds via a readback/)
      assert.doesNotMatch(out.hint, /complete the PRG/)
    }
  })

  it('a 307 then a 303 setup gets the PRG recipe for the 303', () => {
    const out = missingOwnerCanaryDiagnostic(
      seed,
      [ex({ ...setupOf(307), seq: 0, exchangeId: 'r0' }), setupOf(303)],
      'write',
    )
    assert.match(out.hint, /^org_a setup returned HTTP 303 .*complete the PRG as org_a/)
  })

  it('the recipe is what the binder accepts: Location GET + one more owner read binds, the lone first read does not', () => {
    const setup = setupOf(303)
    const followLocation = ex({ seq: 2 })
    const ownerRead = ex({ seq: 3 })
    assert.equal(redirectCreatedSetupOf([setup, followLocation], mint), undefined)
    assert.equal(redirectCreatedSetupOf([setup, followLocation, ownerRead], mint)?.seq, 1)
    const foreignRead = ex({
      seq: 3,
      actorPersona: 'org_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp-b',
    })
    assert.equal(redirectCreatedSetupOf([setup, followLocation, foreignRead], mint), undefined)
  })

  it('P25-1: a canonical-path 302 setup is told to re-send the write to Location, never to follow it with a GET', () => {
    const setup = ex({
      ...setupOf(302),
      path: '/123/items/add/',
      pathAndQuery: '/123/items/add/',
      responseHeaders: { location: '/en/123/items/add/' },
    })
    const out = missingOwnerCanaryDiagnostic(seed, [setup], 'write')
    assert.equal(out.hint.split('\n').length, 1, 'one line')
    assert.match(
      out.hint,
      /its Location \/en\/123\/items\/add\/ only canonicalizes the request path \/123\/items\/add\//,
    )
    assert.match(
      out.hint,
      /re-send the same POST write as org_a directly to \/en\/123\/items\/add\//,
    )
    assert.doesNotMatch(out.hint, /complete the PRG|follow-up GET/)
    const followLocation = ex({
      seq: 2,
      path: '/en/123/items/add/',
      pathAndQuery: '/en/123/items/add/',
    })
    assert.equal(redirectCreatedSetupOf([setup, followLocation, ex({ seq: 3 })], mint), undefined)
  })
})
