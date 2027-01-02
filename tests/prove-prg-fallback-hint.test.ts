/**
 * Rung-1 guard (<5s): a 3xx owner setup with no qualifying readback settles `setup_prg_readback_missing` for a
 * 302 / 303 and the bare `setup_rejected_non2xx` for a 301 / 307 / 308, and the redirect-create binder accepts a PRG only on a later 2xx owner read
 * echoing the canary: a lone first read, a foreign read, or a canonical-path move never binds.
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

describe('3xx owner setup with no readback: reason code, PRG binder', () => {
  it('a 302 / 303 setup with no readback names the missing readback; any other 3xx is rejected', () => {
    for (const status of [301, 302, 303, 307, 308]) {
      const out = missingOwnerCanaryDiagnostic(seed, [setupOf(status)], 'read')
      const prg = status === 302 || status === 303
      const code = prg ? 'setup_prg_readback_missing' : 'setup_rejected_non2xx'
      assert.equal(out.reasonCode, code, `${status}`)
    }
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

  it('P25-1: a canonical-path 302 setup never binds, even after a Location GET and one more owner read', () => {
    const setup = ex({
      ...setupOf(302),
      path: '/123/items/add/',
      pathAndQuery: '/123/items/add/',
      responseHeaders: { location: '/en/123/items/add/' },
    })
    const followLocation = ex({
      seq: 2,
      path: '/en/123/items/add/',
      pathAndQuery: '/en/123/items/add/',
    })
    assert.equal(redirectCreatedSetupOf([setup, followLocation, ex({ seq: 3 })], mint), undefined)
  })
})
