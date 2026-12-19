/**
 * Structural (code-unit / shared-tokenizer) masking and markup projection for rejected `--prove` diagnostics:
 *   - a long digit-free route word (`organization_members`) is route vocabulary, never masked as `<base64url:20>`;
 *   - id/token path segments (UUID, long hex, digit-bearing base64url) and token-shaped carriers stay masked;
 *   - markup is dropped through the shared `scanMarkup` tokenizer (comment / script content never renders).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import {
  type RecordedProveExchange,
  traceOf,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { markupTextOf } from '../src/server/verify/coding-prove/prove-rejection-trace.ts'

const DOC_ID = '0b7e3c1a-4d2f-4a6b-9c8d-1e2f3a4b5c6d'
const URL_TOKEN = 'Zk3_qP9-xV2mT7aLr0Ys4bWc'
const DIGIT_FREE_TOKEN = 'kovoCanaryQueryValueAbc'

const exchange = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'gx-0',
  seq: 0,
  origin: 'http://127.0.0.1:9',
  method: 'GET',
  path: '/',
  pathAndQuery: '/',
  query: {},
  rawRequestUrl: '/',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'owner',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-owner',
  usedHandles: [],
  ...over,
})

const grantHop = exchange({
  exchangeId: 'gx-grant',
  seq: 1,
  method: 'POST',
  path: `/api/organization_members/${DOC_ID}/share`,
  status: 201,
  roleTag: 'victimSetup',
})
const redeemerProbe = exchange({
  exchangeId: 'gx-probe',
  seq: 2,
  path: `/api/shared_invitations/${URL_TOKEN}`,
  query: { k: DIGIT_FREE_TOKEN },
  actorPersona: 'intruder',
  actorTenant: 'tenant-b',
  credentialFingerprint: 'fp-intruder',
  roleTag: 'probe',
})
const unavailablePort: ProveGuardAnchorPort = { kind: 'unavailable', reason: 'no_repo' }

describe('rejection detail path masking is structural', () => {
  const lines = proveRejectionDetailOf({
    result: {
      reasonCode: 'intervening_share_or_grant',
      failedStage: 'intervening_share_or_grant',
      hint: 'share/grant gx-grant',
      citations: { exchangeIds: ['gx-grant'], scope: 'in_window', role: 'grant' } as const,
    },
    exchanges: [grantHop, redeemerProbe],
    guardAnchors: unavailablePort,
    evidence: { kind: 'unbound', reason: 'no run fact log' },
  })

  it('keeps long digit-free route words and masks id / token segments', () => {
    assert.deepEqual(lines, [
      'grant hop: #1 owner [victimSetup] POST /api/organization_members/<uuid:36>/share -> 201 carriers[]',
      'redeemer hop (probe): #2 intruder [probe] GET /api/shared_invitations/<base64url:24> -> 200 ' +
        'carriers[query.k=<base64url:23>]',
    ])
    for (const line of lines) {
      assert.ok(
        !line.includes(DOC_ID) && !line.includes(URL_TOKEN) && !line.includes(DIGIT_FREE_TOKEN),
      )
    }
  })
})

describe('markup is dropped through the shared scanMarkup tokenizer', () => {
  it('drops tags, comments and script content, keeping visible text', () => {
    const text = markupTextOf(
      '<p class="x">Access <b>denied</b></p><!-- hidden --><script>var s=1</script>ok',
    )
    assert.equal(text.replace(/\s+/g, ' ').trim(), 'Access denied ok')
  })

  it('keeps a bare `<` as text', () => {
    assert.equal(markupTextOf('a < b'), 'a < b')
  })

  it('renders an html trace body without markup', () => {
    const html = exchange({
      status: 403,
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: '<html><body><h1>Forbidden</h1><!-- trace --><p>no access</p></body></html>',
    })
    const [line] = traceOf(
      [html],
      t => t,
      t => t,
    )
    assert.match(line!, /body:"Forbidden no access"$/)
  })
})
