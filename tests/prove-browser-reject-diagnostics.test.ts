/**
 * Rejection diagnostics read the role slots `browser_exec` settles on (Rung 1, pure, < 5s): an attestation-armed
 * `kovo.browser.visit` carries its own slot tag, so a rejected `browser_exec` round whose probe + control are
 * attested navigations (zero `kovo.http(..., { role: 'probe' })` exchanges) must never be told the roles are missing
 * nor to tag a `kovo.http` step, and its script-minted `browserExecNonce` shows in the `recorded:` mints.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type RecordedProveExchange,
  rejectedProofOutcome,
  type RejectedRoundRecord,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const NONCE_HANDLE = '__KOVO_MINT_0a1b2c3d4e5f6a7b__'

const plant: RecordedProveExchange = {
  exchangeId: 'run:r1:x1',
  seq: 1,
  origin: 'http://127.0.0.1:4100',
  method: 'POST',
  path: '/fixture-a/comments',
  pathAndQuery: '/fixture-a/comments',
  query: {},
  rawRequestUrl: '/fixture-a/comments',
  rawRequestHeaders: {},
  rawRequestBody: '{}',
  requestHeaders: {},
  requestBody: '{}',
  requestJson: {},
  status: 201,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{}',
  responseJson: {},
  actorPersona: 'alice',
  actorTenant: 'org_a',
  actorRole: 'member',
  credentialFingerprint: 'fp',
  usedHandles: [NONCE_HANDLE],
}

function rejectBrowserRound(browserRoleTags: readonly (string | null)[]) {
  const round1: RejectedRoundRecord = {
    exchanges: [plant],
    mintKinds: ['browserExecNonce'],
    browserRoleTags,
    console: [],
    scrub: t => t,
  }
  const out = rejectedProofOutcome({
    round: 1,
    round1,
    input: { oracle: 'xss_stored', mode: 'attested_visit', script: '' },
    result: { reasonCode: 'custody_oracle_rejected:browser_exec_callback_provenance_missing' },
    notes: new Map(),
    onCounter: undefined,
    detail: [],
  })
  const line = (tag: string) =>
    (out.hint ?? '').split('\n').find(l => l.trimStart().startsWith(tag)) ?? ''
  return { out, hint: out.hint ?? '', line }
}

describe('browser_exec rejection diagnostics read attested navigation slots', () => {
  it('probe + control browser visits satisfy the contract roles; no kovo.http role-tag hint', () => {
    const { out, hint, line } = rejectBrowserRound(['probe', 'control'])
    assert.equal(out.expectedRoles?.settlement, 'browser_exec')
    assert.deepEqual(out.expectedRoles?.missing, [])
    assert.deepEqual(out.expectedRoles?.present, ['probe', 'control'])
    assert.match(line('contract:'), /roles\[probe:nav#1,control:nav#2\]/)
    assert.match(line('expected:'), /missing \[\]$/)
    assert.match(line('recorded:'), /navigations=\[probe:1,control:1\]/)
    assert.match(line('recorded:'), /mints=\[browserExecNonce\]/)
    assert.doesNotMatch(hint, /kovo\.http\(/)
    assert.doesNotMatch(hint, /missing \[probe/)
  })

  it('a missing control visit is reported as a browser navigation to arm, never a kovo.http tag', () => {
    const { out, hint, line } = rejectBrowserRound(['probe', null])
    assert.deepEqual(out.expectedRoles?.missing, ['control'])
    assert.match(line('contract:'), /roles\[probe:nav#1,control:missing\]/)
    assert.match(line('recorded:'), /navigations=\[probe:1,untagged:1\]/)
    assert.match(
      hint,
      /kovo\.browser\.visit\(persona, '\/path', \{ attestationNonce: n, role: 'control' \}\)/,
    )
    assert.doesNotMatch(hint, /kovo\.http\(/)
  })
})
