/**
 * QA 6bade8aad (@kernel, hermetic, <5s): repeated / case-folded request header names never bind a header plane.
 *
 * A folded header plane keeps one copy of `Prefer` + `prefer` (or ` Accept` + `accept`) while a first-wins server reads
 * the other. Two fences close the class:
 *  1. source (`fact-graph/builder.ts` `lowerHeaders`, FIX-QA-6BADE8AAD-BUILDER-LOWER-HEADERS): a built exchange that
 *     repeats a name fails graph integrity, so every corpus pin below rejects at `transcript_integrity_failed`;
 *  2. sibling sites (FIX-QA-6BADE8AAD-HEADER-FOLD-SIBLINGS): `buildOracleFactGraph` dedups same-id records on a folded
 *     header fingerprint, so a clean copy in an earlier slot hides the raw repeat of the transcript copy the premise
 *     cites. The raw record guards (`repeatsHeaderName`) in the transcript index (`indexTx`: owner / member / alive /
 *     specificity / re-denial witnesses), the dynamic-premise seal (`sealCtx`: the probe) and the tenancy audience
 *     witness (`scopesAudience`: control, probe, anchor) reject those past the integrity fence.
 * Every clean twin (the shadowed first copy dropped) still confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  nonCredHeadersMatch,
  repeatsHeaderName,
} from '../src/server/kernel/support/request-credentials.ts'

test('QA 6bade8aad: repeatsHeaderName fails closed on trimmed, case-folded repeats of the raw record', () => {
  assert.equal(repeatsHeaderName({ requestHeaders: { accept: 'a', 'x-api-version': '2' } }), false)
  assert.equal(repeatsHeaderName({ requestHeaders: { Prefer: 'a', prefer: 'b' } }), true)
  assert.equal(
    repeatsHeaderName({ requestHeaders: { 'x-role ': 'admin', 'x-role': 'member' } }),
    true,
  )
  // A credential name repeats too: a first-wins server authenticates the first copy.
  assert.equal(repeatsHeaderName({ requestHeaders: { Cookie: 'sid=a', cookie: 'sid=b' } }), true)
  // Whitespace-padded names fold onto the bare name exactly as the fact plane trims them.
  assert.equal(repeatsHeaderName({ requestHeaders: { ' Accept': 'text/html', accept: 'a' } }), true)
  assert.equal(repeatsHeaderName({ requestHeaders: { '\tPREFER\t': 'x', ' prefer ': 'y' } }), true)
  // Empty / whitespace-only names fold onto one another; a lone one repeats nothing.
  assert.equal(repeatsHeaderName({ requestHeaders: { '': 'a', '  ': 'b' } }), true)
  assert.equal(repeatsHeaderName({ requestHeaders: { '': 'a', accept: 'b' } }), false)
  assert.equal(repeatsHeaderName({ requestHeaders: null }), false)
  assert.equal(repeatsHeaderName({}), false)
  // A folded plane agrees with its clean twin: only the raw record still shows the repeat.
  const fold = (raw: Record<string, string>) => ({
    requestHeaders: Object.fromEntries(
      Object.entries(raw).map(([k, v]) => [k.trim().toLowerCase(), v]),
    ),
    attestedAuthHeaders: [],
  })
  const padded = { cookie: 'sid=b', ' Accept': 'text/html', accept: 'application/json' }
  assert.equal(
    nonCredHeadersMatch(fold({ cookie: 'sid=a', accept: 'application/json' }), fold(padded)),
    true,
  )
  assert.equal(repeatsHeaderName({ requestHeaders: padded }), true)
})
