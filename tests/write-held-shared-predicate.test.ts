/**
 * @kernel
 * The ONE shared write-held predicate (`src/server/kernel/support/write-held.ts`), judged on sealed transcripts: which
 * later exchanges must still show the credited value, which reads are unreadable, and which writes end the window.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const DOC = '/api/docs/d42'
const JSON_HDR = { 'content-type': 'application/json' }
const read = (who: string | null, status: number, title: string, over: Partial<Raw> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: DOC,
  requestHeaders: { accept: 'application/json', ...(who === null ? {} : { cookie: `sid=${who}` }) },
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ id: 'd42', title }),
  ...over,
})
const write = (who: string | null, title: string, over: Partial<Raw> = {}): Raw =>
  read(who, 200, title, { method: 'PATCH', requestBody: JSON.stringify({ title }), ...over })
const [OLD, NEW] = ['old', 'new-value']
const REVERTED = read('owner', 200, OLD)

test('every write-credit site routes through the one predicate', () => {
  const root = join(import.meta.dirname, '../src/server/kernel')
  for (const file of [
    'authz/authz-effect-witness.ts',
    'oracles/tenancy-canary-settlement.ts',
    'oracles/tenancy-secondary-fk-settlement.ts',
  ])
    assert.match(readFileSync(join(root, file), 'utf8'), /\b(?:writeHeld|transcriptWriteHeld)\(\{/)
})
