/**
 * Patch Author `rg` consumes structured `rg --json` match records: a path containing `:` is visibility-checked as the
 * whole path (no first-colon split), a ceiling-cut trailing record counts as truncation, non-UTF-8 path records are
 * refused, and unparseable complete records are surfaced.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { parseRipgrepJsonRecords } from '../src/server/remediation/patch-search-records.ts'
import {
  PATCH_AUTHOR_TOOL_TRUNCATED_COUNTER,
  runAuthorTool,
} from '../src/server/remediation/patch-workflow-author-tools.ts'

function matchRecord(
  path: { text: string } | { bytes: string },
  line: number,
  text: string,
): string {
  return JSON.stringify({
    type: 'match',
    data: {
      path,
      lines: { text: `${text}\n` },
      line_number: line,
      absolute_offset: 0,
      submatches: [],
    },
  })
}

function withRepo(
  files: Record<string, string>,
  fn: (root: string) => Promise<void>,
): Promise<void> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-rg-records-'))
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(join(root, rel, '..'), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return fn(root).finally(() => rmSync(root, { recursive: true, force: true }))
}

function rgCtx(repoRoot: string, counters: string[]) {
  return {
    repoRoot,
    currentDiff: () => '',
    image: 'unused-for-rg',
    registryPolicy: 'offline_only' as const,
    onCounter: (name: string) => counters.push(name),
  }
}

test('colon-bearing paths are visibility-checked whole: docs/a:b.md renders, docs/a:b.pem is hidden', () => {
  const stdout = [
    JSON.stringify({ type: 'begin', data: { path: { text: './docs/a:b.md' } } }),
    matchRecord({ text: './docs/a:b.md' }, 3, 'needle visible'),
    matchRecord({ text: './docs/a:b.pem' }, 1, 'needle secret'),
    JSON.stringify({ type: 'summary', data: {} }),
    '',
  ].join('\n')
  const parsed = parseRipgrepJsonRecords(stdout, false)
  assert.deepEqual(parsed.matches, ['docs/a:b.md:3:needle visible'])
  assert.equal(parsed.truncated, false)
  assert.equal(parsed.refusedByteRecords, 0)
  assert.equal(parsed.malformedRecords, 0)
})

test('byte-path records are refused and complete malformed records are surfaced', () => {
  const stdout = [
    matchRecord({ bytes: Buffer.from('docs/\xff.md', 'latin1').toString('base64') }, 1, 'needle'),
    '{not json',
    '',
  ].join('\n')
  const parsed = parseRipgrepJsonRecords(stdout, false)
  assert.deepEqual(parsed.matches, [])
  assert.equal(parsed.refusedByteRecords, 1)
  assert.equal(parsed.malformedRecords, 1)
  // An unterminated trailing record without overflow is malformed, not silently dropped.
  assert.equal(
    parseRipgrepJsonRecords(matchRecord({ text: 'x.md' }, 1, 'n').slice(0, 20), false)
      .malformedRecords,
    1,
  )
})

test('a record cut by the byte ceiling counts as truncation, not as malformed', () => {
  const whole = matchRecord({ text: './src/a.ts' }, 1, 'needle one')
  const cut = matchRecord({ text: './src/b.ts' }, 2, 'needle two').slice(0, 25)
  const parsed = parseRipgrepJsonRecords(`${whole}\n${cut}`, true)
  assert.deepEqual(parsed.matches, ['src/a.ts:1:needle one'])
  assert.equal(parsed.truncated, true)
  assert.equal(parsed.malformedRecords, 0)
})

test('runAuthorTool rg over a real checkout filters docs/a:b.pem and keeps docs/a:b.md', async () => {
  await withRepo(
    {
      'docs/a:b.md': 'alpha needle-c76\n',
      'docs/a:b.pem': 'needle-c76 key\n',
      'src/x.ts': 'needle-c76()\n',
    },
    async root => {
      const counters: string[] = []
      const out = JSON.parse(
        await runAuthorTool(rgCtx(root, counters), { tool: 'rg', pattern: 'needle-c76' }),
      )
      const lines = String(out.matches).split('\n').sort()
      assert.deepEqual(lines, ['docs/a:b.md:1:alpha needle-c76', 'src/x.ts:1:needle-c76()'])
      assert.equal(out.truncated, false)
      assert.equal(out.exitCode, 0)
      assert.deepEqual(counters, [])
    },
  )
})

test('runAuthorTool rg overflow past the registered ceiling reports truncated and bumps the counter', async () => {
  const body = Array.from(
    { length: 4000 },
    (_, i) => `const needle_${i} = 'overflow-c76-${i}'`,
  ).join('\n')
  await withRepo({ 'src/big.ts': `${body}\n` }, async root => {
    const counters: string[] = []
    const out = JSON.parse(
      await runAuthorTool(rgCtx(root, counters), { tool: 'rg', pattern: 'overflow-c76' }),
    )
    assert.equal(out.truncated, true)
    assert.equal(out.malformedRecords, undefined)
    assert.ok(String(out.matches).startsWith('src/big.ts:'))
    assert.ok(counters.includes(PATCH_AUTHOR_TOOL_TRUNCATED_COUNTER))
  })
})
