/**
 * Rung-1 guard (<5s) for fail-closed fidelity fixes: raw proof-sandbox query bytes, intact lab env values,
 * and recorded (not crashing / not silently dropped) unreadable route-IR walk entries.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { walkRouteIRFiles } from '../src/server/discovery/route-ir/walker.ts'
import { buildSyntheticEnvArgs } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { substituteUrlHandles } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const scratch = mkdtempSync(join(tmpdir(), 'sl4-fix-2-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

describe('proof sandbox URL handle substitution keeps raw query bytes', () => {
  const handle = '__KOVO_MINT_0123456789abcdef__'
  const mints = new Map([[handle, { plaintext: 'v 1/&+' }]])

  test('zero handles: query is byte-identical (`?flag`, `+`, `%2e` untouched)', () => {
    const href = substituteUrlHandles(
      '/api/x?flag&q=a+b&d=%2e%2E&k=1&k=2',
      'http://127.0.0.1:9',
      mints,
    )
    assert.equal(href, 'http://127.0.0.1:9/api/x?flag&q=a+b&d=%2e%2E&k=1&k=2')
  })

  test('with handles: only the handle changes (percent-encoded); every other segment is verbatim', () => {
    const href = substituteUrlHandles(
      `/api/x?flag&id=${handle}&q=a+b&d=%2e`,
      'http://127.0.0.1:9',
      mints,
    )
    assert.equal(href, 'http://127.0.0.1:9/api/x?flag&id=v%201%2F%26%2B&q=a+b&d=%2e')
  })
})

test('lab env values pass intact (no silent 1 KiB clip)', () => {
  const long = `postgres://u:p@db/${'x'.repeat(4_000)}`
  const args = buildSyntheticEnvArgs(3000, { DATABASE_URL: long })
  assert.ok(args.includes(`DATABASE_URL=${long}`))
})

describe('route-IR walker records unreadable entries instead of crashing or dropping silently', () => {
  test(
    'unreadable directory and file are recorded with their fs error code',
    { skip: process.getuid?.() === 0 },
    () => {
      const root = join(scratch, 'repo-locked')
      mkdirSync(join(root, 'locked'), { recursive: true })
      writeFileSync(join(root, 'locked', 'b.json'), '{"openapi":"3.0.0"}\n')
      writeFileSync(join(root, 'c.json'), '{"openapi":"3.0.0"}\n')
      chmodSync(join(root, 'locked'), 0o000)
      chmodSync(join(root, 'c.json'), 0o000)
      try {
        const walk = walkRouteIRFiles(root)
        assert.deepEqual(walk.files, [])
        assert.ok(
          walk.truncated.some(t => t.reason === 'unreadable:EACCES' && t.dropped === 2),
          JSON.stringify(walk.truncated),
        )
      } finally {
        chmodSync(join(root, 'locked'), 0o755)
      }
    },
  )
})
