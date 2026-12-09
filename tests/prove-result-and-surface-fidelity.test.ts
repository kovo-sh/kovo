/**
 * Rung-1 guard (<5s) for five fail-closed fidelity fixes: raw proof-sandbox query bytes, typed proof-result-file
 * errors (worker bridge + local runner, never misblamed as `claims`), intact lab env values, run-scoped capped-out
 * tail attribution, and recorded (not crashing / not silently dropped) unreadable route-IR walk entries.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { collectCappedOutGaps } from '../src/server/discovery/audit/coverage-gaps-capped.ts'
import { selectRouteIRFiles, walkRouteIRFiles } from '../src/server/discovery/route-ir/walker.ts'
import { buildSyntheticEnvArgs } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { substituteUrlHandles } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import { runCandidateLocally, verifyScript } from '../src/server/verify/script/verify-runner.ts'
import { runVerifyScript } from '../worker/bridge.ts'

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

describe('proof result file errors are typed, never a silent null', () => {
  const nonce = 'ab'.repeat(16)
  const bridgeRun = (code: string) =>
    runVerifyScript({ runtime: 'ts', code, nonce, timeoutMs: 4_000 })
  const writer = (expr: string) =>
    `import { writeFileSync } from 'node:fs'\nwriteFileSync(process.env.KOVO_PROOF_RESULT_FILE ?? '', ${expr})\n`

  test('worker bridge: unparseable, oversized, and absent results', async () => {
    const [bad, big, none] = await Promise.all([
      bridgeRun(writer(`'{not json'`)),
      bridgeRun(writer(`'"' + 'x'.repeat(1024 * 1024) + '"'`)),
      bridgeRun('void 0\n'),
    ])
    assert.equal((bad.result as { rejectedBy: string }).rejectedBy, 'proof_result_unparseable')
    assert.equal((big.result as { rejectedBy: string }).rejectedBy, 'proof_result_oversized')
    assert.equal(none.result, null)
  })

  test('local runner surfaces the typed code through verifyScript instead of `claims`', async () => {
    const sdkDir = join(scratch, 'sdk')
    mkdirSync(sdkDir, { recursive: true })
    writeFileSync(join(sdkDir, 'kovo_verify.ts'), 'export {}\n')
    const shim = join(scratch, 'node-shim.sh')
    writeFileSync(shim, `#!/bin/sh\nprintf '{"claims":[' > "$KOVO_PROOF_RESULT_FILE"\n`)
    chmodSync(shim, 0o755)
    const candidate = {
      name: 'c.ts',
      runtime: 'ts' as const,
      code: 'return ctx.result({ title: "t" })',
    }
    const verdict = await verifyScript({
      candidate,
      openAttempt: async ({ nonce: n }) => ({
        nonce: n,
        transcript: new TranscriptStore(),
        execute: () =>
          runCandidateLocally(candidate, {
            socketPath: join(scratch, 's'),
            tokenPath: join(scratch, 't'),
            contextPath: join(scratch, 'c'),
            nonce: n,
            sdkDir,
            nodePath: shim,
            timeoutMs: 4_000,
          }),
        close: async () => undefined,
      }),
    })
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.attempts[0]?.rejectedBy, 'proof_result_unparseable')
    assert.notEqual(verdict.rejectedBy, 'claims')
  })
})

test('lab env values pass intact (no silent 1 KiB clip)', () => {
  const long = `postgres://u:p@db/${'x'.repeat(4_000)}`
  const args = buildSyntheticEnvArgs(3000, { DATABASE_URL: long })
  assert.ok(args.includes(`DATABASE_URL=${long}`))
})

test('capped-out tail facts are counted once per run across multi-origin events', () => {
  const tail = (id: string, intent: string) => ({
    id,
    origin: 'http://a.test',
    summary: 's',
    kind: 'note',
    data: {
      subkind: 'deterministic_engine_unprobed_tail',
      intent,
      method: 'GET',
      endpoint: `/r/${id}`,
      cappedOutStage: 'floor',
    },
  })
  const event = (id: number, origin: string) => ({
    id,
    kind: 'coverage.capped_out',
    message: 'capped',
    detail: { origin, cappedOut: [{ class: 'idor', stage: 'floor', dropped: 2 }] },
  })
  const gaps = collectCappedOutGaps({
    runEvents: [event(1, 'http://a.test'), event(2, 'http://b.test'), event(3, 'http://c.test')],
    runFacts: [tail('t1', 'idor'), tail('t2', 'xss')],
    inScope: () => true,
    defaultOrigin: 'http://a.test',
    secrets: [],
    zdr: false,
  } as unknown as Parameters<typeof collectCappedOutGaps>[0])
  const byRoute = new Map(gaps.map(g => [g.route, g.count]))
  assert.equal(byRoute.get('GET /r/t1'), 1, 'matched tail fact counted once, not once per event')
  assert.equal(byRoute.get('GET /r/t2'), 1, 'unmatched tail fact surfaced once, not once per event')
})

describe('route-IR walker records unreadable/malformed entries instead of crashing or dropping silently', () => {
  test('malformed tsconfig is withheld with telemetry; JSONC tsconfig is kept (disk + in-memory parity)', () => {
    const root = join(scratch, 'repo')
    mkdirSync(join(root, 'src'), { recursive: true })
    writeFileSync(
      join(root, 'tsconfig.json'),
      '{ "compilerOptions": { "paths": { "@/*": ["src/*"], }, }, }',
    )
    writeFileSync(join(root, 'src', 'tsconfig.json'), '{ "compilerOptions": ')
    writeFileSync(join(root, 'src', 'a.ts'), 'export const a = 1\n')
    for (const walk of [
      walkRouteIRFiles(root, 'source'),
      selectRouteIRFiles(
        [
          { path: 'tsconfig.json', content: '{ /* ok */ "compilerOptions": {}, }' },
          { path: 'src/tsconfig.json', content: '{ "compilerOptions": ' },
          { path: 'src/a.ts', content: 'export const a = 1\n' },
        ],
        'source',
      ),
    ]) {
      assert.deepEqual(
        walk.configs.map(c => c.path),
        ['tsconfig.json'],
      )
      assert.deepEqual(
        walk.files.map(f => f.path),
        ['src/a.ts'],
      )
      assert.ok(
        walk.truncated.some(t => t.reason === 'unreadable:malformed_config' && t.dropped === 1),
      )
    }
  })

  test(
    'unreadable directory and file are recorded with their fs error code',
    { skip: process.getuid?.() === 0 },
    () => {
      const root = join(scratch, 'repo-locked')
      mkdirSync(join(root, 'locked'), { recursive: true })
      writeFileSync(join(root, 'locked', 'b.ts'), 'export const b = 1\n')
      writeFileSync(join(root, 'c.ts'), 'export const c = 1\n')
      writeFileSync(join(root, 'tsconfig.json'), '{}')
      chmodSync(join(root, 'locked'), 0o000)
      chmodSync(join(root, 'c.ts'), 0o000)
      chmodSync(join(root, 'tsconfig.json'), 0o000)
      try {
        const walk = walkRouteIRFiles(root, 'source')
        assert.deepEqual(walk.files, [])
        assert.deepEqual(walk.configs, [])
        assert.ok(
          walk.truncated.some(t => t.reason === 'unreadable:EACCES' && t.dropped === 3),
          JSON.stringify(walk.truncated),
        )
      } finally {
        chmodSync(join(root, 'locked'), 0o755)
      }
    },
  )
})
