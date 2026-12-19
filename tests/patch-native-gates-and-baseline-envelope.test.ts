/**
 * Remediation gates use native parsers and typed envelopes only: Gate-1 static checks never re-lex Rust / Ruby with a
 * hand-written delimiter table and never false-green a language without a host-local parser, the patch author's reply is decoded as strict JSON, the focused-file reader reports
 * exactly the lines it returns, and every Gate-6 baseline caller (explicit included) passes the GET/HEAD +
 * grant-read-scope + credential-strip envelope.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  extractFocusedFileContext,
  synthesizeGate6BaselineCaller,
  verifyPatchApplicability,
  verifyStaticAstPostPatch,
} from '../src/server/remediation/patch-workflow.ts'
import { extractJsonBlock } from '../src/server/remediation/patch-workflow-generate.ts'

const ORIGIN = 'http://127.0.0.1:4566'

function tempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-native-gates-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const grant = {
  origin: ORIGIN,
  tier: 2,
  allowLocalLab: true,
  canRead: (o: string) => o === ORIGIN,
  audit: () => {},
} as unknown as Grant

function specWithControl(method: string, pathAndQuery: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'Cross-tenant read',
    steps: [
      {
        id: 'c1',
        role: 'control',
        request: { origin: ORIGIN, method, pathAndQuery, persona: 'alice' },
      },
      {
        id: 'p1',
        role: 'probe',
        request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items/9', persona: 'bob' },
      },
    ],
  } as unknown as DeclarativeReplaySpec
}

const RUST_BEFORE = "pub fn first<'a>(xs: &'a [String]) -> &'a str {\n    &xs[0]\n}\n"
const RUST_AFTER =
  "pub fn first<'a>(xs: &'a [String]) -> Option<&'a str> {\n    xs.first().map(|s| s.as_str())\n}\n"
const RUBY_BEFORE = "# don't trust the caller's {id\ndef show(id)\n  Item.find(id)\nend\n"
const RUBY_AFTER =
  "# don't trust the caller's {id\ndef show(id, user)\n  user.items.find(id)\nend\n"

function fileDiff(file: string, before: string, after: string): string {
  const b = before.trimEnd().split('\n'),
    a = after.trimEnd().split('\n')
  return [
    `--- a/${file}`,
    `+++ b/${file}`,
    `@@ -1,${b.length} +1,${a.length} @@`,
    ...b.map(l => `-${l}`),
    ...a.map(l => `+${l}`),
    '',
  ].join('\n')
}

test('valid Rust lifetimes and Ruby # comments never false-red the static AST and never false-green Gate 1', async t => {
  const repoRoot = tempDir(t, 'repo')
  mkdirSync(join(repoRoot, 'src'), { recursive: true })
  mkdirSync(join(repoRoot, 'app'), { recursive: true })
  writeFileSync(join(repoRoot, 'src/lib.rs'), RUST_BEFORE)
  writeFileSync(join(repoRoot, 'app/items.rb'), RUBY_BEFORE)

  const res = await verifyPatchApplicability({
    registryPolicy: 'allow_public',
    repoRoot,
    repo: 'svc',
    diff:
      fileDiff('src/lib.rs', RUST_BEFORE, RUST_AFTER) +
      fileDiff('app/items.rb', RUBY_BEFORE, RUBY_AFTER),
    fixBefore: '    &xs[0]',
    fixAfter: '    xs.first().map(|s| s.as_str())',
    codeLocations: [{ repo: 'svc', file: 'src/lib.rs', startLine: 2, endLine: 2 }],
  })
  assert.equal(res.applicable, true)
  assert.deepEqual([...res.filesModified].sort(), ['app/items.rb', 'src/lib.rs'])
  // No host-local Rust/Ruby parser and no repo build command: unverified, never `passed`.
  assert.equal(res.syntaxCheck.kind, 'toolchain_unavailable')
  const reason = res.syntaxCheck.kind === 'toolchain_unavailable' ? res.syntaxCheck.reason : ''
  assert.match(reason, /rs:src\/lib\.rs/)
  assert.match(reason, /rb:app\/items\.rb/)
  assert.match(reason, /supply a repo build\/test command/)
  assert.match(res.error ?? '', /refusing false-green pass/)
  // The structural static check itself stays clean (no hand-written delimiter lexer false-red).
  assert.deepEqual(verifyStaticAstPostPatch(repoRoot, ['src/lib.rs', 'app/items.rb']), {
    ok: true,
    issues: [],
  })
})

test('Gate 1 fails closed for every language without a host-local parser when no build command is given', async t => {
  for (const file of [
    'src/index.php',
    'src/Items.cs',
    'src/items.c',
    'src/Main.scala',
    'Gemfile',
    'src/settings.jsonc',
    'src/legacy.pyw',
    'src/view.vue',
  ]) {
    const repoRoot = tempDir(t, 'unlisted')
    mkdirSync(join(repoRoot, 'src'), { recursive: true })
    writeFileSync(join(repoRoot, file), 'line one\nline two\n')
    const res = await verifyPatchApplicability({
      registryPolicy: 'offline_only',
      repoRoot,
      repo: 'svc',
      diff: fileDiff(file, 'line one\nline two\n', 'line one\nline 2\n'),
      fixBefore: 'line two',
      fixAfter: 'line 2',
      codeLocations: [{ repo: 'svc', file, startLine: 2, endLine: 2 }],
    })
    assert.equal(res.applicable, true, file)
    assert.equal(res.syntaxCheck.kind, 'toolchain_unavailable', `${file} must never report passed`)
    assert.match(res.error ?? '', /refusing false-green pass/, file)
  }
})

test('Gate 1 stages the patched repo copy on the disk-backed Kovo scratch root, not os.tmpdir()', async t => {
  const repoRoot = tempDir(t, 'stage-repo')
  writeFileSync(join(repoRoot, 'cfg.json'), '{"a": 1}\n')
  const params = {
    registryPolicy: 'offline_only' as const,
    repoRoot,
    repo: 'svc',
    diff: fileDiff('cfg.json', '{"a": 1}\n', '{"a": 2}\n'),
    fixBefore: '{"a": 1}',
    fixAfter: '{"a": 2}',
    codeLocations: [{ repo: 'svc', file: 'cfg.json', startLine: 1, endLine: 1 }],
  }
  const prev = process.env.KOVO_TMPDIR
  t.after(() => {
    if (prev === undefined) delete process.env.KOVO_TMPDIR
    else process.env.KOVO_TMPDIR = prev
  })
  const scratchRoot = join(tempDir(t, 'scratch'), 'kovo-tmp')
  process.env.KOVO_TMPDIR = scratchRoot
  const res = await verifyPatchApplicability(params)
  assert.equal(res.syntaxCheck.kind, 'passed', res.error ?? '')
  assert.equal(
    existsSync(scratchRoot),
    true,
    'Gate 1 must resolve its staging root via KOVO_TMPDIR',
  )
  assert.deepEqual(readdirSync(scratchRoot), [], 'staged copy is removed after validation')

  const blocker = join(tempDir(t, 'blocked'), 'not-a-dir')
  writeFileSync(blocker, '')
  process.env.KOVO_TMPDIR = join(blocker, 'sub')
  await assert.rejects(() => verifyPatchApplicability(params), /Kovo scratch directory/)
})

test('static gate keeps native TS / JSON parsers and structural conflict-hunk detection', t => {
  const dir = tempDir(t, 'ast')
  writeFileSync(join(dir, 'bad.ts'), 'export const x = (1 + \n')
  writeFileSync(join(dir, 'bad.json'), '{"a": }')
  writeFileSync(
    join(dir, 'conflict.rs'),
    'fn a() {}\n<<<<<<< HEAD\nfn b() {}\n=======\nfn c() {}\n>>>>>>> fix\n',
  )
  writeFileSync(join(dir, 'README.md'), 'Title\n=======\n\nBody\n')
  const out = verifyStaticAstPostPatch(dir, ['bad.ts', 'bad.json', 'conflict.rs', 'README.md'])
  assert.equal(out.ok, false)
  assert.equal(out.issues.length, 3, out.issues.join('\n'))
  assert.match(out.issues[0]!, /^bad\.ts: syntax error/)
  assert.match(out.issues[1]!, /^bad\.json: invalid JSON/)
  assert.equal(out.issues[2], 'conflict.rs: unresolved merge-conflict marker')
})

test('patch author replies decode as strict JSON objects only', () => {
  assert.deepEqual(extractJsonBlock(' {"tool":"read","file":"a.ts"}\n'), {
    tool: 'read',
    file: 'a.ts',
  })
  assert.throws(
    () => extractJsonBlock('```json\n{"tool":"read","file":"a.ts"}\n```'),
    /not strict JSON/,
  )
  assert.throws(() => extractJsonBlock('Here is the patch: {"giveUp":"x"}'), /not strict JSON/)
  assert.throws(() => extractJsonBlock('[{"tool":"read"}]'), /one JSON object/)
})

test('focused file reader reports exactly the line ranges it returns under the char budget', t => {
  const dir = tempDir(t, 'ctx')
  const lines = Array.from({ length: 600 }, (_, i) => `const v${i + 1} = ${i + 1}`)
  writeFileSync(join(dir, 'big.ts'), `${lines.join('\n')}\n`)
  const ctx = extractFocusedFileContext(
    dir,
    'big.ts',
    [{ startLine: 300, endLine: 301 }, { startLine: 560 }],
    4_000,
  )
  assert.equal(ctx.truncated, true)
  assert.ok((ctx.content ?? '').length <= 4_000)
  const returned = (ctx.content ?? '')
    .split('\n')
    .filter(l => /^\d+: /.test(l))
    .map(l => Number(l.split(':')[0]))
  const fromRanges = ctx.includedRanges.flatMap(([s, e]) =>
    Array.from({ length: e - s + 1 }, (_, i) => s + i),
  )
  assert.deepEqual(returned, fromRanges)
  assert.equal(ctx.includedRanges[0]![0], 180, 'window starts at the fixed pad before the target')
  for (const [s, e] of ctx.includedRanges)
    assert.ok(ctx.content?.includes(`--- lines ${s}-${e} of 601 ---`))
})

test('explicit Gate-6 baseline caller passes the same safety envelope as synthesized ones', () => {
  const spec = specWithControl('GET', '/api/items/1')
  const safe = synthesizeGate6BaselineCaller({
    explicitBaselineCaller: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/items/1',
      persona: 'alice',
      headers: {
        Cookie: 'sid=secret',
        Authorization: 'Bearer secret',
        'x-tenant': 'acme',
        'x-bad': 'a\r\nInjected: 1',
      },
    },
    explicitExpectStatus: [200],
    replaySpec: spec,
    grant,
  })
  assert.deepEqual(safe, {
    caller: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/items/1',
      persona: 'alice',
      headers: { 'x-tenant': 'acme' },
    },
    expectStatus: [200],
    source: 'explicit',
  })

  // A mutating explicit caller is never replayed; the spec's read-only control step is used instead.
  const mutating = synthesizeGate6BaselineCaller({
    explicitBaselineCaller: {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      persona: 'alice',
      body: '{}',
    },
    replaySpec: spec,
    grant,
  })
  assert.equal(mutating?.source, 'spec_control')
  assert.equal(mutating?.caller.method, 'GET')

  // Out-of-scope origin, CRLF path, and a POST-only spec leave no safe baseline: fail closed.
  const postOnly = specWithControl('POST', '/api/items')
  for (const explicit of [
    { origin: 'http://127.0.0.1:9', method: 'GET' as const, pathAndQuery: '/api/items/1' },
    { origin: ORIGIN, method: 'GET' as const, pathAndQuery: '/api/items/1\r\nX: y' },
    { origin: ORIGIN, method: 'DELETE' as const, pathAndQuery: '/api/items/1' },
  ]) {
    assert.equal(
      synthesizeGate6BaselineCaller({
        explicitBaselineCaller: explicit,
        replaySpec: postOnly,
        grant,
      }),
      null,
    )
  }
})
