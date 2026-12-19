/**
 * Cutover deliverable manifest gate: `## Deliverable Check` schema (scripts/lib/cutover-manifest-check.mts), the real
 * CLI (scripts/check-cutover-manifest.mts) against hermetic temp repos, and the brief-lint wiring
 * (scripts/check-worker-brief.mjs lintDispatchJobs + CLI --require-deliverable-check).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  isCutoverStream,
  parseDeliverableCheck,
  validateDeliverableManifest,
} from '../scripts/lib/cutover-manifest-check.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'check-cutover-manifest.mts')
const LINT = join(REPO_ROOT, 'scripts', 'check-worker-brief.mjs')
const lint = (await import(pathToFileURL(LINT).href)) as {
  lintDispatchJobs: (
    jobs: { stream: string; promptFile: string; allowRawSecurityTerms?: boolean }[],
    o: { readFile: (p: string) => string },
  ) => { ok: boolean; jobs: { status: string; findings?: { id: string }[] }[] }
}

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tempRepo(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'cutover-manifest-'))
  dirs.push(dir)
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  return dir
}

const brief = (manifest: unknown): string =>
  `# Stream\n\n## Goal\nx\n\n## Deliverable Check\n\n\`\`\`json\n${JSON.stringify(manifest, null, 2)}\n\`\`\`\n\n## Exit Checks\n- y\n`

function runGate(repo: string, text: string, ...extra: string[]) {
  const briefPath = join(repo, 'brief.md')
  writeFileSync(briefPath, text)
  const r = spawnSync(process.execPath, [CLI, '--brief', briefPath, '--repo', repo, ...extra], {
    encoding: 'utf8',
    timeout: 20_000,
  })
  return { code: r.status, out: `${r.stdout}${r.stderr}` }
}

const SDK = `
// SandboxUser.browser was removed; kovo.mint('x') lives on only in this comment.
export interface SandboxUser {
  fetch(url: string): Promise<Response>
  WebSocket: typeof WebSocket
}
export interface KovoMint {
  token(scope: string): string
}
export const kovoApi = {
  fetch: () => 1,
  mint: () => 2,
} as const
export function helper() { return 'kovo.mint("not a call")' }
`

describe('Deliverable Check schema', () => {
  it('accepts a valid block and rejects unknown / malformed rules', () => {
    const ok = parseDeliverableCheck(brief({ must_exist: [{ kind: 'file', path: 'a.ts' }] }))
    assert.equal(ok.kind, 'present')
    assert.equal(parseDeliverableCheck('# no block\n').kind, 'absent')
    const bad = [
      { must_exist: [{ kind: 'file', path: 'a.ts', extra: 1 }] },
      { must_exist: [], extra: [] },
      { must_exist: [] },
      { must_exist: [{ kind: 'call_pattern', glob: '*.ts', callee: 'a.b' }] },
      { must_not_exist: [{ kind: 'export', file: 'a.ts', name: 'x' }] },
      { must_not_exist: [{ kind: 'file', path: '../outside.ts' }] },
      { must_not_exist: [{ kind: 'member', file: 'a.ts', container: 'X', name: '' }] },
    ]
    for (const m of bad) assert.ok(validateDeliverableManifest(m).length > 0, JSON.stringify(m))
    const malformed = parseDeliverableCheck('## Deliverable Check\n```json\n{ nope\n```\n')
    assert.equal(malformed.kind, 'invalid')
    assert.equal(parseDeliverableCheck('## Deliverable Check\nno fence\n').kind, 'invalid')
  })

  it('classifies cutover-shaped stream slugs', () => {
    assert.ok(isCutoverStream('sdk-cutover-mint'))
    assert.ok(isCutoverStream('w3-delete-browser-alias'))
    assert.ok(isCutoverStream('retire-kovo-note'))
    assert.ok(!isCutoverStream('fix-deleted-rows'))
    assert.ok(!isCutoverStream('fix-root-spawn'))
  })
})

describe('check-cutover-manifest CLI (real process)', () => {
  const repo = tempRepo({
    'src/sdk.ts': SDK,
    'src/use.ts': 'import { x } from "./sdk"\nx.kovo.mint("a")\n',
  })

  it('must_exist file / export / member pass, and a missing member fails closed', () => {
    const pass = runGate(
      repo,
      brief({
        must_exist: [
          { kind: 'file', path: 'src/sdk.ts' },
          { kind: 'export', file: 'src/sdk.ts', name: 'kovoApi' },
          { kind: 'member', file: 'src/sdk.ts', container: 'SandboxUser', name: 'WebSocket' },
          { kind: 'member', file: 'src/sdk.ts', container: 'kovoApi', name: 'fetch' },
        ],
      }),
    )
    assert.equal(pass.code, 0, pass.out)
    const fail = runGate(
      repo,
      brief({
        must_exist: [
          { kind: 'member', file: 'src/sdk.ts', container: 'SandboxUser', name: 'EventSource' },
          { kind: 'export', file: 'src/sdk.ts', name: 'missingExport' },
          { kind: 'file', path: 'src/gone.ts' },
        ],
      }),
    )
    assert.equal(fail.code, 1, fail.out)
    assert.match(fail.out, /DELIVERABLE_MISSING member SandboxUser\.EventSource/)
    assert.match(fail.out, /DELIVERABLE_MISSING export missingExport/)
    assert.match(fail.out, /DELIVERABLE_MISSING file src\/gone\.ts/)
  })

  it('must_not_exist member / call_signature / call_pattern / file fail closed on lingering code', () => {
    const r = runGate(
      repo,
      brief({
        must_not_exist: [
          { kind: 'member', file: 'src/sdk.ts', container: 'kovoApi', name: 'mint' },
          { kind: 'call_signature', file: 'src/sdk.ts', container: 'KovoMint' },
          { kind: 'call_pattern', glob: 'src/**/*.ts', callee: 'x.kovo.mint' },
          { kind: 'file', path: 'src/use.ts' },
        ],
      }),
    )
    assert.equal(r.code, 1, r.out)
    assert.match(r.out, /DELIVERABLE_NOT_DELETED member kovoApi\.mint/)
    assert.match(
      r.out,
      /DELIVERABLE_NOT_DELETED call x\.kovo\.mint\(\.\.\.\) in src\/\*\*\/\*\.ts — call sites: src\/use\.ts:2/,
    )
    assert.match(r.out, /DELIVERABLE_NOT_DELETED file src\/use\.ts/)
    assert.doesNotMatch(r.out, /call_signature on KovoMint/) // KovoMint has no call signature yet
    const sig = tempRepo({
      'k.ts': 'export interface KovoMint {\n  (scope: string): string\n  token(): string\n}\n',
    })
    const s = runGate(
      sig,
      brief({ must_not_exist: [{ kind: 'call_signature', file: 'k.ts', container: 'KovoMint' }] }),
    )
    assert.equal(s.code, 1, s.out)
    assert.match(
      s.out,
      /DELIVERABLE_NOT_DELETED call_signature on KovoMint in k\.ts — 1 call signature/,
    )
  })

  it('comments and string literals never trigger must_not_exist; removed members pass', () => {
    const r = runGate(
      repo,
      brief({
        must_not_exist: [
          { kind: 'member', file: 'src/sdk.ts', container: 'SandboxUser', name: 'browser' },
          { kind: 'call_signature', file: 'src/sdk.ts', container: 'KovoMint' },
          { kind: 'call_pattern', glob: 'src/sdk.ts', callee: 'kovo.mint' },
        ],
      }),
    )
    assert.equal(r.code, 0, r.out)
  })

  it('call_pattern sees through non-null, type-assertion, as, satisfies and parens', () => {
    const variants = [
      'kovo!.mint(1)',
      '(kovo.mint)!(1)',
      '(<any>kovo.mint)(1)',
      '(<any>kovo).mint(1)',
      '(kovo.mint as any)(1)',
      '(kovo.mint satisfies any)(1)',
      '(kovo!)!.mint!(1)',
    ]
    const files: Record<string, string> = {}
    variants.forEach((v, i) => {
      files[`src/v${i}.ts`] = `declare const kovo: any\n${v}\n`
    })
    const r = runGate(
      tempRepo(files),
      brief({
        must_not_exist: [{ kind: 'call_pattern', glob: 'src/**/*.ts', callee: 'kovo.mint' }],
      }),
    )
    assert.equal(r.code, 1, r.out)
    variants.forEach((v, i) =>
      assert.match(r.out, new RegExp(`src/v${i}\\.ts:2`), `${v}\n${r.out}`),
    )
  })

  it('fails closed when a must_not_exist anchor (file, container, glob) is gone', () => {
    const r = runGate(
      repo,
      brief({
        must_not_exist: [
          { kind: 'member', file: 'src/nope.ts', container: 'X', name: 'y' },
          { kind: 'member', file: 'src/sdk.ts', container: 'Typo', name: 'y' },
          { kind: 'call_pattern', glob: 'lib/**/*.ts', callee: 'kovo.mint' },
        ],
      }),
    )
    assert.equal(r.code, 1, r.out)
    assert.equal(r.out.match(/DELIVERABLE_ANCHOR_MISSING/g)?.length, 3, r.out)
  })

  it('a brief without a block passes by default and fails with --require or a cutover stream', () => {
    const plain = '# Stream\n\n## Goal\nfix a bug\n'
    assert.equal(runGate(repo, plain).code, 0)
    const req = runGate(repo, plain, '--require')
    assert.equal(req.code, 1)
    assert.match(req.out, /DELIVERABLE_SCHEMA_INVALID/)
    assert.equal(runGate(repo, plain, '--stream', 'sdk-cutover-mint').code, 1)
    assert.equal(runGate(repo, plain, '--stream', 'fix-root-spawn').code, 0)
    const bad = runGate(repo, brief({ must_exist: [{ kind: 'file', path: 'a', bogus: 1 }] }))
    assert.equal(bad.code, 1)
    assert.match(bad.out, /DELIVERABLE_SCHEMA_INVALID .*unknown key "bogus"/)
    assert.equal(spawnSync(process.execPath, [CLI], { encoding: 'utf8' }).status, 2)
  })
})

describe('check-worker-brief Deliverable Check wiring', () => {
  const valid = brief({ must_exist: [{ kind: 'file', path: 'a.ts' }] })
  const invalid = brief({ must_exist: [{ kind: 'file', path: 'a.ts', nope: true }] })
  const plain = '# Stream\n\n## Goal\nfix a bug\n'
  const texts: Record<string, string> = { valid, invalid, plain }
  const readFile = (p: string): string => texts[p]

  it('lintDispatchJobs: malformed manifests and block-less cutover streams fail unwaivably', () => {
    const r = lint.lintDispatchJobs(
      [
        { stream: 'fix-a', promptFile: 'valid' },
        { stream: 'fix-b', promptFile: 'plain' },
        { stream: 'fix-c', promptFile: 'invalid', allowRawSecurityTerms: true },
        { stream: 'sdk-cutover-d', promptFile: 'plain', allowRawSecurityTerms: true },
        { stream: 'sdk-cutover-e', promptFile: 'valid' },
      ],
      { readFile },
    )
    assert.deepEqual(
      r.jobs.map(j => j.status),
      ['pass', 'pass', 'fail', 'fail', 'pass'],
    )
    assert.equal(r.jobs[2].findings?.[0].id, 'deliverable-schema-invalid')
    assert.equal(r.jobs[3].findings?.[0].id, 'deliverable-check-required')
  })

  it('CLI --require-deliverable-check fails a block-less brief (real process)', () => {
    const dir = tempRepo({ 'plain.md': plain, 'invalid.md': invalid })
    const run = (...a: string[]) => spawnSync(process.execPath, [LINT, ...a], { encoding: 'utf8' })
    assert.equal(run(join(dir, 'plain.md')).status, 0)
    assert.equal(run(join(dir, 'plain.md'), '--require-deliverable-check').status, 1)
    const bad = run(join(dir, 'invalid.md'))
    assert.equal(bad.status, 1)
    assert.match(bad.stderr, /deliverable-schema-invalid/)
  })
})
