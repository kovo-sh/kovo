/**
 * c89 W1-S3: the pre-enqueue static phase on one shared per-tree program + the node-local gate daemon, and the
 * coverage-typed `TreeVerificationReceipt` a clean pass leaves for the merge train.
 *
 *   1. `run-static-checks.ts` (real process): TS 6 object `CreateSourceFileOptions` hit the shared parse cache
 *      (`parse.bypassed === 0`), misses parse through the per-tree program cache (`shared_program_hits >= 2`), and an
 *      in-process `main(args, ctx)` gets one `StaticCheckContext` whose typed program reuses the checks' own ASTs.
 *   2. `startPreEnqueueStaticRatchets`: the changed scripts parse through the gate daemon (warm blob ASTs on a repeat,
 *      a parse diagnostic is a static failure).
 *   3. A static-only pre-enqueue pass records a `static-only` receipt covering `tsc` + `static`; it never projects to
 *      a fast-suite attestation, so the merge train's gate cache misses (`static_only_receipt:tsc+static`).
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { preEnqueueCommand } from '../scripts/lib/gate-batch-dispatch.mts'
import { shutdownGateDaemon } from '../scripts/lib/gate-daemon-client.mts'
import { runPreEnqueueCheck } from '../scripts/lib/pre-enqueue-check.mts'
import { startPreEnqueueStaticRatchets } from '../scripts/lib/pre-enqueue-static-ratchets.mts'
import {
  readTreeAttestations,
  readTreeVerificationReceipts,
  resolveAttestedGate,
  treeAttestationPath,
  type TreeGit,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUNNER = join(REPO_ROOT, 'scripts/run-static-checks.ts')
const { NODE_TEST_CONTEXT: _parent, ...BASE_ENV } = process.env
const root = mkdtempSync(join(tmpdir(), 'kovo-static-attest-'))
after(() => rmSync(root, { recursive: true, force: true }))
const runtimeDir = join(root, 'xdg')
mkdirSync(runtimeDir, { mode: 0o700 })
chmodSync(runtimeDir, 0o700)
const socketPath = join(runtimeDir, 'kovo-gate-daemon', 'gate-daemon.sock')
after(() => shutdownGateDaemon(socketPath, 1_000))
const ENV = {
  ...BASE_ENV,
  KOVO_PRE_ENQUEUE_STATIC_CHECKS: '1',
  KOVO_GATE_NO_MEMO: '1',
  KOVO_STATE_DIR: join(root, 'state'),
  XDG_RUNTIME_DIR: runtimeDir,
}

describe('run-static-checks: shared per-tree program cache', () => {
  test('object CreateSourceFileOptions never bypass; checks and typed programs share one AST set', t => {
    const dir = join(root, 'runner')
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    mkdirSync(join(dir, 'scripts'), { recursive: true })
    const write = (rel: string, body: string) => writeFileSync(join(dir, rel), body)
    write('scripts/a.ts', 'export const a = 1\n')
    write('scripts/b.ts', 'export const b = 2\n')
    const objectParse = (label: string) =>
      "import ts from 'typescript-v6'\nimport { readFileSync } from 'node:fs'\n" +
      'export function main() {\n' +
      "  for (const f of ['scripts/a.ts', 'scripts/b.ts']) {\n" +
      "    const sf = ts.createSourceFile(f, readFileSync(f, 'utf8'), { languageVersion: ts.ScriptTarget.Latest }, true)\n" +
      `    console.log('${label}', sf.fileName, sf.statements.length)\n` +
      '  }\n  return 0\n}\n'
    write('scripts/check-obj-a.mjs', objectParse('a'))
    write('scripts/check-obj-b.mjs', objectParse('b'))
    write(
      'scripts/check-ctx.mjs',
      "import ts from 'typescript-v6'\nimport { readFileSync } from 'node:fs'\nimport { resolve } from 'node:path'\n" +
        'export function main(argv, ctx) {\n' +
        "  if (!ctx || ctx.tree.root !== process.cwd()) { console.log('no ctx'); return 1 }\n" +
        '  const options = { noLib: true, types: [], target: ts.ScriptTarget.Latest }\n' +
        "  const program = ctx.programs.program(ctx.tree, ['scripts/a.ts'], options)\n" +
        "  const fromProgram = program.getSourceFile(resolve('scripts/a.ts'))\n" +
        "  const direct = ctx.programs.sourceFile(ctx.tree, 'scripts/a.ts', readFileSync('scripts/a.ts', 'utf8'), ts.ScriptTarget.Latest)\n" +
        '  // The typed program reads the same parsed tree the direct parse got (exit 3 otherwise).\n' +
        '  return fromProgram === direct ? 0 : 3\n}\n',
    )
    const specs = ['check-obj-a.mjs', 'check-obj-b.mjs', 'check-ctx.mjs']
    write('specs.tsv', specs.map(s => `${s}\tnode\tscripts/${s}`).join('\n') + '\n')
    const res = spawnSync(process.execPath, [RUNNER, '--specs', 'specs.tsv', '--json'], {
      cwd: dir,
      env: BASE_ENV,
      encoding: 'utf8',
      timeout: 60_000,
    })
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    const summary = JSON.parse(res.stdout) as {
      results: Array<{ label: string; code: number; mode: string }>
      parse: { requests: number; bypassed: number }
      programs: { parse: { hits: number; misses: number; bypassed: number } }
      static_checks: { shared_program_hits: number }
    }
    assert.deepEqual(
      summary.results.map(r => [r.label, r.code, r.mode]),
      specs.map(s => [s, 0, 'in-process']),
    )
    assert.equal(summary.parse.requests, 4)
    assert.equal(summary.parse.bypassed, 0, 'TS 6 object options are served from the cache')
    assert.equal(summary.programs.parse.bypassed, 0)
    // check-obj-b's repeats enter the per-tree cache; the ctx program's a.ts and its direct read are per-tree hits.
    assert.ok(summary.static_checks.shared_program_hits >= 2, JSON.stringify(summary.programs))
    assert.equal(
      summary.programs.parse.misses,
      2,
      'the per-tree cache parses a.ts and b.ts once each',
    )
  })
})

/** A git repo whose gate stub prints a one-check registry (`check-ok`), on main + checked out on `branch`. */
function staticRepo(name: string, opts: { tsconfig: boolean }) {
  const repo = join(root, name)
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args],
      {
        encoding: 'utf8',
      },
    ).trim()
  const commit = (files: Record<string, string>) => {
    for (const [p, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, p)), { recursive: true })
      writeFileSync(join(repo, p), body)
    }
    git('add', '-A')
    git('commit', '-q', '-m', 'work')
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(join(repo, 'scripts', 'lib'), { recursive: true })
  for (const rel of [
    'scripts/run-static-checks.ts',
    'scripts/lib/merge-infra-verdict.mts',
    'scripts/lib/static-check-specs.mts',
    'scripts/lib/static-typescript-hook.mts',
  ])
    copyFileSync(join(REPO_ROOT, rel), join(repo, rel))
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(repo, 'node_modules'))
  git('init', '-q', '-b', 'main')
  const gate =
    '#!/usr/bin/env bash\n[[ "$1 $2" == "--print-static-checks --with-unwired" ]] || exit 2\n' +
    "printf 'ok check\\tnode\\tscripts/check-ok.mjs\\n'\n"
  const tsconfig = {
    compilerOptions: { strict: true, noEmit: true, target: 'es2022', module: 'esnext' },
    include: ['src'],
  }
  const main = commit({
    '.gitignore': '/node_modules\n/.kovo\n',
    'scripts/worker-gate.sh': gate,
    'scripts/check-ok.mjs': 'export function main() { return 0 }\n',
    'src/a.ts': 'export const a: number = 1\n',
    ...(opts.tsconfig ? { 'tsconfig.json': JSON.stringify(tsconfig) } : {}),
  })
  return { repo, git, commit, main }
}

/** stderr writes of `fn` (the static phase's `PRE_ENQUEUE_GATE_DAEMON` telemetry). */
function stderrOf<T>(fn: () => T): { value: T; err: string } {
  let err = ''
  const saved = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    err += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
    return true
  }) as typeof process.stderr.write
  try {
    return { value: fn(), err }
  } finally {
    process.stderr.write = saved
  }
}

describe('pre-enqueue static phase through the gate daemon', () => {
  const s = staticRepo('daemon', { tsconfig: false })
  const settle = () => {
    const run = preEnqueueCommand(s.repo, ENV, (cmd, args, opts) =>
      spawnSync(cmd, args, { ...opts, encoding: 'utf8' }),
    )
    const started = startPreEnqueueStaticRatchets(s.repo, s.main, ENV, run)
    assert.ok(started.kind === 'conclusive' && started.value, JSON.stringify(started))
    return stderrOf(() => started.value!.settle())
  }

  test('changed scripts parse through the daemon: a repeat hits its warm blob AST', () => {
    s.git('checkout', '-q', '-b', 'agents/tool', 'main')
    s.commit({ 'scripts/tool.mjs': 'export const tool = () => 1\n' })
    const first = settle()
    assert.deepEqual(first.value, { kind: 'conclusive', value: null })
    assert.match(first.err, /PRE_ENQUEUE_GATE_DAEMON path=daemon files=1 blob_ast_hits=0 /)
    const second = settle()
    assert.deepEqual(second.value, { kind: 'conclusive', value: null })
    assert.match(second.err, /PRE_ENQUEUE_GATE_DAEMON path=daemon files=1 blob_ast_hits=1 /)
  })

  test('a parse diagnostic in a changed script is a static failure naming the file', () => {
    s.git('checkout', '-q', '-b', 'agents/broken', 'main')
    s.commit({ 'scripts/broken.mjs': 'export const = 1\n' })
    const { value } = settle()
    assert.ok(value.kind === 'conclusive' && value.value, JSON.stringify(value))
    assert.equal(value.value.reason, 'static')
    assert.match(
      value.value.firstError,
      /^gate-daemon parse of the changed scripts: scripts\/broken\.mjs:1:\d+ TS\d+ /,
    )
  })
})

describe('coverage-typed TreeVerificationReceipt', () => {
  test('a static-only pass records tsc + static coverage and never stands in for a fast suite', async () => {
    const s = staticRepo('receipt', { tsconfig: true })
    s.git('checkout', '-q', '-b', 'agents/receipt', 'main')
    const tip = s.commit({ 'src/b.ts': 'export const b: string = "b"\n' })
    s.git('checkout', '-q', 'main')
    const r = runPreEnqueueCheck(
      { repoRoot: s.repo, branch: 'agents/receipt', skip: false },
      { env: { ...ENV, KOVO_PRE_ENQUEUE_RUN_TESTS: '0' } }, // the static-only opt-out
    )
    assert.ok(r.ok, JSON.stringify(r))
    assert.deepEqual([r.tsc, r.selection, r.ran], ['ok', 'static-only', undefined])
    const file = treeAttestationPath(ENV)
    const receipts = readTreeVerificationReceipts(file).filter(e => e.branch === 'agents/receipt')
    assert.equal(receipts.length, 1)
    assert.deepEqual(receipts[0]!.coverage, { kind: 'static-only', checks: ['tsc', 'static'] })
    assert.equal(receipts[0]!.mergedTreeSha, s.git('rev-parse', `${tip}^{tree}`))
    assert.deepEqual(
      readTreeAttestations(file).filter(e => e.branch === 'agents/receipt'),
      [],
    )
    const git: TreeGit = (cwd, args) => {
      const g = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
      return { ok: g.status === 0, out: (g.stdout ?? '').trim() }
    }
    const gate = await resolveAttestedGate(
      { repo: s.repo, baseSha: s.main, tipSha: tip, baseRef: 'main', git },
      {
        env: ENV,
        plan: async () => ({ ok: true, lane: 'scoped', tests: ['tests/a.test.ts'], reason: 'x' }),
      },
    )
    assert.equal(gate.hit, false)
    assert.match(gate.line, /^GATE_TREE_CACHE_MISS .*reason=static_only_receipt:tsc\+static$/)
  })
})
