/**
 * Coding-worker prompts direct workers to the ~15s `scripts/worker-self-check.sh --fix` and forbid the unsharded
 * `worker-gate.sh --preflight` inside coding sessions (the sharded pre-enqueue check runs it after exit). Also
 * spawns the real self-check script end to end in a mini git repo with stubbed tools.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { type BacklogItem, generatedBrief } from '../scripts/lib/coord-backlog.mts'
import { buildVelocityPreamble } from '../scripts/lib/dispatch-velocity-preamble.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const velocityModule = join(REPO_ROOT, 'scripts/lib/kovo-dispatch-velocity.mjs')
const { SEAM_CONTRACT_PREAMBLE } = (await import(pathToFileURL(velocityModule).href)) as {
  SEAM_CONTRACT_PREAMBLE: string
}
const SELF_CHECK = 'bash scripts/worker-self-check.sh --fix'
const PREFLIGHT = 'worker-gate.sh --preflight'

/** Every sentence naming the preflight must be the prohibition, never a validation step. */
function assertPreflightOnlyForbidden(text: string, where: string) {
  const flat = text.replace(/\s+/g, ' ')
  assert.ok(flat.includes(SELF_CHECK), `${where} directs workers to ${SELF_CHECK}`)
  assert.match(flat, /Do NOT run the unsharded `bash scripts\/worker-gate\.sh --preflight`/, where)
  assert.match(flat, /Never run backgrounded `sleep` > 15s or `until grep` polling loops/, where)
  for (const sentence of flat.split(/(?<=[.:])\s/).filter(s => s.includes(PREFLIGHT)))
    assert.match(
      sentence,
      /Do NOT|never/i,
      `${where}: preflight only appears as a prohibition: ${sentence}`,
    )
}

describe('coding-worker prompts use worker-self-check', () => {
  it('dispatch-worker velocity preamble', () => {
    const { text } = buildVelocityPreamble('Task.', {
      worktree: '/wt',
      readFile: () => '',
      baseline: null,
    })
    assertPreflightOnlyForbidden(text, 'velocity preamble')
    assert.match(text, /Validate: commit, then run `bash scripts\/worker-self-check\.sh --fix`/)
  })

  it('velocity preamble on a checkout without the self-check keeps tsc + targeted tests', () => {
    const readFile = (p: string) => {
      if (p.endsWith('worker-self-check.sh')) throw new Error('ENOENT')
      return ''
    }
    const { text } = buildVelocityPreamble('Task.', { worktree: '/wt', readFile, baseline: null })
    assert.match(text, /Validate: commit, then run `npx tsc --noEmit --incremental/)
  })

  it('kovo-dispatch seam-contract preamble', () => {
    assertPreflightOnlyForbidden(SEAM_CONTRACT_PREAMBLE, 'seam preamble')
  })

  it('coord-backlog generated brief', () => {
    const item: BacklogItem = {
      id: 'b1',
      source: 'defensive-qa',
      track: 'c60',
      priority: 'p0',
      urgency: 'pull',
      summary: 'Check the fixture contracts.',
      files: ['notes/b1.md'],
      status: 'open',
      createdAt: '2026-12-16T00:00:00.000Z',
      updatedAt: '2026-12-16T00:00:00.000Z',
    }
    const brief = generatedBrief(item)
    assert.ok(brief.includes(`\`${SELF_CHECK}\``))
    assert.ok(!brief.includes('`bash scripts/worker-gate.sh --preflight`'))
  })
})

// ---- real-process: the self-check script in a mini repo with stubbed tools ----

const LOG = 'calls.log'
const logStub = (
  name: string,
  exit = 'process.exitCode = Number(process.env.STUB_FAIL === ' + `'${name}')`,
) =>
  `require('node:fs').appendFileSync('${LOG}', '${name} ' + process.argv.slice(2).join(' ') + '\\n'); ${exit}\n`

function miniRepo(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'self-check-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const write = (rel: string, body: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  write(
    'scripts/worker-self-check.sh',
    readFileSync(join(REPO_ROOT, 'scripts/worker-self-check.sh'), 'utf8'),
  )
  chmodSync(join(dir, 'scripts/worker-self-check.sh'), 0o755)
  write(
    'scripts/self-check-kernel-parity.sh',
    readFileSync(join(REPO_ROOT, 'scripts/self-check-kernel-parity.sh'), 'utf8'),
  )
  // The shared node selector (fail-closed source) and its pin = this test's own node, so PATH is kept.
  for (const rel of ['scripts/lib/prefer-mise-node.sh', 'scripts/lib/node-runtime-pin.mts'])
    write(rel, readFileSync(join(REPO_ROOT, rel), 'utf8'))
  write('mise.toml', `[tools]\nnode = "${process.version.slice(1)}"\n`)
  write('scripts/check-contract-change.ts', logStub('parity'))
  write('package.json', '{"type":"commonjs"}\n')
  write(
    'scripts/check-oxfmt-changed.mjs',
    logStub('oxfmt').replace("require('node:fs')", "(await import('node:fs'))"),
  )
  write('node_modules/typescript/bin/tsc', logStub('tsc'))
  // Step 6 (static ratchets) runs in the background and is covered by tests/worker-self-check-static-ratchets.test.ts;
  // a silent pass stub keeps the steps 1-5 call order deterministic here.
  write('scripts/lib/pre-enqueue-static-ratchets.mts', 'process.exitCode = 0\n')
  write('scripts/check-kernel-purity.ts', logStub('purity'))
  write('scripts/gen-kernel-manifest.ts', logStub('manifest'))
  write(
    'scripts/lib/preflight-test-select.ts',
    logStub('select', '') +
      "console.log(JSON.stringify({ mode: 'scoped', reason: 'r', selectedTests: ['tests/a.test.ts'], deferredTests: ['tests/z.test.ts'] }))\n",
  )
  write('tests/a.test.ts', "require('node:test').it('ok', () => {})\n")
  write('scripts/kernel-manifest.json', JSON.stringify({ files: ['src/kernel.ts'] }))
  write('src/kernel.ts', 'k\n')
  write('src/other.ts', 'o\n')
  write('.gitignore', `${LOG}\nnode_modules\n.kovo\n`)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: dir, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  git('init', '-q', '-b', 'main')
  git('-c', 'user.email=t@t', '-c', 'user.name=t', 'add', '-A')
  git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'base')
  git('checkout', '-qb', 'agents/x')
  return dir
}

function run(dir: string, args: string[], env: Record<string, string> = {}) {
  const r = spawnSync('bash', ['scripts/worker-self-check.sh', ...args], {
    cwd: dir,
    encoding: 'utf8',
    env: { ...process.env, KOVO_GATE_BASE_REF: 'main', ...env },
    timeout: 20_000,
  })
  let calls: string[] = []
  try {
    calls = readFileSync(join(dir, LOG), 'utf8').trim().split('\n')
  } catch {
    calls = []
  }
  rmSync(join(dir, LOG), { force: true })
  return { code: r.status, out: r.stdout + r.stderr, calls }
}

describe('scripts/worker-self-check.sh (real process)', { concurrency: true }, () => {
  it('non-kernel diff: --fix oxfmt write + check, tsc, selected tests; no kernel checks', t => {
    const dir = miniRepo(t)
    writeFileSync(join(dir, 'src/other.ts'), 'o2\n')
    const r = run(dir, ['--fix'])
    assert.equal(r.code, 0, r.out)
    assert.deepEqual(
      r.calls.map(c => c.split(' ')[0]),
      ['oxfmt', 'oxfmt', 'tsc', 'select'],
    )
    assert.match(r.calls[0]!, /--write/)
    assert.match(r.calls[3]!, /--changed src\/other\.ts/)
    assert.match(r.out, /deferred to pre-enqueue-check: tests\/z\.test\.ts/)
    assert.match(r.out, /no kernel files touched/)
    assert.match(r.out, /worker-self-check: OK/)
  })

  it('kernel diff runs purity + manifest; a failing step exits 1', t => {
    const dir = miniRepo(t)
    writeFileSync(join(dir, 'src/kernel.ts'), 'k2\n')
    const ok = run(dir, [])
    assert.equal(ok.code, 0, ok.out)
    assert.deepEqual(
      ok.calls.map(c => c.split(' ')[0]),
      ['oxfmt', 'tsc', 'select', 'purity', 'manifest', 'parity'],
    )
    const bad = run(dir, [], { STUB_FAIL: 'tsc' })
    assert.equal(bad.code, 1, bad.out)
    assert.match(bad.out, /worker-self-check: FAILED/)
  })

  it('usage errors exit 2', t => {
    const dir = miniRepo(t)
    assert.equal(run(dir, ['--bogus']).code, 2)
    assert.equal(run(dir, ['--base']).code, 2)
  })
})
