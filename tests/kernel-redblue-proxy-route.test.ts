/**
 * The kernel review loop's reviewer/author dispatches take the Claude proxy custody route (dispatch-worker
 * `--model opus-cyber`, credentials in the child env only) when the custody file is complete, fall back to the
 * standard host-login route with the typed `cyber-env-missing` reason otherwise, and fail closed when the proxy pins
 * a model other than the reviewer model. Real CLI process; the fake dispatch-worker resolves `--model` with the real
 * `loadCyberEnv` exactly as dispatch-worker does and reports presence flags only (never values).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, it } from 'node:test'

const REPO = resolve(import.meta.dirname, '..')
const SCRIPT = join(REPO, 'scripts', 'kernel-redblue-loop.mjs')
const CYBER_LIB = join(REPO, 'scripts', 'lib', 'dispatch-cyber-env.mts')
const SECRET = 'sk-proxy-canary-0000'

type Report = { role: string; route: string; model: string | null; creds: boolean; leaked: boolean }

function setup(custody: string | null) {
  const root = mkdtempSync(join(tmpdir(), 'redblue-proxy-'))
  const wt = join(root, 'wt')
  mkdirSync(join(wt, 'tests'), { recursive: true })
  writeFileSync(
    join(wt, 'tests', 'fuzz.test.ts'),
    "import test from 'node:test'\ntest('fuzz', () => {})\n",
  )
  const git = (...a: string[]) =>
    spawnSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', ...a], {
      cwd: wt,
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'kernel-branch')
  git('add', '-A')
  git('-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'init', '--no-verify')
  const custodyFile = join(root, 'anthropic-cyber.env')
  if (custody !== null) writeFileSync(custodyFile, custody, { mode: 0o600 })
  const reports = join(root, 'reports.jsonl')
  const bin = join(root, 'fake-dispatch.mjs')
  writeFileSync(
    bin,
    [
      "import { appendFileSync } from 'node:fs'",
      `import { isCyberModel, loadCyberEnv } from ${JSON.stringify(CYBER_LIB)}`,
      'const argv = process.argv.slice(2)',
      "const i = argv.indexOf('--model')",
      "const alias = i >= 0 ? argv[i + 1] : 'opus'",
      'const cyber = isCyberModel(alias) ? loadCyberEnv(alias, process.env) : null',
      `const secret = ${JSON.stringify(SECRET)}`,
      'const leaked = argv.some(a => a.includes(secret)) || Object.values(process.env).some(v => v === secret)',
      'const report = { role: process.env.KOVO_REDBLUE_ROLE, route: cyber ? "proxy" : "standard",',
      '  model: cyber?.ok ? cyber.model : null, creds: Boolean(cyber?.ok && cyber.authEnv.ANTHROPIC_BASE_URL), leaked }',
      `appendFileSync(${JSON.stringify(reports)}, JSON.stringify(report) + '\\n')`,
      "console.log('[dispatch-worker] DONE status=handoff exit=42 mode=implement')",
      'process.exitCode = 42',
    ].join('\n'),
  )
  const run = () =>
    spawnSync(
      process.execPath,
      [
        SCRIPT,
        '--worktree',
        wt,
        '--base',
        'HEAD',
        '--bypass-id',
        'proxy-route-case',
        '--fuzz-test',
        'tests/fuzz.test.ts',
      ],
      {
        encoding: 'utf8',
        timeout: 30_000,
        env: {
          ...process.env,
          NODE_TEST_CONTEXT: undefined,
          ANTHROPIC_API_KEY: undefined,
          ANTHROPIC_AUTH_TOKEN: undefined,
          KOVO_CYBER_ENV_FILE: custodyFile,
          KOVO_REDBLUE_DISPATCH_BIN: bin,
          KOVO_REDBLUE_LOG_DIR: join(root, 'logs'),
        } as NodeJS.ProcessEnv,
      },
    )
  const read = (): Report[] =>
    existsSync(reports)
      ? readFileSync(reports, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l) as Report)
      : []
  return { run, read, cleanup: () => rmSync(root, { recursive: true, force: true }) }
}

describe('kernel-redblue-loop: Claude proxy dispatch route', () => {
  it('a complete custody file routes the reviewer through the proxy on claude-opus-5-5', () => {
    const s = setup(`ANTHROPIC_BASE_URL=http://127.0.0.1:9/\nANTHROPIC_API_KEY=${SECRET}\n`)
    try {
      const r = s.run()
      assert.equal(r.status, 42, r.stderr)
      assert.deepEqual(s.read(), [
        { role: 'reviewer', route: 'proxy', model: 'claude-opus-5-5', creds: true, leaked: false },
      ])
      assert.ok(
        !r.stdout.includes(SECRET) && !r.stderr.includes(SECRET),
        'credentials never reach loop output',
      )
    } finally {
      s.cleanup()
    }
  })

  it('a missing custody file takes the standard route with reason cyber-env-missing', () => {
    const s = setup(null)
    try {
      const r = s.run()
      assert.equal(r.status, 42, r.stderr)
      assert.deepEqual(s.read(), [
        { role: 'reviewer', route: 'standard', model: null, creds: false, leaked: false },
      ])
      assert.ok(
        r.stderr.includes('standard route (cyber-env-missing: unreadable:ENOENT)'),
        r.stderr,
      )
    } finally {
      s.cleanup()
    }
  })

  it('a proxy pinned to another model fails closed without dispatching', () => {
    const s = setup(
      `ANTHROPIC_BASE_URL=http://127.0.0.1:9/\nANTHROPIC_AUTH_TOKEN=${SECRET}\nKOVO_CYBER_OPUS_MODEL=claude-sonnet-5-5\n`,
    )
    try {
      const r = s.run()
      assert.equal(r.status, 1, r.stderr)
      assert.deepEqual(s.read(), [])
      assert.ok(
        /status=error/.test(r.stdout) && r.stdout.includes('proxy-model-mismatch'),
        r.stdout,
      )
      assert.ok(!r.stdout.includes(SECRET) && !r.stderr.includes(SECRET))
    } finally {
      s.cleanup()
    }
  })
})
