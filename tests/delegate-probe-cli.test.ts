import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

interface DispatchJob {
  mode: string
  out?: string
  model: string
}
const { parseDispatchArgs } = (await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)) as {
  parseDispatchArgs(argv: string[], opts: { cwd: string }): { jobs: DispatchJob[] }
}
const SCRIPT = fileURLToPath(new URL('../scripts/delegate-probe.mts', import.meta.url))

interface DryRun {
  argv: string[]
  dispatchArgv: string[]
  promptFile: string
  out: string
}

function sandbox(t: TestContext): string {
  const home = mkdtempSync(join(tmpdir(), 'delegate-probe-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

function runProbe(home: string, args: string[], env: Record<string, string> = {}) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    env: { ...process.env, HOME: home, ...env },
    timeout: 10_000,
  })
}

function dryRun(home: string, args: string[]): DryRun {
  const res = runProbe(home, [...args, '--dry-run'])
  assert.equal(res.status, 0, res.stderr)
  return JSON.parse(res.stdout) as DryRun
}

function flagValue(argv: string[], flag: string): string | undefined {
  const i = argv.indexOf(flag)
  return i < 0 ? undefined : argv[i + 1]
}

test('dry-run default research mode writes a <= 10-line read-only prompt under ~/.cache/kovo/delegate-probes', t => {
  const home = sandbox(t)
  const r = dryRun(home, ['--ask', 'Where is the lease queue drained?'])
  const dir = join(home, '.cache', 'kovo', 'delegate-probes')
  assert.ok(r.promptFile.startsWith(dir) && r.out.startsWith(dir) && r.out.endsWith('.md'))
  assert.equal(flagValue(r.dispatchArgv, '--mode'), 'research')
  assert.equal(flagValue(r.dispatchArgv, '--effort'), 'medium')
  assert.equal(flagValue(r.dispatchArgv, '--timeout-sec'), '900')
  assert.equal(flagValue(r.dispatchArgv, '--model'), undefined)
  const prompt = readFileSync(r.promptFile, 'utf8')
  assert.match(prompt, /Where is the lease queue drained\?/)
  assert.match(prompt, /<= 10 lines/)
  assert.match(prompt, /`file:line`/)
  assert.match(prompt, /zero repo edits/)
  assert.match(prompt, /Zero raw dumps/)
  // The real dispatcher parser accepts every flag the wrapper emits.
  const opts = parseDispatchArgs(r.dispatchArgv, { cwd: home })
  assert.equal(opts.jobs.length, 1)
  assert.equal(opts.jobs[0].mode, 'research')
  assert.equal(opts.jobs[0].out, r.out)
})

test('dry-run ops mode with --files, custom --out and sol model drops codex-invalid --effort', t => {
  const home = sandbox(t)
  const out = join(home, 'custom', 'result.md')
  const r = dryRun(home, [
    '--ask',
    'Check pool disk',
    '--mode',
    'ops',
    '--files',
    'a.ts, src/b.ts',
    '--out',
    out,
  ])
  assert.equal(r.out, out)
  assert.equal(flagValue(r.dispatchArgv, '--mode'), 'ops')
  const prompt = readFileSync(r.promptFile, 'utf8')
  assert.match(prompt, /- a\.ts\n- src\/b\.ts/)
  assert.equal(parseDispatchArgs(r.dispatchArgv, { cwd: home }).jobs[0].mode, 'ops')
  const sol = dryRun(home, [
    '--ask',
    'q',
    '--model',
    'sol',
    '--effort',
    'high',
    '--timeout-sec',
    '60',
  ])
  assert.equal(flagValue(sol.dispatchArgv, '--model'), 'sol')
  assert.equal(flagValue(sol.dispatchArgv, '--effort'), undefined)
  assert.equal(parseDispatchArgs(sol.dispatchArgv, { cwd: home }).jobs[0].model, 'sol')
})

test('invalid flags fail closed with a non-zero exit', t => {
  const home = sandbox(t)
  for (const args of [
    ['--ask', 'q', '--bogus'],
    ['--mode', 'research'],
    ['--ask', 'q', '--mode', 'implement'],
    ['--ask', 'q', '--effort', 'max'],
    ['--ask', 'q', '--timeout-sec', '0'],
    ['--ask', 'q', '--files', '../etc/x'],
  ]) {
    const res = runProbe(home, [...args, '--dry-run'])
    assert.notEqual(res.status, 0, args.join(' '))
    assert.match(res.stderr, /delegate-probe:/)
  }
})

test('real run spawns the dispatcher end to end and prints the out head + exit status', t => {
  const home = sandbox(t)
  const shim = join(home, 'dispatch-shim.mjs')
  writeFileSync(
    shim,
    [
      "import { writeFileSync, readFileSync } from 'node:fs'",
      'const a = process.argv.slice(2)',
      'const v = f => a[a.indexOf(f) + 1]',
      "readFileSync(v('--prompt-file'), 'utf8')",
      "writeFileSync(v('--out'), Array.from({ length: 20 }, (_, i) => `line-${i + 1}`).join('\\n'))",
      'process.exit(3)',
    ].join('\n'),
  )
  const out = join(home, 'res', 'probe.md')
  const res = runProbe(home, ['--ask', 'q', '--out', out], { KOVO_DELEGATE_PROBE_DISPATCH: shim })
  assert.equal(res.status, 3, res.stderr)
  assert.ok(existsSync(out))
  assert.match(res.stdout, new RegExp(`out=${out.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`))
  assert.match(res.stdout, /status=3/)
  assert.match(res.stdout, /line-12\n$/)
  assert.doesNotMatch(res.stdout, /line-13/)
})

test('repo code carries no hardcoded host home path', () => {
  const src = readFileSync(SCRIPT, 'utf8')
  assert.doesNotMatch(src, /\/home\/[a-z]|\/Users\/[A-Za-z]|\/root\//)
  assert.match(src, /homedir\(\)/)
})
