/**
 * ENCODE-ANTI-SEQUENCING a: `analyzeDagCriticalPath` structural violations fail a `--dag` launch closed pre-spawn
 * (exit 2, `DAG_PARALLELISM_VIOLATION`) unless an audited `--allow-deep-dag <reason>` / `"allowDeepDagReason"`
 * names why. Real-process cases spawn the dispatcher's `--validate` / `--dry-run` (both reject before any plan).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
const { parseDispatchArgs } = (await import(pathToFileURL(DISPATCH).href)) as {
  parseDispatchArgs(
    argv: string[],
    o: { env: Record<string, string>; cwd: string; notice: (l: string) => void },
  ): { dagCriticalPath: { criticalPathDepth: number } }
}

const dir = mkdtempSync(join(tmpdir(), 'dag-gate-'))
after(() => rmSync(dir, { recursive: true, force: true }))

type Node = { id: string; lease?: string[]; dependsOn?: string[] }
function manifest(
  name: string,
  nodes: Node[],
  extra: Record<string, unknown> | null = null,
): string {
  for (const n of nodes)
    writeFileSync(
      join(dir, `${n.id}.md`),
      `# Task ${n.id}\n\nAdd a small helper and one focused test.\n`,
    )
  const jobs = nodes.map(n => ({ ...n, stream: `dag-gate-${n.id}`, promptFile: `${n.id}.md` }))
  const path = join(dir, name)
  writeFileSync(path, JSON.stringify(extra ? { ...extra, jobs } : jobs))
  return path
}

const chain = (ids: string[]): Node[] =>
  ids.map((id, i) => ({ id, ...(i ? { dependsOn: [ids[i - 1]!] } : {}) })) // leases only cost parse time here
const DEEP = manifest('deep.json', chain(['a', 'b', 'c', 'd']))
const BLOCKER = manifest('blocker.json', [
  { id: 'big', lease: [1, 2, 3, 4, 5, 6].map(i => `src/server/big-${i}.ts`) },
  { id: 'w1', lease: ['scripts/w1.mts'], dependsOn: ['big'] },
  { id: 'w2', lease: ['scripts/w2.mts'], dependsOn: ['big'] },
])
const CLEAN = manifest('clean.json', [...chain(['p', 'q', 'r']), { id: 's', dependsOn: ['p'] }])
const DEEP_MANIFEST_OVERRIDE = manifest('deep-override.json', chain(['e', 'f', 'g', 'h']), {
  allowDeepDagReason: 'e, f, g, h: justified serial cutover',
})

const env = { PATH: process.env.PATH ?? '', HOME: dir, KOVO_POOL_OFF: '1' }
/** The real script end to end (one spawn); every other case runs its exported `main` in process. */
function spawnDispatch(args: string[]) {
  const r = spawnSync(process.execPath, [DISPATCH, ...args], { cwd: REPO, env, encoding: 'utf8' })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}
const dispatch = (args: string[]) => runKovoDispatchCli(args, { cwd: REPO, env })

describe('dag-parallelism gate fails closed pre-spawn', () => {
  it('rejects a 4-hop serial DAG with exit 2 and DAG_PARALLELISM_VIOLATION (--validate and --dry-run)', async () => {
    const v = spawnDispatch(['--validate', '--dag', DEEP])
    assert.equal(v.code, 2)
    assert.match(v.stderr, /PREFLIGHT_FAIL code=DAG_PARALLELISM_VIOLATION/)
    assert.match(v.stderr, /CRITICAL_PATH_TOO_DEEP \[a, b, c, d\]/)
    assert.match(v.stderr, /fix: drop dependsOn\/afterBranches edges/)
    assert.equal(JSON.parse(v.stdout).errors[0].code, 'DAG_PARALLELISM_VIOLATION')
    const d = await dispatch(['--dry-run', '--dag', DEEP])
    assert.equal(d.code, 2)
    assert.match(d.stderr, /error: DAG_PARALLELISM_VIOLATION/)
  })

  it('rejects an oversized blocker (> 5 production files, >= 2 waiters) with exit 2', async () => {
    const v = await dispatch(['--validate', '--dag', BLOCKER])
    assert.equal(v.code, 2)
    assert.match(v.stderr, /PREFLIGHT_FAIL code=DAG_PARALLELISM_VIOLATION/)
    assert.match(v.stderr, /OVERSIZED_CRITICAL_BLOCKER \[big\]/)
  })

  it('passes a deep DAG with an audited --allow-deep-dag reason and logs the override', async () => {
    const v = await dispatch([
      '--validate',
      '--dag',
      DEEP,
      '--allow-deep-dag',
      'a, b, c, d: justified serial cutover',
    ])
    assert.equal(v.code, 0, v.stderr)
    assert.equal(JSON.parse(v.stdout).ok, true)
    const lines: string[] = []
    const opts = parseDispatchArgs(
      ['--dag', DEEP, '--allow-deep-dag', 'a, b, c, d: justified serial cutover'],
      {
        env,
        cwd: REPO,
        notice: l => lines.push(l),
      },
    )
    assert.equal(opts.dagCriticalPath.criticalPathDepth, 4)
    assert.ok(
      lines.includes(
        '[kovo-dispatch] DAG_PARALLELISM_OVERRIDE codes=CRITICAL_PATH_TOO_DEEP reason="a, b, c, d: justified serial cutover"',
      ),
      lines.join('\n'),
    )
  })

  it('passes a deep DAG whose manifest object carries "allowDeepDagReason"', async () => {
    assert.equal((await dispatch(['--validate', '--dag', DEEP_MANIFEST_OVERRIDE])).code, 0)
    const lines: string[] = []
    parseDispatchArgs(['--dag', DEEP_MANIFEST_OVERRIDE], {
      env,
      cwd: REPO,
      notice: l => lines.push(l),
    })
    assert.ok(
      lines.some(
        l => l.includes('DAG_PARALLELISM_OVERRIDE') && l.includes('justified serial cutover'),
      ),
    )
  })

  it('refuses an override that misses a flagged job id, with a fix line that passes when pasted', async () => {
    const v = await dispatch([
      '--validate',
      '--dag',
      DEEP,
      '--allow-deep-dag',
      'a, b and d-2: scan',
    ])
    assert.equal(v.code, 2)
    assert.match(v.stderr, /must name every job it overrides; missing c, d\b/)
    const fixed = /"allowDeepDagReason": ("(?:[^"\\]|\\.)*")/.exec(
      JSON.parse(v.stdout).errors[0].message,
    )
    assert.ok(fixed, v.stdout)
    const pasted = JSON.parse(fixed[1]!) as string
    const ok = await dispatch(['--validate', '--dag', DEEP, '--allow-deep-dag', pasted])
    assert.equal(ok.code, 0, ok.stderr)
  })

  it('fails closed on a missing or short (< 8 chars) override reason', async () => {
    const short = await dispatch(['--validate', '--dag', DEEP, '--allow-deep-dag', 'short'])
    assert.equal(short.code, 2)
    assert.match(
      short.stderr,
      /PREFLIGHT_FAIL code=DAG_PARALLELISM_VIOLATION .*needs a reason of >= 8 chars/,
    )
    const blank = await dispatch(['--validate', '--dag', CLEAN, '--allow-deep-dag', '       '])
    assert.equal(blank.code, 2)
    const missing = await dispatch(['--validate', '--dag', DEEP, '--allow-deep-dag'])
    assert.equal(missing.code, 2)
    assert.match(missing.stderr, /--allow-deep-dag requires a value/)
  })

  it('passes a clean <= 3-hop parallel DAG with zero override', async () => {
    const v = await dispatch(['--validate', '--dag', CLEAN])
    assert.equal(v.code, 0, v.stderr)
    assert.doesNotMatch(v.stderr, /DAG_PARALLELISM_(VIOLATION|OVERRIDE)/)
    const lines: string[] = []
    parseDispatchArgs(['--dag', CLEAN], { env, cwd: REPO, notice: l => lines.push(l) })
    assert.ok(!lines.some(l => l.includes('DAG_PARALLELISM_OVERRIDE')))
  })
})

describe('docs-flag-drift reads the flags the dispatcher really parses', () => {
  it('real process: a valid flag and alias pass, only the phantom flag is reported', () => {
    const root = join(dir, 'docs-tree')
    const docs = join(root, '.agents', 'room-skills')
    mkdirSync(docs, { recursive: true })
    const run = 'node scripts/kovo-dispatch.mjs'
    writeFileSync(
      join(docs, 'x.md'),
      `\`${run} --dag a.json\`\n\`${run} --batch a.json\`\n\`${run} --phantom-flag\`\n`,
    )
    const script = join(REPO, 'scripts', 'check-docs-flag-drift.mts')
    const r = spawnSync(process.execPath, [script, '--repo', root], { env, encoding: 'utf8' })
    assert.equal(r.stderr, '')
    assert.deepEqual(r.stdout.trimEnd().split('\n'), [
      '.agents/room-skills/x.md:3: phantom kovo-dispatch flag --phantom-flag (not in --help or the parser)',
      'FAIL docs-flag-drift: 1 phantom flag ref(s)',
    ])
    assert.equal(r.status, 1)
  })
})
