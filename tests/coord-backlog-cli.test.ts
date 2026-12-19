import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts', 'coord-backlog.mts')
const SNAPSHOT = join(ROOT, 'scripts', 'fleet-snapshot.mts')

interface DagNode {
  id: string
  lease?: string[]
  job: {
    stream: string
    promptFile: string
    model: string
    allowKernel?: boolean
    kernelReview?: boolean
  }
}
const { parseDispatchArgs } = (await import(
  pathToFileURL(join(ROOT, 'scripts', 'kovo-dispatch.mjs')).href
)) as {
  parseDispatchArgs(argv: string[], o: { cwd: string }): { dag: DagNode[]; waveTitle: string }
}
const { lintDispatchJobs } = (await import(
  pathToFileURL(join(ROOT, 'scripts', 'check-worker-brief.mjs')).href
)) as {
  lintDispatchJobs(jobs: readonly { stream: string; promptFile: string }[]): {
    ok: boolean
    jobs: unknown[]
  }
}

interface Item {
  id: string
  status: string
  priority: string
  urgency: string
  files: string[]
  updatedAt: string
  createdAt: string
  claimedBy?: string
  landedSha?: string
}

/** Hermetic child env: no inherited KOVO_* state overrides leak into the fixture run. */
function childEnv(extra: Record<string, string> = {}): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (!k.startsWith('KOVO_') && v !== undefined) env[k] = v
  return { ...env, ...extra }
}

function withDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'coord-backlog-'))
  try {
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function cli(dir: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [CLI, ...args, '--file', join(dir, 'b.jsonl')], {
    encoding: 'utf8',
    env: childEnv(),
    cwd: dir,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

const rows = (dir: string): Item[] =>
  readFileSync(join(dir, 'b.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as Item)

function add(dir: string, obj: Record<string, unknown>) {
  const base = { source: 'room-a', track: 'qa', priority: 'p2', urgency: 'pull', summary: 's' }
  return cli(dir, 'add', '--json', JSON.stringify({ ...base, ...obj }))
}

test('coord-backlog add: schema validation fails closed and writes nothing', () => {
  withDir(dir => {
    for (const [obj, msg] of [
      [{ files: [] }, /files must be a non-empty array/],
      [{ files: undefined }, /files must be a non-empty array/],
      [{ files: ['lib/a.ts'], priority: 'p9' }, /priority must be one of p0\|p1\|p2\|p3/],
      [{ files: ['lib/a.ts'], urgency: 'soon' }, /urgency must be one of pull\|interrupt/],
      [{ files: ['/abs/a.ts'] }, /concrete repo-relative path/],
      [{ files: ['lib/../a.ts'] }, /concrete repo-relative path/],
      [{ files: ['lib/*.ts'] }, /concrete repo-relative path/],
      [{ files: ['lib/a.ts'], bogus: 1 }, /unknown key\(s\) bogus/],
    ] as const) {
      const r = add(dir, obj)
      assert.equal(r.code, 2, `${JSON.stringify(obj)}: ${r.stderr}`)
      assert.ok(msg.test(r.stderr), r.stderr)
    }
    const flagsMissing = cli(
      dir,
      'add',
      '--source',
      'r',
      '--track',
      'qa',
      '--priority',
      'p1',
      '--summary',
      'x',
    )
    assert.equal(flagsMissing.code, 2)
    assert.ok(/urgency must be one of/.test(flagsMissing.stderr), flagsMissing.stderr)
    assert.equal(existsSync(join(dir, 'b.jsonl')), false)
  })
})

test('coord-backlog add: dedups idempotently on (track, sorted files, ref ?? summary) and escalates', () => {
  withDir(dir => {
    const first = add(dir, { files: ['lib/b.ts', 'lib/a.ts'], ref: 'proof/x' })
    assert.equal(first.code, 0, first.stderr)
    assert.ok(/^added qa-[0-9a-f]{10} /.test(first.stdout), first.stdout)
    const again = add(dir, {
      files: ['./lib/a.ts', 'lib/b.ts'],
      ref: 'proof/x',
      summary: 'other words',
    })
    assert.ok(/^deduped /.test(again.stdout), again.stdout)
    const up = add(dir, {
      files: ['lib/a.ts', 'lib/b.ts'],
      ref: 'proof/x',
      priority: 'p0',
      urgency: 'interrupt',
    })
    assert.ok(/^escalated .*\(p0\/interrupt qa\)/.test(up.stdout), up.stdout)
    const lower = add(dir, { files: ['lib/a.ts', 'lib/b.ts'], ref: 'proof/x', priority: 'p3' })
    assert.ok(/^deduped .*\(p0\/interrupt qa\)/.test(lower.stdout), lower.stdout)
    const all = rows(dir)
    assert.equal(all.length, 1)
    assert.deepEqual(all[0]?.files, ['lib/a.ts', 'lib/b.ts'])
    assert.equal(all[0]?.priority, 'p0')
    // A different track or ref is new work, not a duplicate.
    add(dir, { files: ['lib/a.ts', 'lib/b.ts'], ref: 'proof/y' })
    add(dir, { track: 'infra', files: ['lib/a.ts', 'lib/b.ts'], ref: 'proof/x' })
    assert.equal(rows(dir).length, 3)
  })
})

test('coord-backlog next: priority, then hotspot density, then age; greedy file-disjoint wave', () => {
  withDir(dir => {
    const mk = (id: string, priority: string, files: string[]) =>
      assert.equal(add(dir, { id, priority, files, summary: id }).code, 0)
    mk('cold', 'p1', ['lib/cold.ts'])
    mk('hot-old', 'p1', ['lib/hot.ts', 'lib/x.ts'])
    mk('hot-new', 'p1', ['lib/hot.ts'])
    mk('urgent', 'p0', ['lib/x.ts'])
    mk('dir-overlap', 'p2', ['lib/dir'])
    mk('in-dir', 'p2', ['lib/dir/inner.ts'])
    const r = cli(dir, 'next', '--json')
    assert.equal(r.code, 0, r.stderr)
    const ids = (JSON.parse(r.stdout) as Item[]).map(i => i.id)
    // urgent (p0) claims lib/x.ts, so hot-old is skipped; hot-new (hot file) beats cold; dir prefixes overlap.
    assert.deepEqual(ids, ['urgent', 'hot-new', 'cold', 'dir-overlap'])
    const limited = JSON.parse(cli(dir, 'next', '--json', '--limit', '2').stdout) as Item[]
    assert.deepEqual(
      limited.map(i => i.id),
      ['urgent', 'hot-new'],
    )
    assert.equal(cli(dir, 'next', '--limit', '0').code, 2)
    const other = cli(dir, 'next', '--track', 'nope')
    assert.equal(other.stdout, 'no open backlog items\n')
  })
})

test('coord-backlog claim/done: transitions are validated and all-or-nothing', () => {
  withDir(dir => {
    add(dir, { id: 'one', files: ['lib/1.ts'] })
    add(dir, { id: 'two', files: ['lib/2.ts'] })
    const bad = cli(dir, 'claim', 'one', 'missing')
    assert.equal(bad.code, 2)
    assert.ok(/unknown backlog id\(s\): missing/.test(bad.stderr), bad.stderr)
    assert.ok(rows(dir).every(i => i.status === 'open'))
    const c = cli(dir, 'claim', 'one', '--by', 'coordinator')
    assert.equal(c.code, 0, c.stderr)
    assert.equal(c.stdout, 'claimed one\n')
    assert.equal(cli(dir, 'claim', 'one', '--by', 'coordinator').code, 0)
    assert.equal(cli(dir, 'claim', 'one', '--by', 'someone-else').code, 2)
    assert.deepEqual(
      (JSON.parse(cli(dir, 'next', '--json').stdout) as Item[]).map(i => i.id),
      ['two'],
    )
    assert.equal(cli(dir, 'done', 'one', '--sha', 'not-a-sha').code, 2)
    const d = cli(dir, 'done', 'one', '--sha', 'abc1234def')
    assert.equal(d.stdout, 'done one @abc1234def\n')
    assert.equal(cli(dir, 'done', 'one', '--sha', 'fff0000').code, 2)
    assert.equal(cli(dir, 'claim', 'one').code, 2)
    const one = rows(dir).find(i => i.id === 'one')
    assert.equal(one?.status, 'done')
    assert.equal(one?.claimedBy, 'coordinator')
    assert.equal(one?.landedSha, 'abc1234def')
    const listed = cli(dir, 'list', '--status', 'done')
    assert.ok(
      /^one {2}p2\/pull {2}done:coordinator@abc1234de {2}qa/.test(listed.stdout),
      listed.stdout,
    )
    assert.equal(cli(dir, 'list', '--status', 'weird').code, 2)
  })
})

test('coord-backlog next --emit-dag: compiles a kovo-dispatch --dag manifest with briefs and kernel flags', () => {
  withDir(dir => {
    const ownBrief = join(dir, 'own.md')
    writeFileSync(ownBrief, '# own brief\n')
    add(dir, {
      id: 'k1',
      priority: 'p0',
      files: ['src/server/kernel/fictional-oracle.ts'],
      ref: 'agents/bh-proof-z',
    })
    add(dir, { id: 'plain', files: ['lib/fictional.ts'], briefPath: 'own.md' })
    add(dir, { id: 'blocked', priority: 'p3', files: ['lib/fictional.ts'] })
    const out = join(dir, 'wave', 'next.dag.json')
    const r = cli(dir, 'next', '--emit-dag', 'wave/next.dag.json', '--brief-dir', 'briefs')
    assert.equal(r.code, 0, r.stderr)
    assert.ok(/^emitted .*jobs=2 briefs=1 ids=k1,plain$/m.test(r.stdout), r.stdout)
    const { dag, waveTitle } = parseDispatchArgs(['--dag', out], { cwd: dir })
    assert.ok(waveTitle.startsWith('coord-backlog all-tracks wave'))
    assert.deepEqual(
      dag.map(n => n.id),
      ['k1', 'plain'],
    )
    const [k1, plain] = dag
    assert.equal(k1?.job.promptFile, join(dir, 'briefs', 'k1.md'))
    assert.equal(k1?.job.allowKernel, true)
    assert.equal(k1?.job.kernelReview, true)
    assert.deepEqual(k1?.lease, ['src/server/kernel/fictional-oracle.ts'])
    assert.equal(plain?.job.promptFile, resolve(ownBrief))
    assert.equal(plain?.job.allowKernel, undefined)
    assert.equal(plain?.job.model, 'opus')
    const brief = readFileSync(join(dir, 'briefs', 'k1.md'), 'utf8')
    assert.ok(brief.includes('- `src/server/kernel/fictional-oracle.ts`'))
    assert.ok(brief.includes('Reference: agents/bh-proof-z'))
    assert.ok(brief.includes('`Fixes:` trailer'))
    assert.equal(existsSync(dirname(out)), true)
    // Nothing selectable is a usage error, not an empty manifest.
    const none = cli(dir, 'next', '--track', 'nope', '--emit-dag', 'empty.dag.json')
    assert.equal(none.code, 2)
    assert.equal(existsSync(join(dir, 'empty.dag.json')), false)
  })
})

test('coord-backlog store: concurrent writers serialize under the lock; a corrupt line fails loudly', () => {
  withDir(dir => {
    const f = join(dir, 'b.jsonl')
    writeFileSync(`${f}.lock`, '999999999:deadbeef') // dead-holder lock is reclaimed
    const job = (n: number) =>
      `"${process.execPath}" "${CLI}" add --file "${f}" --source r --track qa --priority p2 --urgency pull ` +
      `--files lib/c${n}.ts --summary c${n}`
    const r = spawnSync('sh', ['-c', `${[1, 2, 3, 4, 5, 6].map(job).join(' & ')} & wait`], {
      encoding: 'utf8',
      env: childEnv(),
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(rows(dir).length, 6)
    assert.equal(existsSync(`${f}.lock`), false)
    writeFileSync(f, `${readFileSync(f, 'utf8')}{not json\n`)
    const broken = cli(dir, 'list')
    assert.equal(broken.code, 1)
    assert.ok(/b\.jsonl:7: /.test(broken.stderr), broken.stderr)
  })
})

function snapshot(state: string) {
  const r = spawnSync(process.execPath, [SNAPSHOT, '--state-dir', state, '--repo', state], {
    encoding: 'utf8',
    env: childEnv(),
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

test('fleet-snapshot backlog line: empty when absent, open counts by track, error on corrupt store', () => {
  withDir(dir => {
    const state = join(dir, 'state')
    mkdirSync(state)
    const empty = snapshot(state)
    assert.equal(empty.code, 0, empty.stderr)
    assert.ok(/^backlog {3}empty$/m.test(empty.stdout), empty.stdout)
    const env = childEnv({ KOVO_STATE_DIR: state })
    const addTo = (track: string, file: string) => {
      const r = spawnSync(
        process.execPath,
        [
          CLI,
          'add',
          '--source',
          'r',
          '--track',
          track,
          '--priority',
          'p1',
          '--urgency',
          'pull',
          '--files',
          file,
          '--summary',
          file,
        ],
        { encoding: 'utf8', env },
      )
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.split(' ')[1] ?? ''
    }
    addTo('c60', 'lib/a.ts')
    addTo('c60', 'lib/b.ts')
    const claimed = addTo('recall', 'lib/c.ts')
    addTo('recall', 'lib/d.ts')
    addTo('recall', 'lib/e.ts')
    spawnSync(process.execPath, [CLI, 'claim', claimed], { encoding: 'utf8', env })
    const full = snapshot(state)
    assert.equal(full.code, 0, full.stderr)
    assert.ok(/^backlog {3}open=4 \(c60=2, recall=2\) · claimed=1$/m.test(full.stdout), full.stdout)
    writeFileSync(join(state, 'coord-backlog.jsonl'), 'garbage\n')
    const bad = snapshot(state)
    assert.equal(bad.code, 1)
    assert.ok(/^backlog {3}unavailable \(.*coord-backlog\.jsonl:1: /m.test(bad.stdout), bad.stdout)
  })
})

test('coord-backlog next --emit-dag: a briefPath absent on this host falls back to a lint-clean synthesized brief', () => {
  withDir(dir => {
    const ownBrief = join(dir, 'present.md')
    writeFileSync(ownBrief, '# present brief\n')
    // A pre-cutover row: another host's absolute checkout path whose repo-relative tail is absent here too.
    const missing = join(
      '/',
      'home',
      'fixture-user',
      'guardian',
      'plans',
      `absent-brief-${process.pid}.md`,
    )
    add(dir, {
      id: 'stale',
      files: ['lib/a.ts'],
      briefPath: missing,
      ref: 'agents/x',
      summary: 'stale goal',
    })
    add(dir, { id: 'live', files: ['lib/b.ts'], briefPath: ownBrief })
    const out = join(dir, 'next.dag.json')
    const r = cli(dir, 'next', '--emit-dag', 'next.dag.json', '--brief-dir', 'briefs')
    assert.equal(r.code, 0, r.stderr)
    assert.ok(/jobs=2 briefs=1 ids=stale,live$/m.test(r.stdout), r.stdout)
    const { dag } = parseDispatchArgs(['--dag', out], { cwd: dir })
    const byId = new Map(dag.map(n => [n.id, n]))
    const stalePrompt = byId.get('stale')?.job.promptFile
    assert.equal(stalePrompt, join(dir, 'briefs', 'stale.md'))
    const text = readFileSync(stalePrompt, 'utf8')
    assert.ok(text.includes('stale goal'))
    assert.ok(text.includes('- `lib/a.ts`'))
    assert.ok(text.includes('Reference: agents/x'))
    assert.ok(text.includes('recorded briefPath is absent on this host'))
    assert.ok(!text.includes(missing), 'the synthesized brief never echoes another host path')
    assert.equal(byId.get('live')?.job.promptFile, resolve(ownBrief))
    // The dispatcher's own brief lint admits the whole DAG (a hardcoded home path would exit 2 on every wave).
    const lint = lintDispatchJobs(dag.map(n => n.job))
    assert.ok(lint.ok, JSON.stringify(lint.jobs))
    assert.equal(readFileSync(ownBrief, 'utf8'), '# present brief\n')
  })
})
