/**
 * The push guard (scripts/lib/public-push-guard.mts) and its two doors: the entry of the merge train
 * (`merge-train-queue.mjs enqueue`) and every caller that pushes to origin (landing, catch-up, CI healer,
 * `merge-stream.sh --push`); and the provider shapes of check-provider-secrets.mts, which reads commits by the same
 * reader. Real git repositories, processes and bare origins, with made-up keys, names and reports. No output and no
 * ledger may hold a matched value.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { providerSecretFindings } from '../scripts/check-provider-secrets.mts'
import type { HealJob, HealTick } from '../scripts/lib/ci-heal-job.mts'
import { runHealJob } from '../scripts/lib/ci-heal-job.mts'
import { createLandingPublisher, defaultRunHook } from '../scripts/lib/merge-batch-publish.mts'
import { readLandingPushIncident } from '../scripts/lib/merge-batch-push-incident.mts'
import { loadPrivateSources } from '../scripts/lib/private-sources.mts'
import {
  BRANCH_NAME,
  COMMIT_MESSAGE,
  findPrivateContent,
  formatPrivateFinding,
} from '../scripts/lib/public-push-guard.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import {
  COMMON,
  type Files,
  KEY,
  NAME,
  PARAGRAPH,
  SECOND_KEY,
  assertNothingPrivate,
  pushRig,
} from './helpers/private-push-rig.ts'

/* ---- What counts, and where it is found ---- */

const KEY_A = { kind: 'key', label: 'model key file 1' }
const KEY_B = { kind: 'key', label: 'model key file 2' }
const A_NAME = { kind: 'name', label: 'private app name' }

test('a key that a later commit deletes again is found in the commit that added it', t => {
  const r = pushRig(t)
  const commit = r.commit({ 'src/a.ts': `// first\nconst k = '${KEY}'\n` })
  r.commit({ 'src/a.ts': '// first\n' })
  const found = r.find()
  assert.deepEqual(found, [{ commit, path: 'src/a.ts', line: 2, ...KEY_A }])
  assertNothingPrivate(JSON.stringify(found) + found.map(formatPrivateFinding).join())
  assert.deepEqual(r.find('HEAD~1'), [], 'the commit that deletes it is clean')
})

test('a merge commit counts with its own lines, and a merged main with none', t => {
  const r = pushRig(t, { 'shared.txt': 'one\n' })
  r.git('checkout', '-q', '-b', 'work')
  r.commit({ 'shared.txt': 'work\n' })
  r.git('checkout', '-q', 'main')
  r.commit({ 'shared.txt': 'main\n', 'from-main.txt': 'public\n' })
  r.git('push', '-q', 'origin', 'main')
  r.git('checkout', '-q', 'work')
  r.git('merge', '-q', '-s', 'ours', '--no-commit', 'main')
  const commit = r.commit({ 'shared.txt': `work\n${KEY}\n`, 'only-merge.txt': `${SECOND_KEY}\n` })
  assert.equal(r.git('rev-list', '--parents', '-1', 'HEAD').split(' ').length, 3)
  assert.deepEqual(r.find(), [
    { commit, path: 'only-merge.txt', line: 1, ...KEY_B },
    { commit, path: 'shared.txt', line: 2, ...KEY_A },
  ])
})

test('a commit message and a file name are public too; a private file name is not repeated', t => {
  const r = pushRig(t)
  const first = r.commit({ 'a.txt': 'a\n' }, `subject\n\nuses ${KEY}`)
  const second = r.commit({ [`docs/${KEY}/empty.txt`]: '', [`docs/${NAME}.md`]: `see ${KEY}\n` })
  const found = r.find()
  const path = 'docs/(name withheld)'
  assert.deepEqual(found, [
    { commit: first, path: COMMIT_MESSAGE, line: 3, ...KEY_A },
    { commit: second, path, line: 0, ...KEY_A },
    { commit: second, path, line: 0, ...A_NAME },
    { commit: second, path, line: 1, ...KEY_A },
  ])
  assertNothingPrivate(found.map(formatPrivateFinding).join('\n'))
})

test('attributes, binary content and git settings hide nothing', t => {
  const r = pushRig(t, { '.gitattributes': '*.dat binary\n*.gen -diff\n' })
  r.git('config', 'diff.noprefix', 'true')
  r.git('config', 'color.ui', 'always')
  r.git('config', 'log.diffMerges', 'off')
  r.commit({ 'x.dat': `\0\0${KEY}\0`, 'x.gen': KEY, 'odd "name"\t.txt': `1\n\n${KEY}` })
  const places = r.find().map(f => `${f.path}:${f.line}`)
  assert.deepEqual(places, ['odd "name"\t.txt:3', 'x.dat:1', 'x.gen:1'])
})

test('a key counts inside other text, as a value without its name, and by the lines of a PEM key', t => {
  const r = pushRig(t)
  const line = (c: string) => `${c}9`.repeat(32)
  const pem = (kind: string, lines: string[]) =>
    [`-----BEGIN ${kind}-----`, ...lines, `-----END ${kind}-----`].join('\n')
  const kind = 'PRIVATE KEY'
  r.secret({
    'keys/c.key': pem(kind, [line('H'), line('B'), line('C')]),
    'keys/d.key': JSON.stringify({ pem: pem(kind, [line('H'), line('D')]), id: 'x' }),
    'keys/e.key': pem('CERTIFICATE', [line('E'), line('F')]),
    'keys/f.key': 'pass word!\n',
  })
  r.commit({ 'url.txt': `https://h/?k=${SECOND_KEY}&x=1` })
  r.commit({ 'pem.txt': `"${line('B')}"`, 'json.txt': line('D') })
  r.commit({ 'short.txt': 'the pass word! is' })
  assert.deepEqual(
    r.find().map(f => `${f.path} ${f.label}`),
    [
      'url.txt model key file 2',
      'json.txt model key file 4',
      'pem.txt model key file 3',
      'short.txt model key file 6',
    ],
  )
  const clean = r.git('rev-parse', 'HEAD')
  // The first line says only which kind of key it is; a certificate is public.
  r.commit({ 'header.txt': `${line('H')}\n${line('E')}\n` })
  r.commit({ 'half.txt': KEY.slice(0, -1) })
  assert.deepEqual(r.find(clean), [])
})

test('a name counts in every spelling; a common word only when main does not use it yet', t => {
  const used = pushRig(t, { 'src/light.ts': `export const ${COMMON} = 1\n` })
  used.commit({ 'src/b.ts': `// the ${COMMON} again\n` })
  assert.deepEqual(used.find(), [])

  const fresh = pushRig(t)
  const commit = fresh.commit({ 'src/b.ts': `1\n// the ${COMMON} app\n` })
  assert.deepEqual(fresh.find(), [{ commit, path: 'src/b.ts', line: 2, ...A_NAME }])

  // A name that is no common word counts although main already holds it.
  const strict = pushRig(t, { 'old.md': `${NAME}\n` })
  strict.commit({ 'new.ts': `class ${NAME[0]!.toUpperCase()}${NAME.slice(1)} {}\n` })
  assert.deepEqual(
    strict.find().map(f => f.label),
    [A_NAME.label],
  )
  // A lock file lists other people's packages.
  const lock = pushRig(t)
  lock.commit({ 'package-lock.json': `"${NAME}"\n` })
  assert.deepEqual(lock.find(), [])
})

test('the name of the branch is checked: the merge commit that lands it repeats it', t => {
  const r = pushRig(t)
  const commit = r.commit({ 'a.txt': 'a\n' })
  const range = { repo: r.repo, base: 'origin/main', head: commit, sources: r.load() }
  const found = findPrivateContent({ ...range, branch: `agents/fix-${NAME}` })
  assert.deepEqual(found, [{ commit, path: BRANCH_NAME, line: 0, ...A_NAME }])
  assert.deepEqual(findPrivateContent({ ...range, branch: 'agents/fix-a' }), [])
})

test('a range git cannot read throws, it never reads as clean', t => {
  const r = pushRig(t)
  assert.throws(() => r.find('origin/main', 'f'.repeat(40)), /git log failed/)
  assert.throws(() => r.find('no-such-ref'), /git log failed/)
})

test('sources that are missing, broken, or give no key, name or report are unusable, with a reason', t => {
  const reason = (change: (r: ReturnType<typeof pushRig>) => void) => {
    const r = pushRig(t)
    change(r)
    const loaded = loadPrivateSources(r.env)
    assert.ok(loaded.kind === 'unusable')
    assertNothingPrivate(loaded.reason)
    return loaded.reason
  }
  const doc = (change: object) => (r: ReturnType<typeof pushRig>) =>
    r.secret({ 'sources.json': JSON.stringify({ ...r.sources, ...change }) })
  const cases: [RegExp, (r: ReturnType<typeof pushRig>) => void][] = [
    [/it cannot be read \(ENOENT\)/, r => r.secret({ 'sources.json': null })],
    [/it is not valid JSON$/, r => r.secret({ 'sources.json': `{"${KEY}` })],
    [/"schema" must be/, doc({ schema: 'v0' })],
    [/unknown field/, doc({ allow: [] })],
    [/has no "names" field/, doc({ names: undefined })],
    [/"keys" must be a non-empty list/, doc({ keys: [] })],
    [/runWords must be a whole number/, doc({ reports: { dirs: ['reports'], runWords: 0 } })],
    [/keys\[0\]\.files\[0\] matches no file/, doc({ keys: [{ label: 'k', files: ['no/*'] }] })],
    [/label is printed, but holds/, doc({ keys: [{ label: `of ${NAME}`, files: ['keys/*'] }] })],
    [/hold no key$/, r => r.secret({ 'keys/a.key': '{}', 'keys/b.key': '\n' })],
    [/"names" cannot be read \(ENOENT\)/, r => r.secret({ 'names.txt': null })],
    [/"names" holds no name/, r => r.secret({ 'names.txt': '# none\n' })],
    [/reports\.dirs\[0\] cannot be read \(ENOENT\)/, doc({ reports: { dirs: ['gone'] } })],
    [/reports\.dirs\[0\] holds no report text/, r => r.secret({ 'reports/case/one.md': '' })],
  ]
  for (const [expected, change] of cases) assert.match(reason(change), expected)
})

/* ---- Text of a report: why a run is 12 words with 3 rarely used ones by default ---- */

const REPORT = { kind: 'report', label: 'report text' }

/** What a case file and an ordinary fixture have in common: the same keys in the same order, other values. */
const caseJson = (values: readonly string[]) =>
  JSON.stringify(
    {
      ...{ id: values[0], title: values[1], severity: 'high', status: 'confirmed', method: 'GET' },
      ...{ path: values[2], request: { headers: { accept: 'application/json' }, body: null } },
      ...{ response: { status: 200, headers: { 'content-type': 'application/json' } } },
    },
    null,
    2,
  )
const PRIVATE_CASE = caseJson(['c-1', 'Tapestry leaks', '/weavers/7/tapestry'])
const ORDINARY_CASE = caseJson(['t-9', 'Order list', '/orders/12'])
/** The public tree uses these words already, in another order. */
const VOCABULARY = {
  'src/words.ts': `// ${[...new Set(ORDINARY_CASE.match(/\w+/g))].sort().join(' ')}\n`,
}

test('a paragraph pasted into a comment, a fixture string, or prose wrapped anew is one finding each', t => {
  const r = pushRig(t)
  const text = PARAGRAPH.join(' ')
  const commits = [
    r.commit({ 'src/a.ts': `const a = 1\n/*\n${PARAGRAPH.map(l => ` * ${l}\n`).join('')} */\n` }),
    r.commit({ 'tests/fixture.json': JSON.stringify({ n: 1, note: PARAGRAPH.join('\n') }) }),
    r.commit({ 'docs/x.md': `Intro.\n\n${text.replaceAll(/(\S+ \S+ \S+) /g, '$1\n')}\n` }),
    r.commit({}, `fix: it\n\n${text.toUpperCase()}`),
  ]
  const found = r.find()
  assert.deepEqual(found, [
    { commit: commits[0], path: 'src/a.ts', line: 3, ...REPORT },
    { commit: commits[1], path: 'tests/fixture.json', line: 1, ...REPORT },
    { commit: commits[2], path: 'docs/x.md', line: 3, ...REPORT },
    { commit: commits[3], path: '(commit message)', line: 3, ...REPORT },
  ])
  assertNothingPrivate(found.map(formatPrivateFinding).join('\n'))
})

/** What anybody writes about an endpoint: 10 words, one of them rare. */
const ORDINARY_SENTENCE = 'the request returns status 200 and the body of tapestry'

test('ordinary code and JSON beside reports with the same keys pass by default, and not with 9 plain words', t => {
  const r = pushRig(t, { ...VOCABULARY, 'src/more.ts': '// returns and the request body of\n' })
  const files = { 'reports/case/two.json': PRIVATE_CASE, 'reports/three.md': ORDINARY_SENTENCE }
  r.secret(files)
  r.commit({
    'tests/fixture.json': ORDINARY_CASE,
    'src/list.ts': `// ${ORDINARY_SENTENCE}\nexport const list = (rows: Row[]) => rows.filter(r => r.status === 200)\n`,
  })
  assert.deepEqual(r.find(), [])
  const reports = { dirs: ['reports'], runWords: 9, rareWords: 1 }
  r.secret({ 'sources.json': JSON.stringify({ ...r.sources, reports }) })
  assert.deepEqual(
    r.find().map(f => `${f.path}:${f.line}`),
    ['src/list.ts:1'],
    'shorter runs take an ordinary sentence for report text',
  )
})

test('the run length is a field: 12 words still find one copied sentence, 24 do not', t => {
  const r = pushRig(t)
  const sentence = PARAGRAPH[0]!.split(' ').slice(0, 14).join(' ')
  const commit = r.commit({ 'a.md': `${sentence}\n` })
  assert.deepEqual(r.find(), [{ commit, path: 'a.md', line: 1, ...REPORT }])
  r.secret({
    'sources.json': JSON.stringify({
      ...r.sources,
      reports: { dirs: ['reports'], runWords: 24, rareWords: 3 },
    }),
  })
  assert.deepEqual(r.find(), [])
})

test('a run that main already holds does not count, nor one of common words or of numbers', t => {
  const years = Array.from({ length: 20 }, (_, i) => 2010 + i).join(', ')
  const plain = 'this is not the one that you want and it is not the other one either'
  const reports = { 'reports/case/two.md': `${years}\n\n${plain}\n` }
  const r = pushRig(t, {
    'docs/old.md': `${PARAGRAPH.join('\n')}\n`,
    'w.txt': plain.split(' ').sort().join('\n'),
  })
  r.secret(reports)
  r.commit({ 'docs/new.md': `${PARAGRAPH.join(' ')}\n`, 'years.ts': `[${years}]\n`, 'p.md': plain })
  assert.deepEqual(r.find(), [])
})

/* ---- The doors ---- */

const SCRIPTS = resolve(import.meta.dirname, '..', 'scripts')
const BRANCH = 'agents/work'
const MANIFEST = { 'scripts/kernel-manifest.json': '{"version":1,"files":[]}\n' }

/** A way to make the sources unusable, and the reason the doors give. */
const FAULTS: readonly (readonly [RegExp, Files])[] = [
  [/it cannot be read \(ENOENT\)/, { 'sources.json': null }],
  [/it is not valid JSON/, { 'sources.json': `{"${KEY}` }],
  [/hold no key/, { 'keys/a.key': '', 'keys/b.key': '' }],
  [/"names" holds no name/, { 'names.txt': '' }],
  [/holds no report text/, { 'reports/case/one.md': '' }],
]

/** Everything written below `dir`, as one text. */
const written = (dir: string): string =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter(e => e.isFile())
    .map(e => readFileSync(join(e.parentPath, e.name), 'utf8'))
    .join('\n')

/** The rig with a state directory, this host as its train host, and an environment no real state leaks into. */
function doorRig(t: TestContext) {
  const r = pushRig(t, MANIFEST)
  const state = join(r.root, 'state')
  mkdirSync(state)
  seedThisHostTrainRecord(state)
  const env = {
    ...Object.fromEntries(Object.entries(r.gitEnv).filter(([k]) => !/^_?KOVO_|^NODE_TEST/.test(k))),
    ...r.env,
    ...{ HOME: r.root, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
    ...{ KOVO_TMPDIR: join(r.root, 'tmp'), KOVO_POOL_OFF: '1', KOVO_NO_REMOTE_SYNC: '1' },
    KOVO_MERGE_LOCK_DIR: join(state, 'merge.lock'),
  }
  // The in-process callers read `process.env`.
  const saved = { ...process.env }
  Object.assign(process.env, r.env, { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state })
  t.after(() => void (process.env = saved))
  /** A branch whose first commit holds `files` and whose second deletes them again. */
  const addedAndDeleted = (files: Files) => {
    r.git('checkout', '-q', '-B', BRANCH, 'main')
    const first = r.commit({ ...files, 'kept.txt': 'kept\n' })
    const head = r.commit(Object.fromEntries(Object.keys(files).map(f => [f, null])))
    r.git('checkout', '-q', 'main')
    return { first, head }
  }
  const run = (cmd: string, args: string[], over: Record<string, string> = {}) => {
    const p = spawnSync(cmd, args, { cwd: r.repo, encoding: 'utf8', env: { ...env, ...over } })
    return { status: p.status, out: p.stdout + p.stderr }
  }
  return { ...r, state, run, addedAndDeleted }
}

test('enqueue refuses a branch before any check, and no flag turns that off', t => {
  const r = doorRig(t)
  const enqueue = (over: Record<string, string>, ...flags: string[]) =>
    r.run(
      process.execPath,
      [join(SCRIPTS, 'lib/merge-train-queue.mjs'), 'enqueue', '--branch', BRANCH, ...flags],
      over,
    )
  const pushes = { KOVO_PUSH_HOST: '1' }
  const { first } = r.addedAndDeleted({
    'src/a.ts': `// ${PARAGRAPH.join('\n// ')}\nconst k = '${KEY}'\n`,
    [`${NAME}.md`]: 'x\n',
  })
  for (const flags of [[], ['--skip-check'], ['--preflight-verified', '--skip-preflight-review']]) {
    const p = enqueue(pushes, ...flags)
    assert.equal(p.status, 1, p.out)
    assert.match(p.out, /ENQUEUE_REFUSED_PRIVATE_CONTENT/)
    const at = `commit ${first.slice(0, 12)}`
    assert.ok(p.out.includes(`${at} (name withheld): name (private app name)`), p.out)
    assert.ok(p.out.includes(`${at} src/a.ts:1: report (report text)`), p.out)
    assert.ok(p.out.includes(`${at} src/a.ts:3: key (model key file 1)`), p.out)
    assert.match(p.out, /Rewrite the history .* a later commit that deletes it is not enough/)
    assert.match(p.out, /Replace a real key by a new one first; it counts as leaked only once/)
    assert.doesNotMatch(p.out, /PRE_ENQUEUE/, 'no check was placed')
    assertNothingPrivate(p.out)
  }
  const queued = () => {
    const file = join(r.state, 'merge-train-queue.json')
    return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')).entries.length : 0
  }
  assert.equal(queued(), 0)
  assertNothingPrivate(written(r.state))

  const wrong = enqueue({ KOVO_PUSH_HOST: 'yes' }, '--skip-check')
  assert.deepEqual([wrong.status, queued()], [75, 0], wrong.out)
  // Not the host that pushes: the sources are not even looked for, and the entry says so in one line.
  const elsewhere = enqueue({ KOVO_PRIVATE_SOURCES: '/nowhere' }, '--skip-check')
  assert.deepEqual([elsewhere.status, queued()], [0, 1], elsewhere.out)
  assert.equal(elsewhere.out.match(/only the public checks ran/g)?.length, 1)
})

test('enqueue on the host that pushes refuses without usable sources, and takes a clean branch', t => {
  for (const [reason, change] of FAULTS) {
    const r = doorRig(t)
    r.addedAndDeleted({ 'src/a.ts': 'a\n' })
    const argv = [join(SCRIPTS, 'lib/merge-train-queue.mjs'), 'enqueue', '--branch', BRANCH]
    const enqueue = () =>
      r.run(process.execPath, [...argv, '--skip-check'], { KOVO_PUSH_HOST: '1' })
    if (reason === FAULTS[0]![0]) {
      const clean = enqueue()
      assert.equal(clean.status, 0, clean.out)
      assert.match(clean.out, /PUBLIC_PUSH_GUARD .* clean \(\d+ key values of 2 files, 2 names, /)
      r.git(
        'branch',
        '-f',
        BRANCH,
        r.git('commit-tree', `${BRANCH}^{tree}`, '-p', BRANCH, '-m', 'n'),
      )
    }
    r.secret(change)
    const p = enqueue()
    assert.equal(p.status, 75, p.out)
    assert.match(p.out, reason)
    assertNothingPrivate(p.out)
  }
})

/** The train's publisher on the rig's repository; `land` fast-forwards the local main as merge-batch does. */
function publisher(r: ReturnType<typeof doorRig>) {
  const said: string[] = []
  const say = (l: string) => void said.push(l)
  const at = { repo: r.repo, base: 'main', stateDir: r.state, push: true, timeoutMs: 60_000 }
  const pub = createLandingPublisher({
    ...{ ...at, now: Date.now, say, warn: say, startSync: () => {}, onLanded: () => {} },
    run: defaultRunHook,
    revParse: ref => r.git('rev-parse', ref),
    isAncestor: (a, b) =>
      spawnSync('git', ['merge-base', '--is-ancestor', a, b], { cwd: r.repo }).status === 0,
  })
  const land = (sha: string, branches: string[]) =>
    pub.land({ group: 1, sha, branches, passedAt: Date.now() }, stage => {
      if (stage !== 'prepare') r.git('merge', '-q', '--ff-only', sha)
      return { ok: true } as never
    })
  const finish = () =>
    pub.finish(r.git('rev-parse', 'main'), { repo: r.repo, base: 'main' }, { warn: say })
  return { land, finish, said }
}

test('a landing with private content is refused like push protection, under its own reason', t => {
  const r = doorRig(t)
  const before = r.originHead()
  const { head, first } = r.addedAndDeleted({ 'src/a.ts': `${KEY}\n` })
  const p = publisher(r)
  const refused = p.land(head, [BRANCH, 'agents/other'])
  assert.equal(refused.kind, 'content_refused')
  const incident = readLandingPushIncident(r.state)
  assert.equal(incident?.reason, 'private_content')
  assert.ok(
    incident.detail.includes(`commit ${first.slice(0, 12)} src/a.ts:1: key`),
    incident.detail,
  )
  assert.equal(r.originHead(), before)
  assertNothingPrivate([JSON.stringify(refused), ...p.said, written(r.state)].join('\n'))

  // The split of the refused group still lands the member that is clean.
  r.git('checkout', '-q', '-b', 'agents/other', 'main')
  const clean = r.commit({ 'b.txt': 'b\n' })
  r.git('checkout', '-q', 'main')
  assert.equal(p.land(clean, ['agents/other']).kind, 'landed', p.said.join('\n'))
  assert.equal(r.originHead(), clean)
  assert.equal(readLandingPushIncident(r.state), null)
})

test('a landing is not pushed unchecked: every source fault is an incident, never transport', t => {
  for (const [reason, change] of FAULTS) {
    const r = doorRig(t)
    const before = r.originHead()
    const { head } = r.addedAndDeleted({ 'src/a.ts': 'a\n' })
    r.secret(change)
    const p = publisher(r)
    const out = p.land(head, [BRANCH])
    assert.ok(out.kind === 'not_published' && out.outcome.kind === 'infra_fault', out.kind)
    assert.equal(readLandingPushIncident(r.state)?.reason, 'push_guard_fault')
    assert.match(out.outcome.detail, reason)
    assert.equal(r.originHead(), before)
    assertNothingPrivate(out.outcome.detail + p.said.join('\n'))
  }
})

test('the catch-up push at the end of a run goes through the same check', t => {
  const r = doorRig(t)
  const before = r.originHead()
  r.commit({ 'src/a.ts': `${KEY}\n` })
  const p = publisher(r)
  assert.equal(p.finish().push, 'failed')
  assert.equal(readLandingPushIncident(r.state)?.reason, 'private_content')
  assert.equal(r.originHead(), before)
  assertNothingPrivate(p.said.join('\n') + written(r.state))

  r.git('reset', '-q', '--hard', 'origin/main')
  const clean = r.commit({ 'src/b.ts': 'b\n' })
  assert.equal(publisher(r).finish().push, 'ok')
  assert.equal(r.originHead(), clean)
})

test('the CI healer pushes through the same check', t => {
  const heal = (r: ReturnType<typeof doorRig>) => {
    const real = (cmd: string, args: string[], o: { cwd?: string } = {}) => {
      if (cmd !== 'git') return { code: 0, stdout: '{"status":"MERGED"}', stderr: '' }
      const p = spawnSync(cmd, args, { cwd: o.cwd, encoding: 'utf8', env: r.gitEnv })
      return { code: p.status ?? 1, stdout: p.stdout, stderr: p.stderr }
    }
    const notes: string[] = []
    const note = (...a: unknown[]) => void notes.push(JSON.stringify(a))
    const tick = {
      ...{ opts: { branch: 'main', maxAttempts: 1 }, exec: real, remote: real, env: process.env },
      ...{ paths: { lockFile: join(r.state, 'main-red.lock') }, root: r.repo, dry: false },
      ...{ event: note, stderr: note, base: {}, runId: '1', dossier: { headSha: r.originHead() } },
      escalate: (reason: string) => (note(reason), { code: 2, result: { status: reason } }),
    } as unknown as HealTick
    const job = {
      ...{ stream: 'work', promptFile: join(r.state, 'x.prompt.md'), priority: 'high', attempt: 1 },
      ...{ finish: (...a: unknown[]) => (note(...a), null), defer: note, stopRedMain: note },
    } as unknown as HealJob
    writeFileSync(job.promptFile, 'heal\n')
    const status = runHealJob(tick, job, 'lock-1')?.result.status
    return { status, notes: notes.join('\n') }
  }
  const r = doorRig(t)
  const before = r.originHead()
  r.git('branch', BRANCH)
  r.commit({ 'src/a.ts': `${KEY}\n` })
  const refused = heal(r)
  assert.equal(refused.status, 'private_content_after_local_merge', refused.notes)
  assert.equal(r.originHead(), before)
  assert.equal(readLandingPushIncident(r.state)?.reason, 'private_content')
  assertNothingPrivate(refused.notes + written(r.state))

  r.git('reset', '-q', '--hard', 'origin/main')
  const clean = r.commit({ 'src/b.ts': 'b\n' })
  r.secret({ 'sources.json': null })
  assert.equal(heal(r).status, 'push_guard_fault_after_local_merge')
  r.secret({ 'sources.json': JSON.stringify(r.sources) })
  const healed = heal(r)
  assert.equal(healed.status, 'HEALED', healed.notes)
  assert.equal(r.originHead(), clean)
})

test('merge-stream.sh --push pushes through the same check', t => {
  const r = doorRig(t)
  const before = r.originHead()
  const gate = ['--base', 'main', '--push', '--skip-kernel-review', '--gate-cmd', 'true']
  const land = () => r.run('bash', [join(SCRIPTS, 'merge-stream.sh'), BRANCH, ...gate])
  r.addedAndDeleted({ 'src/a.ts': `${KEY}\n` })
  const main = r.git('rev-parse', 'main')
  const refused = land()
  assert.match(refused.out, /push=failed/)
  assert.match(refused.out, /refused before the push, private content .* never push it by hand/)
  assert.equal(r.originHead(), before)
  assert.equal(readLandingPushIncident(r.state)?.reason, 'private_content')
  const log = /log=(\S+?)\)/.exec(refused.out)![1]!
  assert.match(readFileSync(log, 'utf8'), /LANDING_PUSH_BLOCKED reason=private_content/)
  assertNothingPrivate(refused.out + written(r.state))

  r.git('reset', '-q', '--hard', main)
  r.addedAndDeleted({ 'src/b.ts': 'b\n' })
  const pushed = land()
  assert.match(pushed.out, /push=ok/)
  assert.equal(r.originHead(), r.git('rev-parse', 'main'))
  assert.notEqual(r.originHead(), before)
})

/* ---- Provider shapes ---- */

const body = (n: number) => 'aB3dE5gH'.repeat(Math.ceil(n / 8)).slice(0, n)
/** Provider -> a key of its shape. */
const KEYS: Readonly<Record<string, string>> = {
  'openrouter-key': ['sk', 'or', 'v1', body(64)].join('-'),
  'anthropic-key': ['sk', 'ant', 'api03', `${body(90)}-_AA`].join('-'),
  'openai-key': ['sk', 'proj', `${body(60)}_-${body(40)}`].join('-'),
  'google-api-key': `AI${'zaSy'}${body(33)}`,
  'npm-token': `npm${'_'}${body(36)}`,
  'hugging-face-token': `hf${'_'}${body(34)}`,
  'gitlab-token': `glpat${'-'}${body(20)}`,
  'tailscale-key': ['tskey', 'auth', `${body(12)}CNTRL`, body(32)].join('-'),
  'stripe-live-key': `sk_${'live_'}${body(24)}`,
  'github-token': `gh${'p_'}${body(36)}`,
}

test('every provider shape is found, and the value is never printed', t => {
  const r = pushRig(t)
  const names = Object.keys(KEYS)
  r.commit({ 'keys.txt': `${Object.values(KEYS).join('\n')}\n` })
  const found = providerSecretFindings({ cwd: r.repo, base: 'origin/main', head: 'HEAD' })
  assert.deepEqual(
    found.map(f => [f.file, f.line, f.provider]),
    names.map((name, i) => ['keys.txt', i + 1, name]),
  )
  const service = ['sk', 'svcacct', body(60)].join('-')
  r.commit({ 'more.txt': service })
  const more = providerSecretFindings({ cwd: r.repo, base: 'HEAD~1', head: 'HEAD' })
  assert.deepEqual(
    more.map(f => f.provider),
    ['openai-key'],
  )
})

test('names and short made-up fixtures of these shapes are no keys', t => {
  const r = pushRig(t)
  const plain = ['npm_config_cache', 'hf_token', 'sk-ant-test-key', 'glpat-123', 'tskey-auth-x']
  r.commit({ 'plain.txt': [...plain, `AIza${'MadeUp'}${body(29)}`, 'sk-or-v1-made-up'].join('\n') })
  assert.deepEqual(providerSecretFindings({ cwd: r.repo, base: 'origin/main', head: 'HEAD' }), [])
})

test('a key added and deleted again, in a message or in a file name fails the check', t => {
  const r = pushRig(t)
  const run = () => {
    const args = [join(SCRIPTS, 'check-provider-secrets.mts'), '--base', 'origin/main']
    const p = spawnSync(process.execPath, args, { cwd: r.repo, encoding: 'utf8', env: r.gitEnv })
    const out = p.stdout + p.stderr
    for (const key of Object.values(KEYS)) assert.ok(!out.includes(key.slice(-20)), 'value printed')
    return { status: p.status, out }
  }
  r.commit({ 'a.txt': 'clean\n' })
  assert.equal(run().status, 0)
  const added = r.commit({ 'src/k.ts': `1\n'${KEYS['npm-token']}'\n` })
  r.commit({ 'src/k.ts': null })
  const message = r.commit({}, `chore: x\n\n${KEYS['gitlab-token']}`)
  const named = r.commit({ [`docs/${KEYS['hugging-face-token']}.md`]: 'x\n' })
  const { status, out } = run()
  assert.equal(status, 1)
  for (const [place, commit] of [
    ['src/k.ts:2 provider=npm-token', added],
    ['(commit message):3 provider=gitlab-token', message],
    ['(file name withheld):0 provider=hugging-face-token', named],
  ])
    assert.ok(out.includes(`${place} commit=${commit!.slice(0, 12)}`), out)
})

test('a private key block counts by its header and body, a range without common history fails', t => {
  const r = pushRig(t)
  const block = (kind: string) => `-----BEGIN ${kind}-----\n${body(64)}\n-----END ${kind}-----\n`
  r.commit({ 'id.pem': block(['RSA', 'PRIVATE', 'KEY'].join(' ')), 'c.pem': block('CERTIFICATE') })
  const found = providerSecretFindings({ cwd: r.repo, base: 'origin/main', head: 'HEAD' })
  assert.deepEqual(
    found.map(f => [f.file, f.provider]),
    [['id.pem', 'pem-private-key']],
  )
  const orphan = r.git('commit-tree', 'HEAD^{tree}', '-m', 'other root')
  const read = () => providerSecretFindings({ cwd: r.repo, base: orphan, head: 'HEAD' })
  assert.throws(read, /no merge-base/)
})
