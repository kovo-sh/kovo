/**
 * The push guard reads every commit of a range (scripts/lib/public-push-guard.mts): real git repositories, made-up keys
 * and names. Report text has its own file (public-push-guard-report-text.test.ts), the doors theirs
 * (public-push-doors.test.ts).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadPrivateSources } from '../scripts/lib/private-sources.mts'
import {
  COMMIT_MESSAGE,
  BRANCH_NAME,
  findPrivateContent,
  formatPrivateFinding,
} from '../scripts/lib/public-push-guard.mts'
import {
  COMMON,
  KEY,
  NAME,
  SECOND_KEY,
  assertNothingPrivate,
  pushRig,
} from './helpers/private-push-rig.ts'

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
