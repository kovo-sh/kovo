/**
 * What the push guard finds (scripts/lib/public-push-guard.mts), and the provider shapes of check-provider-secrets.mts,
 * which reads commits by the same reader. Its doors are in public-push-doors.test.ts. Real git repositories, with made-up
 * keys, names and reports. No output may hold a matched value.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync, symlinkSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { providerSecretFindings } from '../scripts/check-provider-secrets.mts'
import { loadPrivateSources } from '../scripts/lib/private-sources.mts'
import { COMMIT_MESSAGE, COMMIT_PEOPLE } from '../scripts/lib/public-push-commits.mts'
import {
  BRANCH_NAME,
  findPrivateContent,
  formatPrivateFinding,
} from '../scripts/lib/public-push-guard.mts'
import { doorRig, publisher } from './helpers/private-push-doors.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import {
  COMMON,
  KEY,
  NAME,
  PARAGRAPH,
  SECOND_KEY,
  assertNothingPrivate,
  pushRig,
} from './helpers/private-push-rig.ts'

/* ---- What counts, and where it is found ---- */

const KEY_A = { kind: 'key', label: 'model key file 1' }
const KEY_B = { kind: 'key', label: 'model key file 2, setting "SERVICE_TOKEN"' }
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

for (const [what, attributes, wrap] of [
  ['a file with a NUL byte', '', (s: string) => `\0${s}\n`],
  ['a text file marked -diff', '*.dat -diff\n', (s: string) => `${s}\n`],
] as const)
  test(`a key in the resolution a merge commit makes itself is found and not landed: ${what}`, t => {
    const r = doorRig(t, { '.gitattributes': attributes, 'x.dat': wrap('one') })
    r.git('checkout', '-q', '-b', 'work')
    r.commit({ 'x.dat': wrap('work') })
    r.git('checkout', '-q', 'main')
    r.commit({ 'x.dat': wrap('main') })
    r.git('push', '-q', 'origin', 'main')
    r.git('checkout', '-q', 'work')
    assert.throws(() => r.git('merge', '-q', 'main'), /git merge/, 'a real conflict')
    const commit = r.commit({ 'x.dat': wrap(`resolved ${KEY}`) })
    assert.deepEqual(r.find(), [{ commit, path: 'x.dat', line: 1, ...KEY_A }])
    assert.equal(publisher(r).land(commit, ['work']).kind, 'content_refused')
  })

test('a line is new when no parent has it: moved and kept lines are not, a rename and a mode change add what they add', t => {
  const r = pushRig(t, { 'a.txt': `one\n${KEY}\ntwo\n`, 'run.sh': `${SECOND_KEY}\n` })
  r.commit({ 'a.txt': `two\none\n${KEY}` })
  r.git('update-index', '--chmod=+x', 'run.sh')
  r.git('commit', '-q', '-m', 'mode')
  assert.deepEqual(r.find(), [])
  r.git('mv', 'a.txt', 'b.txt')
  const commit = r.commit({})
  assert.deepEqual(r.find(), [{ commit, path: 'b.txt', line: 3, ...KEY_A }])
})

test('bytes that are no text hold keys, but no names and no report text', t => {
  const r = pushRig(t)
  const bytes = `\0${NAME} ${PARAGRAPH.join(' ')}\n`
  r.commit({ 'image.png': bytes })
  assert.deepEqual(r.find(), [])
  const commit = r.commit({ 'image.png': `${bytes}${KEY}\n` })
  assert.deepEqual(r.find(), [{ commit, path: 'image.png', line: 2, ...KEY_A }])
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
    'keys/c.key': `${pem(kind, [line('H'), line('B'), line('C')])}\n${pem('CERTIFICATE', [line('E'), line('F')])}\n`,
    'keys/d.key': JSON.stringify({ pem: pem(kind, [line('H'), line('D')]), id: 'x' }),
    'keys/e.key': 'pass word!\n',
  })
  r.commit({ 'url.txt': `https://h/?k=${SECOND_KEY}&x=1` })
  r.commit({ 'pem.txt': `"${line('B')}"`, 'json.txt': line('D') })
  r.commit({ 'short.txt': 'the pass word! is' })
  assert.deepEqual(
    r.find().map(f => `${f.path} ${f.label}`),
    [
      'url.txt model key file 2, setting "SERVICE_TOKEN"',
      'json.txt model key file 4, setting "pem"',
      'pem.txt model key file 3',
      'short.txt model key file 5',
    ],
  )
  const clean = r.git('rev-parse', 'HEAD')
  // The first line says only which kind of key it is; a certificate is public.
  r.commit({ 'header.txt': `${line('H')}\n${line('E')}\n` })
  r.commit({ 'half.txt': KEY.slice(0, -1) })
  assert.deepEqual(r.find(clean), [])
})

/* ---- What counts as a key, by the form of the file ---- */

const b64 = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url')
const jwt = (payload: object, signature: string) =>
  [b64({ alg: 'HS256', typ: 'JWT' }), b64(payload), signature].join('.')

test('of a JWT only the signature counts: a branch with another JWT lands', t => {
  const r = doorRig(t)
  const ours = jwt({ role: 'service' }, `${KEY}Aa1`)
  r.secret({ 'keys/a.key': `${ours}\n` })
  const other = `const token = '${jwt({ sub: 'u-100' }, 'made-up-signature')}'\n`
  const clean = r.commit({ 'jwt.test.ts': other })
  assert.deepEqual(r.find(), [])
  assert.equal(publisher(r).land(clean, ['work']).kind, 'landed')
  const commit = r.commit({ 'real.ts': `${ours}\n` })
  assert.deepEqual(r.find(), [{ commit, path: 'real.ts', line: 1, ...KEY_A }])
})

test('of a JSON credential file the values count, not the field names nor a listed address', t => {
  const r = pushRig(t)
  const line = (c: string) => `${c}9`.repeat(32)
  const armor = (at: string) => `-----${at} ${['PRIVATE', 'KEY'].join(' ')}-----`
  const cert = 'https://www.example.test/robot/v1/metadata/x509/account-number-12345'
  const account = {
    ...{ type: 'service_account', project_id: 'ours', client_x509_cert_url: cert },
    private_key: `${[armor('BEGIN'), line('H'), line('B'), armor('END')].join('\n')}\n`,
    nested: [{ oauth2_client_secret_value: SECOND_KEY }],
  }
  r.secret({
    'keys/a.key': JSON.stringify(account, null, 2),
    ...notSecret(r, { 'keys/a.key': ['client_x509_cert_url'] }),
  })
  r.commit({
    'account.ts': `export interface Account {\n  client_x509_cert_url: '${cert}'\n  oauth2_client_secret_value: string\n}\n`,
  })
  assert.deepEqual(r.find(), [])
  r.commit({ 'pem.txt': line('B'), 'secret.txt': SECOND_KEY })
  assert.deepEqual(
    r.find().map(f => `${f.path} ${f.label}`),
    [
      'pem.txt model key file 1, setting "private_key"',
      'secret.txt model key file 1, setting "nested.0.oauth2_client_secret_value"',
    ],
  )
})

test('of NAME=value lines the value counts, in every way to write them', t => {
  const name = 'R2_SECRET_ACCESS_KEY'
  for (const line of [
    `${name}="${KEY}"`,
    `export A=1 ${name}=${KEY}`,
    `[default]\n${name} = ${KEY}`,
    `# ours\n${name}: '${KEY}'`,
  ]) {
    const r = pushRig(t)
    r.secret({ 'keys/a.key': `${line}\n` })
    r.commit({ '.env.example': `${name}="your-secret"\n` })
    assert.deepEqual(r.find(), [], line)
    const commit = r.commit({ 'a.ts': `// ${KEY}\n` })
    const label = `${KEY_A.label}, setting "${name}"`
    assert.deepEqual(r.find(), [{ commit, path: 'a.ts', line: 1, kind: 'key', label }], line)
  }
})

test('the body of an armored PGP private key counts; its armor lines and a public key do not', t => {
  const r = pushRig(t)
  const row = (c: string) => `${c}9`.repeat(32)
  const pgp = (kind: string, lines: string[]) => {
    const armor = (at: string) => `-----${at} PGP ${[kind, 'KEY', 'BLOCK'].join(' ')}-----`
    return [armor('BEGIN'), 'Version: MadeUpPG-v2.4.7-build-20270102', '', ...lines, armor('END')]
  }
  const key = pgp('PRIVATE', [row('H'), row('A'), row('B'), '=ab12'])
  const pub = pgp('PUBLIC', [row('P'), row('Q'), '=cd34'])
  r.secret({ 'keys/a.key': `${[...key, ...pub].join('\n')}\n` })
  r.commit({ 'public.asc': pub.join('\n'), 'armor.txt': `${key[1]}\n${row('H')}\n=ab12\n` })
  assert.deepEqual(r.find(), [])
  const commit = r.commit({ 'b.txt': readFileSync(join(r.root, 'secret/keys/a.key'), 'utf8') })
  assert.deepEqual(r.find(), [
    { commit, path: 'b.txt', line: 5, ...KEY_A },
    { commit, path: 'b.txt', line: 6, ...KEY_A },
  ])
})

/** The sources with these settings listed as no secret. */
const notSecret = (r: ReturnType<typeof pushRig>, listed: Record<string, string[]>) => ({
  'sources.json': JSON.stringify({
    ...r.sources,
    keys: [{ ...r.sources.keys[0], notSecret: listed }],
  }),
})

test('the name of a model counts like a key until its setting is listed, and the key beside it always', t => {
  const model = 'deepseek/deepseek-v4.1-flash-1017'
  const url = `postgres://app:${KEY}@h.test/db?sig=${SECOND_KEY}%3D`
  const json = { token: KEY, nested: { model, header: `Bearer ${SECOND_KEY}` } }
  for (const [what, file, listed, alone] of [
    [
      'env',
      `SERVICE_TOKEN=${KEY}\nSERVICE_MODEL=${model}\nFREE_MODEL="${model}:free"\n`,
      ['SERVICE_MODEL', 'FREE_MODEL'],
    ],
    ['one line', `export MODEL=${model} A=1 SERVICE_TOKEN=${KEY}\n`, ['MODEL']],
    ['yaml', `- token: ${KEY}\n  model: ${model}\n`, ['model']],
    ['JSON', JSON.stringify(json), ['nested.model']],
    ['URL', `DATABASE_URL=${url}\nMODEL=${model}\n`, ['MODEL']],
    // The whole value is no secret then, so the part that is one is listed as a file of its own.
    [
      'connection string',
      `C="Name=x;AccountKey=${KEY}==;Model=${model}"\nOTHER=${SECOND_KEY}9\n`,
      ['C'],
      KEY,
    ],
  ] as const) {
    const r = pushRig(t)
    r.secret({ 'keys/a.key': file, 'keys/b.key': 'x1'.repeat(20) })
    if (alone) r.secret({ 'keys/c.key': `${alone}\n` })
    r.commit({ 'src/model.ts': `export const MODEL = '${model}:free'\n` })
    const [first] = r.find()
    assert.equal(first?.label, `${KEY_A.label}, setting "${listed[0]}"`, what)
    r.secret(notSecret(r, { 'keys/a.key': [...listed] }))
    assert.deepEqual(r.find(), [], what)
    const text = [...new Set(file.match(new RegExp(`(?:${KEY}|${SECOND_KEY})[%=\\w]*`, 'g')))]
    r.commit({ 'a.ts': text.join('\n') })
    assert.deepEqual(
      r.find().map(f => f.line),
      text.map((_, i) => i + 1),
      what,
    )
  }
})

test('a listed setting is no secret in its own file only', t => {
  const r = pushRig(t)
  r.secret({ 'keys/a.key': `NAME=${KEY}\nOTHER=${SECOND_KEY}\n`, 'keys/b.key': `NAME=${KEY}\n` })
  r.secret(notSecret(r, { 'keys/a.key': ['NAME'] }))
  const commit = r.commit({ 'a.ts': KEY })
  const label = 'model key file 2, setting "NAME"'
  assert.deepEqual(r.find(), [{ commit, path: 'a.ts', line: 1, kind: 'key', label }])
})

test('every long run of a value counts, wherever it stands and however it is written', t => {
  const [left, right] = [KEY.slice(0, 15), SECOND_KEY.slice(0, 15)]
  const letters = ['QaZwSxEdCrFv', 'TgByHnUjMiKo'].join('')
  for (const [credential, leak] of [
    [`DATABASE_URL=postgres://app:${KEY}%40@db.internal/app`, `${KEY}@`],
    [`BLOB_URL=https://x.example/c?sv=1&sig=${KEY}%3D`, `${KEY}=`],
    [`SEARCH_AUTH=elastic:${KEY}`, KEY],
    [`MYSQL_DSN=app:${KEY}@tcp(db:3306)/app`, KEY],
    [`MAIL_KEY=SG.${KEY}`, KEY],
    [`MAIL_KEY=SG.${KEY}`, `SG.${KEY}`],
    [`HOOK=https://hooks.example/${KEY}`, KEY],
    [`//registry.test/:_authToken=${KEY}`, KEY],
    [`id:${KEY}`, KEY],
    [`TOKEN=${letters}`, letters],
    [`TOKEN=${KEY}==`, KEY],
    [`TOKEN='${left}$ ${KEY}'`, KEY],
    // An escaped character inside a secret: decoded, and as it is written.
    ...[`${left}/${right}`, `${left}%2F${right}`, `${left}%2f${right}`].flatMap(leaked =>
      [`URL=x://a:${left}%2F${right}@h/`, `TOKEN=${left}/${right}`].map(c => [c, leaked] as const),
    ),
    // The last line of a base64 value looks like a name.
    [`A=1\ndata: |\n  ${KEY}=`, KEY],
    [`VALUE="${SECOND_KEY}\n${KEY}="`, KEY],
    [`${KEY}=`, KEY],
  ] as const) {
    const r = pushRig(t)
    // Beside another key, so that the file as a whole stays usable.
    const other = credential.startsWith(KEY) ? '' : `OTHER_TOKEN=${SECOND_KEY}9\n`
    r.secret({ 'keys/b.key': `${other}${credential}\n`, 'keys/a.key': 'x1'.repeat(20) })
    const commit = r.commit({ 'src/a.ts': `const k = '${leak}'\n` })
    const found = r.find().map(f => [f.commit, f.path, f.line, f.kind])
    assert.deepEqual(found, [[commit, 'src/a.ts', 1, 'key']], credential)
  }
})

test('a private key in one line of an env file counts under its setting, with any line breaks', t => {
  const row = (c: string) => `${c}9`.repeat(32)
  const armor = (at: string) => `-----${at} ${['PRIVATE', 'KEY'].join(' ')}-----`
  for (const br of ['\\n', '\\r\\n', ' ', '\n']) {
    const r = pushRig(t)
    const pem = [armor('BEGIN'), row('H'), row('B'), armor('END')].join(br)
    r.secret({ 'keys/a.key': `OTHER=${KEY}\nOUR_KEY="${pem}"\n` })
    const commit = r.commit({ 'a.ts': `${row('H')}\n${row('B')}\n` })
    const label = `${KEY_A.label}, setting "OUR_KEY"`
    assert.deepEqual(r.find(), [{ commit, path: 'a.ts', line: 2, kind: 'key', label }])
  }
})

test('names, sections, comments, rules and empty settings of a credential file are no keys', t => {
  const r = pushRig(t)
  const names = [
    'OUR_LONG_R2_SETTING_NAME_ONE',
    'our-long-section-name-two',
    'our_long_yaml_name_3',
  ]
  const comment = 'see-the-long-page-of-the-provider'
  const rule = '-'.repeat(40)
  r.secret({
    'keys/a.key': [
      ...[`# ${comment}`, rule, `[${names[1]}]`, `${names[0]}=`, `${names[2]}:`],
      ...[`  ${names[0]}_B=${KEY}`, ''],
    ].join('\n'),
  })
  r.commit({ 'a.ts': [...names, `${names[0]}_B`, comment, rule].join('\n') })
  assert.deepEqual(r.find(), [])
  r.commit({ 'b.ts': KEY })
  assert.equal(r.find().length, 1)
})

test('the name of a setting is withheld when it holds private content itself', t => {
  const r = pushRig(t)
  r.commit({ 'a.ts': `${KEY}\n` })
  for (const setting of [`${NAME.toUpperCase()}_KEY`, `X_${SECOND_KEY}`]) {
    r.secret({ 'keys/a.key': `${setting}=${KEY}\n` })
    const [found] = r.find().map(formatPrivateFinding)
    assert.match(found!, /key \(model key file 1, setting \(name withheld\)\)$/)
    assertNothingPrivate(found!)
  }
})

test('of a URL every part counts, the address as well', t => {
  const r = pushRig(t)
  const path = 'h.test/a/path-with-20-characters'
  r.secret({
    'keys/a.key': `postgres://app:${KEY}@${path}\n`,
    'keys/b.key': `https://h.test?sig=${SECOND_KEY}&page=2\n`,
  })
  r.commit({ 'b.txt': `${KEY}\n${SECOND_KEY}\nhttps://${path}?sig=x\nh.test\n` })
  assert.deepEqual(
    r.find().map(f => `${f.line} ${f.label}`),
    ['1 model key file 1', '2 model key file 2', '3 model key file 1'],
  )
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
  // A lock file lists other people's packages: no name and no report text counts in it, a key does.
  const lock = pushRig(t)
  const path = 'tests/fixtures/x/package-lock.json'
  lock.commit({ [path]: `"${NAME}"\n${PARAGRAPH.join('\n')}\n` })
  assert.deepEqual(lock.find(), [])
  lock.commit({ [path]: `"${KEY}"\n` })
  assert.deepEqual(
    lock.find().map(f => f.kind),
    ['key'],
  )
})

test('a name listed in parts is found with any joint and as one word, as many parts as it has', t => {
  const [first, second] = ['zork', 'quux']
  const found = (listed: string, written: string) => {
    const r = pushRig(t)
    r.secret({ 'names.txt': `${listed}\n` })
    r.commit({ 'a.txt': 'a\n' }, `Fix the login of ${written} today`)
    return r.find().length
  }
  const capital = (s: string) => `${s[0]!.toUpperCase()}${s.slice(1)}`
  const title = `${capital(NAME)} Ledger`
  assert.equal(found(title, title), 1, 'a space joins the words of a name in two parts')
  assert.equal(found(title, `${NAME}_ledger`), 1)
  assert.equal(found(title, `${capital(NAME)}, Ledger`), 0)
  const four = `${first}-${second}-ledger-server`
  assert.equal(found(four, four), 1, 'four parts')
  assert.equal(found(four, four.replaceAll('-', ' ')), 1)
  const camel = `${capital(first)}${capital(second)}`
  assert.equal(found(`${first}-${second}`, camel), 1)
  // On purpose (private-sources.mts): a name listed as one word is no two words, in camel case or with a space.
  assert.equal(found(NAME, camel), 0)
  assert.equal(found(NAME, `${first} ${second}`), 0)
  assert.equal(found(NAME, capital(NAME)), 1)
})

test('a large file full of a listed name is read in one pass, and is one finding', t => {
  const row = (i: number) => `{"id":${i},\n"style":"${COMMON}",\n"n":${i}},\n`
  const text = Array.from({ length: 30_000 }, (_, i) => row(i)).join('')
  const used = pushRig(t, { 'src/style.ts': `// ${COMMON}\n` })
  used.commit({ 'f.json': text })
  const at = performance.now()
  assert.deepEqual(used.find(), [])
  // It was 39 s when every match counted the lines before it; the bound only tells the two apart.
  const ms = performance.now() - at
  checkPerfBudget({ file: import.meta.filename, name: '1.3-mb-file', ms, budgetMs: 5_000 })
  const fresh = pushRig(t)
  const commit = fresh.commit({ 'f.json': text })
  assert.deepEqual(fresh.find(), [{ commit, path: 'f.json', line: 2, ...A_NAME }])
})

test('the name of the branch is checked: the merge commit that lands it repeats it', t => {
  const r = pushRig(t)
  const commit = r.commit({ 'a.txt': 'a\n' })
  const range = { repo: r.repo, tips: ['origin/main'], head: commit, sources: r.load() }
  const found = findPrivateContent({ ...range, branch: `agents/fix-${NAME}` })
  assert.deepEqual(found, [{ commit, path: BRANCH_NAME, line: 0, ...A_NAME }])
  assert.deepEqual(findPrivateContent({ ...range, branch: 'agents/fix-a' }), [])
})

test('a commit message is read in the encoding it names, and as its bytes', t => {
  const r = pushRig(t)
  const words = PARAGRAPH.join(' ').split(' ').slice(0, 13)
  words[6] = 'tapestr\u00e9e'
  const text = words.join(' ')
  r.secret({ 'reports/case/one.md': `${text}\n` })
  const commit = (encoding: string, message: Buffer) => {
    writeFileSync(join(r.root, 'm'), message)
    const config = ['-c', `i18n.commitEncoding=${encoding}`]
    r.git(...config, 'commit', '-q', '--allow-empty', '-F', join(r.root, 'm'))
    return r.git('rev-parse', 'HEAD')
  }
  const found = (at: string) => ({ commit: at, path: COMMIT_MESSAGE, line: 3 })
  const latin = commit('ISO-8859-1', Buffer.from(`fix: it\n\n${text}\n`, 'latin1'))
  assert.deepEqual(r.find(), [{ ...found(latin), ...REPORT }])
  const clean = commit('no-such-encoding', Buffer.from('fix the caf\u00e9 door\n'))
  assert.deepEqual(r.find(latin, clean), [])
  // The name of an encoding hides nothing: in UTF-16 these bytes are other characters, and git knows no "x-made-up".
  for (const encoding of ['UTF-16LE', 'x-made-up']) {
    const at = commit(encoding, Buffer.from(`fix: it\n\n${KEY}\n`))
    assert.deepEqual(r.find('HEAD~1'), [{ ...found(at), ...KEY_A }], encoding)
  }
})

test('the names and addresses of author and committer are public too', t => {
  const r = pushRig(t)
  const people = (author: string, committer: string, encoding = 'UTF-8') => {
    const [tree, parent] = ['HEAD^{tree}', 'HEAD'].map(at => r.git('rev-parse', at))
    const time = '1700000000 +0000'
    const encoded = encoding === 'UTF-8' ? [] : [`encoding ${encoding}`]
    const rows = [`author ${author} ${time}`, `committer ${committer} ${time}`]
    const file = join(r.root, 'commit')
    writeFileSync(
      file,
      [`tree ${tree}`, `parent ${parent}`, ...rows, ...encoded, '', 'x\n'].join('\n'),
    )
    r.git('reset', '-q', '--hard', r.git('hash-object', '-t', 'commit', '-w', file))
    return r.git('rev-parse', 'HEAD')
  }
  const found = (commit: string, line: number) => ({ commit, path: COMMIT_PEOPLE, line })
  const plain = 'Dev <dev@example.invalid>'
  assert.deepEqual(r.find('HEAD', people(plain, plain)), [])
  const author = people(`${NAME} <dev@example.invalid>`, plain)
  assert.deepEqual(r.find('HEAD~1'), [{ ...found(author, 1), ...A_NAME }])
  const address = people(`Dev <dev@${NAME}.invalid>`, plain, 'ISO-8859-1')
  assert.deepEqual(r.find('HEAD~1'), [{ ...found(address, 1), ...A_NAME }])
  const committer = people(plain, `Dev <${KEY}@example.invalid>`)
  assert.deepEqual(r.find('HEAD~1'), [{ ...found(committer, 2), ...KEY_A }])
  // The provider shapes are looked for in them as well.
  const shaped = people(`${KEYS['npm-token']} <dev@example.invalid>`, plain)
  assert.deepEqual(providerSecretFindings({ cwd: r.repo, base: 'HEAD~1', head: 'HEAD' }), [
    { commit: shaped, file: COMMIT_PEOPLE, line: 1, provider: 'npm-token' },
  ])
})

test('empty and merge-only commits are read', t => {
  const r = pushRig(t)
  r.git('checkout', '-q', '-b', 'side')
  r.commit({}, 'empty')
  r.git('checkout', '-q', 'main')
  r.commit({}, 'empty too')
  r.git('merge', '-q', '--no-ff', '-m', 'merge', 'side')
  assert.deepEqual(r.find(), [])
})

test('a range git cannot read throws, it never reads as clean', t => {
  const r = pushRig(t)
  assert.throws(() => r.find('origin/main', 'f'.repeat(40)), /git rev-list failed/)
  assert.throws(() => r.find('no-such-ref'), /git rev-list failed/)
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
    [
      /keys\[0\]\.notSecret must be an object/,
      doc({ keys: [{ label: 'k', files: ['keys/*'], notSecret: ['MODEL'] }] }),
    ],
    [
      /keys\[0\]\.notSecret\[0\] must be a non-empty list/,
      doc({ keys: [{ label: 'k', files: ['keys/*'], notSecret: { 'keys/a.key': 'MODEL' } }] }),
    ],
    [
      /model key file 2 holds no key$/,
      r => r.secret(notSecret(r, { 'keys/b.key': ['SERVICE_TOKEN'] })),
    ],
    [/model key file 1 holds no key$/, r => r.secret({ 'keys/a.key': '{}' })],
    [/model key file 2 holds no key$/, r => r.secret({ 'keys/b.key': '' })],
    [/model key file 2 holds no key$/, r => r.secret({ 'keys/b.key': 'SERVICE_TOKEN=\n' })],
    [
      /label is printed, but holds/,
      r => (
        r.secret({ 'keys/a.key': '' }),
        doc({ keys: [{ label: `of ${NAME}`, files: ['keys/*'] }] })(r)
      ),
    ],
    [/"names" cannot be read \(ENOENT\)/, r => r.secret({ 'names.txt': null })],
    [/"names" holds no name/, r => r.secret({ 'names.txt': '# none\n' })],
    [/reports\.dirs\[0\] cannot be read \(ENOENT\)/, doc({ reports: { dirs: ['gone'] } })],
    [/reports\.dirs\[0\] holds no report text/, r => r.secret({ 'reports/case/one.md': '' })],
  ]
  for (const [expected, change] of cases) assert.match(reason(change), expected)
})

test('a report folder is read while people edit it: a link to nothing is skipped, a folder without text is not', t => {
  const r = pushRig(t)
  symlinkSync('someone@host.1234:1700000000', join(r.root, 'secret', 'reports', '.#one.md'))
  const commit = r.commit({ 'a.md': `${PARAGRAPH.join('\n')}\n` })
  assert.deepEqual(r.find(), [{ commit, path: 'a.md', line: 1, ...REPORT }])
  r.secret({ 'reports/case/one.md': null })
  const loaded = loadPrivateSources(r.env)
  assert.match(loaded.kind === 'unusable' ? loaded.reason : '', /holds no report text/)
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

/* ---- Provider shapes ---- */

const SCRIPTS = resolve(import.meta.dirname, '..', 'scripts')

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
  // A new body under a header that stood there already is a new key too.
  const known = pushRig(t, {
    'k.pem': `${block(['RSA', 'PRIVATE', 'KEY'].join(' ')).split('\n')[0]}\n`,
  })
  known.commit({ 'k.pem': block(['RSA', 'PRIVATE', 'KEY'].join(' ')) })
  const again = providerSecretFindings({ cwd: known.repo, base: 'origin/main', head: 'HEAD' })
  assert.deepEqual(
    again.map(f => [f.file, f.line, f.provider]),
    [['k.pem', 1, 'pem-private-key']],
  )
  const orphan = r.git('commit-tree', 'HEAD^{tree}', '-m', 'other root')
  const read = () => providerSecretFindings({ cwd: r.repo, base: orphan, head: 'HEAD' })
  assert.throws(read, /no merge-base/)
})

test('a private key is new when a line of its body is new, not when the line above it is', t => {
  const armor = (at: string) => `-----${at} ${['PRIVATE', 'KEY'].join(' ')}-----`
  const file = (name: string, ...rows: string[]) =>
    `export const ${name} = \`${[armor('BEGIN'), ...rows, armor('END')].join('\n')}\n\`\nexport const n = '${name}'\n`
  const [first, second, third] = ['aB3dE5gH', 'bC4eF6hJ', 'cD5fG7jK'].map(s => s.repeat(8)) as [
    string,
    string,
    string,
  ]
  const r = pushRig(t, { 'tests/fixture.ts': file('KEY', first, second) })
  const found = (base = 'HEAD~1') =>
    providerSecretFindings({ cwd: r.repo, base, head: 'HEAD' }).map(f => [f.file, f.line])
  r.commit({ 'tests/fixture.ts': file('TEST_KEY', first, second) })
  assert.deepEqual(found(), [])
  // The first line of a body is the same for many keys: any other line makes it a new one.
  r.commit({ 'tests/fixture.ts': file('TEST_KEY', first, third) })
  assert.deepEqual(found(), [['tests/fixture.ts', 1]])
  r.commit({ 'tests/fixture.ts': file('TEST_KEY', first, third, 'dE6g') })
  assert.deepEqual(found(), [['tests/fixture.ts', 1]], 'its short last line')
  r.commit({}, `fix: it\n\n${[armor('BEGIN'), first].join('\n')}`)
  assert.deepEqual(found(), [['(commit message)', 3]])
})
