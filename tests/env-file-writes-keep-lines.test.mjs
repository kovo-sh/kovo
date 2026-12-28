/**
 * Kovo's one way to write `.kovo/.env` (`saveLabSecret`) changes only the variable it sets, and nothing at all in a file that
 * Docker Compose refuses or in which a missing quote made one value of several settings. Also the reading of such a file: as
 * Compose does, and with every value it may hold hidden from the logs.
 *
 * What Compose says about each text was recorded from Docker Compose 5.8.1 (`docker compose --env-file <file> config
 * --environment`, which starts nothing). Hermetic: temp dirs, made-up values, a fake engine. No Docker or network.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import * as dotenv from '../packages/cli/src/dotenv-read.mjs'
import * as config from '../packages/cli/src/lab-repo-config.mjs'
import { labBoot } from '../packages/cli/src/lab-boot.mjs'
import { saveLabSecret } from '../packages/cli/src/lab-vendor-keys.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

function repoWith(t, env) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-env-writes-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', '.gitignore'), '.env\nruns/\n')
  writeFileSync(join(repo, '.kovo', '.env'), env)
  return repo
}
const envOf = repo => readFileSync(join(repo, '.kovo', '.env'))

/** Save `KEY=new`; the refusal's text, or null when it was saved. */
function save(repo, value = 'new') {
  try {
    saveLabSecret(repo, 'KEY', value)
    return null
  } catch (error) {
    return String(error.message)
  }
}

/** [what, text, the line to name]: Compose refuses each of these files. */
const REFUSED = [
  ['an open double quote', 'A=1\nKEY="s3cret\nB=s3cret\nC="s3cret"\n', 2],
  ['an open single quote', "A=1\nKEY='s3cret\nB=s3cret\nC='s3cret'\n", 2],
  ['an open double quote on the last line', 'A=1\nB=2\nKEY="s3cret', 3],
  ['an open single quote on the last line', "A=1\nB=2\nKEY='s3cret\n", 3],
  ['an open quote of another variable', 'KEY=1\nB="s3cret\nC=s3cret\nD="s3cret"\n', 2],
  ['an open quote and Windows line endings', 'A=1\r\nKEY="s3cret\r\nB=2\r\nC="s3cret"\r\n', 2],
  ['an open quote in the second of two', 'KEY=1\nA=1\nKEY="s3cret\nC="s3cret"\n', 3],
  ['a closing quote that is escaped', 'KEY="s3cret\\"\nB=1\n', 1],
  ['text after a closed quote', 'A=1\nKEY="s3cret"s3cret"\n', 2],
  ['a line that sets nothing', 'KEY=1\ns3cret s3cret = 1\n', 2],
]
for (const [what, text, line] of REFUSED)
  test(`${what}: the file stays and its line is named`, t => {
    const repo = repoWith(t, text)
    const said = save(repo)
    assert.ok(envOf(repo).toString() === text, 'the env file changed')
    assert.ok(said !== null, 'the refusal is not reported')
    assert.ok(said.includes(`line ${line} of .kovo/.env`), 'the line is not named')
    assert.ok(!said.includes('s3cret'), 'the message shows a value')
  })

/** Compose accepts these: to it, the value of KEY holds B too. Only what the value took in tells them from a private key. */
const TAKEN_IN = [
  ['the next quote ends its line', 'KEY="s3cret\nB=s3cret\nC=5"\nD=1\n'],
  ['the next quote ends its line (single)', "KEY='s3cret\nB=s3cret\nC='\nD=1\n"],
  ['the next quoted value is an address', 'KEY="s3cret\nC="http://s3cret"\nD=1\n'],
  ['Windows line endings', 'KEY="s3cret\r\nB=s3cret\r\nC=5"\r\nD=1\r\n'],
]
for (const [what, text] of TAKEN_IN)
  test(`an open quote Compose does not notice, ${what}: the file stays and its line is named`, t => {
    const repo = repoWith(t, text)
    const said = save(repo)
    assert.ok(envOf(repo).toString() === text, 'the env file changed')
    assert.ok(said?.includes('line 1 of .kovo/.env'), 'the line is not named')
    assert.ok(!said.includes('s3cret'), 'the message shows a value')
    assert.equal(dotenv.readDotenv(text).refusal, null, 'Compose accepts this file')
  })

/** [what, before, after] */
const SAVED = [
  [
    'a closed value of several lines goes as a whole',
    'A=1\nKEY="-----X\nxQ==\n-----Y"\nB=2\n',
    'A=1\nB=2\nKEY=new\n',
  ],
  ['another value of several lines stays', 'P="a\nQ=1\n"\nKEY=1\n', 'P="a\nQ=1\n"\nKEY=new\n'],
  [
    'Windows line endings stay',
    '# a\r\n\r\nKEY="x\r\ny"\r\nB=2\r\n',
    '# a\r\n\r\nB=2\r\nKEY=new\r\n',
  ],
  ['Windows line endings, none on the last line', 'A=1\r\nB=2', 'A=1\r\nB=2\r\nKEY=new\r\n'],
  ['a name set twice is set once', 'KEY=1\nA=1\nKEY="2"\nB=2\n', 'A=1\nB=2\nKEY=new\n'],
  [
    'values with a quote inside stay',
    'A=it"s\nKEY=a"b\nB=\'a"b\'\nC="a\'b"\n',
    'A=it"s\nB=\'a"b\'\nC="a\'b"\nKEY=new\n',
  ],
  [
    'comments and blank lines stay',
    '# it\'s "\nKEY="1" # why\n\n  # end\n',
    '# it\'s "\n# why\n\n  # end\nKEY=new\n',
  ],
  ['a second variable on the same line stays', 'KEY="1" B=2\nC=3\n', 'B=2\nC=3\nKEY=new\n'],
  [
    'a variable others refer to stays above them',
    'A=1\nKEY=1 # why\nURL=x:${KEY}@y\n',
    'A=1\nKEY=new # why\nURL=x:${KEY}@y\n',
  ],
  ['a byte order mark stays first', '﻿KEY=1\nA=1\n', '﻿A=1\nKEY=new\n'],
]
for (const [what, before, after] of SAVED)
  test(`saving: ${what}`, t => {
    const repo = repoWith(t, before)
    assert.equal(save(repo), null)
    assert.equal(envOf(repo).toString(), after)
  })

test('a value that would read back differently, or set something else, is not written', t => {
  for (const value of ['new\nA=2', 'new # note', '"new', ' new', 'new\n']) {
    const repo = repoWith(t, 'A=1\nKEY=1\n')
    assert.notEqual(save(repo, value), null)
    assert.equal(envOf(repo).toString(), 'A=1\nKEY=1\n')
  }
})

test('a file that is not UTF-8 keeps its bytes', t => {
  const bytes = Buffer.from([0x41, 0x3d, 0xff, 0x0a])
  const repo = repoWith(t, bytes)
  assert.match(save(repo) ?? '', /not UTF-8/)
  assert.ok(envOf(repo).equals(bytes))
})

test(
  'a file that cannot be written stays, the reason is given and nothing is left behind',
  { skip: process.platform === 'win32' || process.getuid?.() === 0 },
  t => {
    const repo = repoWith(t, 'A=1\nKEY=1\n')
    const dir = join(repo, '.kovo')
    const files = readdirSync(dir)
    chmodSync(dir, 0o500)
    const said = save(repo)
    chmodSync(dir, 0o700)
    assert.match(said ?? '', /could not write \.kovo\/\.env \(EACCES\)/)
    assert.equal(envOf(repo).toString(), 'A=1\nKEY=1\n')
    assert.deepEqual(readdirSync(dir), files)
  },
)

test('the reader takes and refuses what Compose does', () => {
  for (const [text, want] of [
    ['A\nB=1\nC', { B: '1' }],
    ['export A=1\nexport\tB=2\nexportC=1\n', { A: '1', B: '2', exportC: '1' }],
    ['A="x"#c\nB=1#n\nC=1 #n\nD=\t1\t#n\n', { A: 'x', B: '1#n', C: '1', D: '1\t#n' }],
    ['﻿A="x" B=1\nÉ=2\nA.B[0]=3\n', { A: 'x', B: '1', É: '2', 'A.B[0]': '3' }],
    ["A='x\\\\'\nB=\\\"x\nC=\n", { A: 'x\\\\', B: '\\"x', C: '' }],
  ]) {
    const { entries, refusal } = dotenv.readDotenv(text)
    assert.equal(refusal, null)
    assert.deepEqual(Object.fromEntries(entries.map(e => [e.name, e.value])), want)
  }
  for (const text of ['A B=1\n', 'A$=1\n', '=1\n', 'export\nB=1\n', 'A="x""y"\n', 'A="x"=1\n'])
    assert.notEqual(dotenv.readDotenv(text).refusal, null, JSON.stringify(text))
})

for (const [what, env] of [
  [
    'Compose refuses',
    'K="s3cret-one\nDB=s3cret-two #s3cret-six\nC="s3cret-three"\ns3cret-four s3cret-five"\nD: "s3cret-seven\n',
  ],
  ['Compose accepts', 'K="s3cret-one\nDB=s3cret-two\nC=s3cret-three"\n'],
  ['Compose accepts with an address', 'K="s3cret-one\nC="http://s3cret-two"\n'],
])
  test(`kovo lab logs hides every value of a file with an open quote that ${what}`, async t => {
    const h = harness(t)
    mkdirSync(join(h.repo, '.kovo'))
    writeFileSync(join(h.repo, '.kovo', 'lab.json'), '{}')
    writeFileSync(join(h.repo, '.kovo', '.env'), env)
    const values = env.match(/(?:http:\/\/)?s3cret-\w+(?: #?s3cret-\w+)?/g)
    const printed = [...values.map(v => `app says ${v} here`), 'listen {', 'a = b', 'ready']
    const docker = async args =>
      args[0] === 'ps'
        ? { code: 0, stdout: 'c-web web Up 1 minute\n', stderr: '' }
        : {
            code: 0,
            stdout: printed.map(l => `2026-01-31T09:30:01.000000000Z ${l}\n`).join(''),
            stderr: '',
          }
    const engine = { kovoProject: 'kovo', docker, compose: async () => assert.fail('compose') }
    const run = await h.cli(['lab', 'logs', '--json'], { setup: { labEngine: () => engine } })
    const { lines } = run.data.logs[0]
    assert.equal(lines.filter(l => l.includes('s3cret')).length, 0, 'the logs show a value')
    assert.deepEqual(lines.slice(-3), printed.slice(-3), 'the logs hide what is no value')
  })

test('a boot stops before Compose, whose message quotes the file, and writes nothing', async t => {
  for (const rel of ['.env', '.kovo/.env']) {
    const repo = repoWith(t, 'A=1\n')
    const text = 'A=1\nB="s3cret\nC="s3cret"\n'
    writeFileSync(join(repo, ...rel.split('/')), text)
    writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services: {}\n')
    const no = async () => assert.fail('no process runs')
    const result = await labBoot(
      { cwd: repo, now: () => 0, runner: no },
      {
        repo,
        composeFile: '.kovo/lab.compose.yml',
        home: join(repo, 'home'),
        engine: { docker: no, compose: no },
        onProgress: () => {},
      },
    )
    assert.equal(result.kind, 'failed')
    assert.ok(result.hint.includes(`line 2 of ${rel} opens a quote`), 'the line is not named')
    assert.ok(!JSON.stringify(result).includes('s3cret'), 'the result shows a value')
    assert.equal(readFileSync(join(repo, ...rel.split('/')), 'utf8'), text)
  }
})

test('a file Compose reads has no problem, and a value of several lines adds nothing to hide', async t => {
  const repo = repoWith(t, 'KEY="-----X\nxQ==\nab=\n-----Y"\nB=2\n')
  assert.equal(config.labEnvProblem(repo), null)
  const prepared = await config.prepareLabRepo(repo, async () =>
    assert.fail('a plain folder needs no git'),
  )
  assert.equal(prepared.kind, 'prepared')
  assert.deepEqual(
    dotenv.dotenvValuesToHide(envOf(repo).toString()).map(s => s.name),
    ['KEY', 'B'],
  )
})
