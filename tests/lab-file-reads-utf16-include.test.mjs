/**
 * Lab files must be UTF-8: the lab file, the env files, and every file that those name. Another one is refused by its name, with how
 * to save it. A byte-order mark at the start of a file is part of UTF-8, as Windows programs write it. The small Compose here reads
 * UTF-16 as the real one does; `lab-sees-only-the-app-docker.test.ts` asks the real one.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import yaml from 'js-yaml'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { judgeLabReads, labFilesOutside } from '../packages/cli/src/lab-file-reads.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'

const SHOWN = '.kovo/lab.compose.yml'
const LAB = `include: [../more/lab.yml]
services:
  web: { extends: { file: ../base/web.yml, service: base }, env_file: ../conf/app.env, label_file: ../conf/labels }
`
const FILES = {
  [SHOWN]: LAB,
  '.env': 'A=1\n',
  'more/lab.yml': 'services: { more: { image: a, env_file: near.env } }\n',
  'more/near.env': 'B=1\n',
  'base/web.yml': 'services: { base: { image: a, env_file: near.env } }\n',
  'base/near.env': 'C=1\n',
  'conf/app.env': 'D=1\n',
  'conf/labels': 'e=1\n',
}
const utf16 = text => Buffer.from(text, 'utf16le')
const ENCODINGS = {
  'UTF-16, as `>` of Windows PowerShell writes it': text => utf16(`\uFEFF${text}`),
  'UTF-16 with the other byte order': text => utf16(`\uFEFF${text}`).swap16(),
  'UTF-16 without a mark': utf16,
  'Latin-1': text => Buffer.from(`# M\u00fcller\n${text}`, 'latin1'),
}

function app(t) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lab-text-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const repo = join(top, 'app-a')
  const write = (rel, words) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), words)
  }
  for (const [rel, text] of Object.entries(FILES)) write(rel, text)
  const parse = async text => ({ code: 0, stdout: JSON.stringify(yaml.load(text)), stderr: '' })
  const lab = { repo, border: repo, composePath: join(repo, SHOWN), envFiles: [join(repo, '.env')] }
  return { top, repo, write, judge: () => judgeLabReads(parse, lab) }
}
const HOW = /is not saved as UTF-8.*Save it as UTF-8.*Set-Content -Encoding utf8/

for (const [encoding, encoded] of Object.entries(ENCODINGS))
  test(`a file of the lab in another encoding is refused by its name: ${encoding}`, async t => {
    const at = app(t)
    assert.equal((await at.judge()).kind, 'judged')
    for (const [rel, text] of Object.entries(FILES)) {
      at.write(rel, encoded(text))
      const judged = await at.judge()
      assert.deepEqual([judged.kind, judged.where], ['refused', rel])
      assert.match(judged.reason, HOW)
      at.write(rel, text)
    }
  })

test('a byte-order mark at the start of a UTF-8 file changes nothing', async t => {
  const at = app(t)
  const before = await at.judge()
  for (const [rel, text] of Object.entries(FILES)) at.write(rel, `\uFEFF${text}`)
  assert.equal(await labFilesOutside(at.repo, SHOWN), null)
  const after = await at.judge()
  assert.equal(after.kind, 'judged', after.reason)
  assert.deepEqual(after.files.reads, before.files.reads)
})

test('UTF-8 text in any language is read', async t => {
  const at = app(t)
  for (const [rel, text] of Object.entries(FILES))
    at.write(rel, `# M\u00fcller \u65e5\u672c \u{1f600}\n${text}`)
  assert.equal((await at.judge()).kind, 'judged')
})

test('a byte-order mark further on in a file that names others is refused with its line', async t => {
  const at = app(t)
  for (const [text, line] of [
    [`\uFEFF\uFEFF${LAB}`, 1],
    [LAB.replace('services', '\uFEFFservices'), 2],
  ]) {
    at.write(SHOWN, text)
    const judged = await at.judge()
    assert.deepEqual([judged.kind, judged.where], ['refused', SHOWN])
    assert.match(judged.reason, new RegExp(`^Line ${line} has a byte-order mark .*Delete it there`))
  }
})

test('a restore refuses such a file before it reads or writes one, and asks Compose nothing', async t => {
  const at = app(t)
  const home = join(at.top, 'home')
  const project = labProjectName(at.repo)
  const restore = { root: at.repo, composeFile: SHOWN, args: [], override: '{"services":{}}' }
  recordStart(home, project, at.repo, SHOWN)
  writeLabRecord(home, project, {
    projectId: 'p',
    origin: 'http://web:3000',
    restore,
    hostPorts: [],
  })
  const engine = {
    kovoProject: 'kovo',
    compose: async () => assert.fail('Compose reads nothing'),
    docker: async () => ({ code: 0, stdout: '', stderr: '' }),
  }
  const clock = { now: () => 0, sleep: async () => {}, platform: 'linux' }
  for (const rel of [SHOWN, '.env', '.kovo/.env']) {
    const bytes = utf16(`\uFEFF${FILES[rel] ?? 'SECRET=1\n'}`)
    at.write(rel, bytes)
    const result = await labRestore(clock, { repo: at.repo, home, engine, onProgress: () => {} })
    assert.deepEqual(
      [result.kind, result.stage, result.fixBy],
      ['failed', 'validate', 'compose_file'],
    )
    assert.ok(result.hint.startsWith(`Kovo refuses this lab: ${rel} `), result.hint)
    assert.match(result.hint, HOW)
    assert.deepEqual(readFileSync(join(at.repo, rel)), bytes, 'the file is as it was')
    if (FILES[rel] === undefined) rmSync(join(at.repo, rel))
    else at.write(rel, FILES[rel])
  }
})
