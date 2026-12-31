/**
 * What Compose makes of the lab file comes from the files that Kovo judged. A folder on the way to one of them is another one while
 * Compose reads and is back afterwards, and other files are saved in it meanwhile. Compose is a small one here, which reads the files
 * it is given; `lab-sees-only-the-app-docker.test.ts` does the same with the real one.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import yaml from 'js-yaml'
import { dropLabModel } from '../packages/cli/src/lab-app-mounts.mjs'
import { readLabFile } from '../packages/cli/src/lab-file-reads.mjs'
import { readOpened } from '../packages/cli/src/lab-read-copies.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const SHOWN = '.kovo/lab.compose.yml'
const PROJECT = 'kovo-lab-app-a'
const LAB = `services: { web: { env_file: '\${CONF}/app.env', build: ../src } }\n`

/** `KEY=value` lines. */
const valuesOf = file =>
  Object.fromEntries(
    readFileSync(file, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(line => line.split('=')),
  )

function lab(t, { text = LAB, isCopy = false } = {}) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lab-reads-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const [repo, home, copy] = [join(top, 'app-a'), join(top, 'home'), join(top, 'copy')]
  const write = (path, words) => {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, words)
  }
  write(join(repo, SHOWN), text.replaceAll('REPO', repo))
  write(join(repo, '.env'), 'CONF=../conf\n')
  write(join(repo, 'conf/app.env'), 'MARK=app\n')
  write(join(top, 'beside/app.env'), 'MARK=beside\n')
  write(join(top, 'beside/lab.compose.yml'), LAB.replace('src', 'beside'))
  if (isCopy) cpSync(repo, copy, { recursive: true })
  const root = isCopy ? copy : repo
  /** `read`: what each reading of a lab file said. */
  const state = { while: read => read(), read: [] }
  const compose = args => {
    const given = flag => args.filter((_, i) => args[i - 1] === flag)
    const [file] = given('-f')
    const env = Object.assign({}, ...given('--env-file').map(valuesOf))
    const parse = words =>
      yaml.load(words.replaceAll(/\$\{(\w+)\}/g, (_, name) => env[name] ?? assert.fail(name)))
    if (file === '-') return options => ok(JSON.stringify(parse(options.input.toString('utf8'))))
    return () => {
      const { web } = parse(readFileSync(file, 'utf8')).services
      const at = path => resolve(dirname(file), path)
      const environment = valuesOf(at(web.env_file))
      const model = { services: { web: { environment, build: { context: at(web.build) } } } }
      state.read.push({ isApp: file.startsWith(root), mark: environment.MARK })
      return ok(JSON.stringify(model))
    }
  }
  const engine = {
    kovoProject: 'kovo',
    compose: async (args, options) => {
      let answer
      state.while(() => (answer = compose(args)(options)))
      return answer
    },
    docker: async args => {
      if (args[0] !== 'run') return ok('[]')
      const [, ...files] = JSON.parse(args.at(-1))
      const script = ['-e', args.at(-2), JSON.stringify([copy, ...files])]
      return ok(execFileSync(process.execPath, script, { encoding: 'utf8' }))
    },
  }
  const args = ['-p', PROJECT, '-f', join(root, SHOWN), '--env-file', join(root, '.env')]
  const bound = { repo, project: PROJECT, args, env: {} }
  const read = () =>
    readLabFile(engine, {
      ...{ home, bound, root, composeFile: SHOWN, onDownload: () => {} },
      namesFor: () => ({}),
    })
  const model = { services: { web: { environment: { MARK: 'app' }, build: null } } }
  model.services.web.build = { context: join(root, 'src') }
  return { top, repo, root, home, state, read, model }
}

/** `folder` is the one beside the app while `read` runs. Then it is back, and a file is saved in it. */
const exchanged = (app, folder) => read => {
  const [at, old] = [join(app.root, folder), join(app.root, 'old')]
  renameSync(at, old)
  symlinkSync(join(app.top, 'beside'), at)
  try {
    read()
  } finally {
    rmSync(at)
    renameSync(old, at)
    writeFileSync(join(at, 'page.js'), '')
    rmSync(join(at, 'page.js'))
  }
}

for (const isCopy of [false, true])
  for (const folder of ['conf', '.kovo'])
    test(`Compose gets what Kovo judged when ${folder} was another folder for a moment${isCopy ? ', where the engine has a copy' : ''}`, async t => {
      const app = lab(t, { isCopy })
      app.state.while = exchanged(app, folder)
      const read = await app.read()
      assert.equal(read.kind, 'read', read.hint)
      assert.deepEqual(JSON.parse(read.normalized.stdout), app.model)
      assert.deepEqual(read.envTexts.map(String), ['CONF=../conf\n'])
      assert.deepEqual(
        app.state.read.map(({ isApp }) => isApp),
        [true, false],
      )
      if (folder === 'conf') assert.equal(app.state.read[0].mark, 'beside', 'it was exchanged')
      assert.equal(readdirSync(join(app.home, 'labs')).length, 1)
      await dropLabModel({}, app.home, PROJECT)
      assert.deepEqual(readdirSync(join(app.home, 'labs')), [], 'the copies go with the start')
    })

test('Compose reads the app itself while nothing happens in its folders', async t => {
  const app = lab(t)
  const read = await app.read()
  assert.deepEqual(JSON.parse(read.normalized.stdout), app.model)
  assert.deepEqual(app.state.read, [{ isApp: true, mark: 'app' }])
  assert.ok(!existsSync(join(app.home, 'labs')))
})

test('a file that is named by its absolute path is read from its copy too, so an exchange changes nothing', async t => {
  const app = lab(t, { text: LAB.replace('${CONF}', 'REPO/conf') })
  assert.equal((await app.read()).kind, 'read')
  app.state.read.length = 0
  app.state.while = exchanged(app, 'conf')
  const read = await app.read()
  assert.equal(read.kind, 'read', read.hint)
  assert.deepEqual(JSON.parse(read.normalized.stdout), app.model)
  assert.deepEqual(app.state.read, [
    { isApp: true, mark: 'beside' },
    { isApp: false, mark: 'app' },
  ])
})

test('an opened file is judged by where it is, not by its name', t => {
  const app = lab(t)
  const at = name => join(app.repo, name)
  symlinkSync('../beside', at('linked'))
  symlinkSync('conf', at('inside'))
  assert.deepEqual(readOpened(app.repo, at('linked/app.env')), { kind: 'elsewhere' })
  assert.equal(String(readOpened(app.repo, at('inside/app.env')).bytes), 'MARK=app\n')
  for (const name of ['conf', 'gone', 'conf/app.env/x'])
    assert.deepEqual(readOpened(app.repo, at(name)), { kind: 'no_file' })
})
