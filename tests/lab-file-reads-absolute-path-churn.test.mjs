/**
 * A lab file may name an env file, an `include` or an `extends` by its absolute path in the app. Another file that comes or goes in a
 * folder on the way, as an editor or a dev server makes them, does not stop the lab: Compose then reads copies of what Kovo judged, in
 * which the copies name each other. Where a copy cannot stand in for such a path, Kovo refuses the lab as before.
 * Compose is a small one here, which follows the three settings. `lab-sees-only-the-app-docker.test.ts` has the real one.
 */
import assert from 'node:assert/strict'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import yaml from 'js-yaml'
import { readLabFile } from '../packages/cli/src/lab-file-reads.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const SHOWN = '.kovo/lab.compose.yml'
const PROJECT = 'kovo-lab-app-a'

const put = (path, text) => {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

const valuesOf = file =>
  Object.fromEntries(
    readFileSync(file, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(line => line.split('=')),
  )

/** `docker compose config` for `env_file`, `include`, `extends`, build contexts and variables. `read`: every file it opened. */
function composeConfig(args, input, read) {
  const given = flag => args.filter((_, i) => args[i - 1] === flag)
  const env = Object.assign({}, ...given('--env-file').map(valuesOf))
  const parse = text =>
    yaml.load(text.replaceAll(/\$\{(\w+)\}/g, (_, name) => env[name] ?? assert.fail(name)))
  const [file] = given('-f')
  if (file === '-') return parse(input.toString('utf8'))
  const model = path => {
    read.push(path)
    const { include = [], services = {} } = parse(readFileSync(path, 'utf8'))
    const at = name => resolve(dirname(path), name)
    const own = Object.entries(services).map(([name, { env_file: from, build, ...service }]) => {
      const base = service.extends && model(at(service.extends.file))[service.extends.service]
      if (from !== undefined) read.push(at(from))
      const environment = {
        ...base?.environment,
        ...service.environment,
        ...(from && valuesOf(at(from))),
      }
      const context = build === undefined ? {} : { build: { context: at(build) } }
      return [name, { ...base, ...context, environment }]
    })
    return Object.assign({}, ...include.map(name => model(at(name))), Object.fromEntries(own))
  }
  return { services: model(file) }
}

/** The app in a folder with this name, and the Kovo home. `REPO` in a file is the app's folder. */
function lab(t, files, home = 'home') {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lab-churn-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const repo = join(top, 'app-a')
  const all = { '.env': 'CONF=REPO/conf\n', 'conf/app.env': 'MARK=app\nDATA=REPO/data\n', ...files }
  for (const [name, text] of Object.entries(all))
    put(join(repo, name), text.replaceAll('REPO', repo))
  const state = { whileComposeReads: () => {}, read: [] }
  const engine = {
    kovoProject: 'kovo',
    compose: async (args, { input }) => {
      const model = composeConfig(args, input, state.read)
      state.whileComposeReads()
      return ok(JSON.stringify(model))
    },
    docker: async () => ok('[]'),
  }
  const args = ['-p', PROJECT, '-f', join(repo, SHOWN), '--env-file', join(repo, '.env')]
  const bound = { repo, project: PROJECT, args, env: {} }
  const lab = { home: join(top, home), bound, root: repo, composeFile: SHOWN, onDownload: () => {} }
  return { top, repo, state, read: () => readLabFile(engine, lab) }
}

/** Another file comes and goes in `folder` each time Compose reads. */
const churns = (app, folder) => () => {
  const other = join(app.repo, folder, 'page.js')
  writeFileSync(other, '')
  rmSync(other)
}

const PART = 'services: { web: { env_file: REPO/conf/app.env, build: REPO/src } }\n'
const NAMED = {
  'an env file': { [SHOWN]: PART },
  'an env file, through a variable of .env': {
    [SHOWN]: PART.replace('REPO/conf', '${CONF}'),
  },
  'an included file': { [SHOWN]: 'include: [REPO/conf/part.yml]\n', 'conf/part.yml': PART },
  'the file of an extended service': {
    [SHOWN]: 'services: { web: { extends: { file: REPO/conf/part.yml, service: web } } }\n',
    'conf/part.yml': PART,
  },
}

for (const [what, files] of Object.entries(NAMED))
  test(`${what} by an absolute path: a file that comes and goes beside it does not stop the lab`, async t => {
    const app = lab(t, files)
    const calm = await app.read()
    assert.equal(calm.kind, 'read', calm.hint)
    app.state.read.length = 0
    app.state.whileComposeReads = churns(app, 'conf')
    const read = await app.read()
    assert.equal(read.kind, 'read', read.hint)
    // The same lab as in a calm folder: its values and its paths are those of the app, not of the copies.
    assert.deepEqual(
      JSON.parse(read.normalized.stdout),
      JSON.parse(calm.normalized.stdout),
    )
    const { web } = JSON.parse(read.normalized.stdout).services
    assert.deepEqual(web.environment, { MARK: 'app', DATA: join(app.repo, 'data') })
    assert.equal(web.build.context, join(app.repo, 'src'))
    assert.deepEqual(read.envTexts, calm.envTexts)
    const last = app.state.read.slice(app.state.read.length / 2)
    assert.deepEqual(
      last.filter(path => path.startsWith(app.repo)),
      [],
      'what counts came from the copies alone',
    )
  })

test('the app folder is put back wherever it stands in a value', async t => {
  const paths = 'PATHS: "REPO/a/:REPO/b", URL: "file://REPO/x y", OTHER: "REPO-b/c"'
  const text = `services: { web: { env_file: REPO/conf/app.env, environment: { ${paths} } } }\n`
  const app = lab(t, { [SHOWN]: text })
  app.state.whileComposeReads = churns(app, 'conf')
  const read = await app.read()
  assert.equal(read.kind, 'read', read.hint)
  const { PATHS, URL, OTHER } = JSON.parse(read.normalized.stdout).services.web.environment
  assert.deepEqual(
    [PATHS, URL, OTHER],
    [`${app.repo}/a/:${app.repo}/b`, `file://${app.repo}/x y`, `${app.repo}-b/c`],
  )
})

/** The lab is refused, as one that changed. */
async function isRefused(app) {
  assert.equal((await app.read()).kind, 'read', 'nothing is wrong with it in a calm folder')
  app.state.whileComposeReads = churns(app, 'conf')
  const read = await app.read()
  assert.deepEqual([read.kind, read.fixBy], ['refused', 'kovo'])
  assert.match(read.hint, /lab\.compose\.yml changed while Kovo read it/)
}

test('a path that Kovo cannot find in the text has no copy: the lab is refused', async t => {
  const app = lab(t, {})
  // The same path for YAML, in other characters.
  const escaped = `"\\x2F${join(app.repo, 'conf/app.env').slice(1)}"`
  put(join(app.repo, SHOWN), `services: { web: { env_file: ${escaped} } }\n`)
  await isRefused(app)
})

test('a Kovo home whose path could mean something else in YAML has no copy: the lab is refused', async t => {
  await isRefused(lab(t, { [SHOWN]: PART }, 'my #1 home'))
})

test('the named file itself changes meanwhile: the lab is refused', async t => {
  const app = lab(t, { [SHOWN]: PART })
  let round = 0
  app.state.whileComposeReads = () => {
    const file = join(app.repo, 'conf/app.env')
    writeFileSync(`${file}.new`, `MARK=${++round}\n`)
    renameSync(`${file}.new`, file)
  }
  const read = await app.read()
  assert.equal(read.kind, 'refused')
  assert.match(read.hint, /conf\/app\.env changed while Kovo read it/)
})
