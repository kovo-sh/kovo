/**
 * A lab start builds the app again only when the build would read something else: files in `.kovo/` that the build does
 * not use (Kovo's own `lab.json`, `.env` and runs, the lab's test data) never reach the build folder, while a Dockerfile,
 * a script or a build folder kept in `.kovo/` works as before. Boots run on a fake engine that reads what BuildKit reads:
 * the Dockerfile, the ignore file beside it (else the one in the build folder) and the files that are left. No Docker.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative } from 'node:path'
import test from 'node:test'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/** Every file below `dir`, relative. */
const filesOf = (dir, at = '') =>
  readdirSync(join(dir, at), { withFileTypes: true }).flatMap(entry => {
    const rel = at === '' ? entry.name : `${at}/${entry.name}`
    return entry.isDirectory() ? filesOf(dir, rel) : [rel]
  })

/** One line of an ignore file as Docker reads it: `*` and `?` stay in a folder, a folder stands for all that is in it. */
function ignoreRule(line) {
  const negated = line.startsWith('!')
  const glob = line.replace(/^!/, '').replace(/^\/|\/$/g, '')
  const source = glob
    .split(/(\*\*\/?|\*|\?)/)
    .map(part => {
      if (part.startsWith('**')) return '.*'
      if (part === '*') return '[^/]*'
      if (part === '?') return '[^/]'
      return part.replace(/[.+^${}()|[\]\\]/g, '\\$&')
    })
    .join('')
  return { negated, matches: new RegExp(`^${source}(?:/|$)`) }
}

/** The files a build of `context` with this Dockerfile can read, in the order of the last rule that matches winning. */
function buildFolder(context, dockerfile) {
  const own = `${dockerfile}.dockerignore`
  const file = existsSync(own) ? own : join(context, '.dockerignore')
  const rules = (existsSync(file) ? readFileSync(file, 'utf8') : '')
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(line => line !== '' && !line.startsWith('#'))
    .map(ignoreRule)
  return filesOf(context)
    .filter(rel => rules.findLast(rule => rule.matches.test(rel))?.negated ?? true)
    .sort()
}

/**
 * A lab in a temp folder. `services(repo)` is the normalized lab file, with paths below `repo` as the engine sees it.
 * `boot()` returns per built service the files its build could read (`files`) and what its cache depends on (`key`).
 */
function appLab(t, files, services) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-build-folder-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  const home = join(root, 'home')
  const write = (rel, text) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  write(LAB_COMPOSE_FILE, 'services:\n  web:\n    build: ..\n')
  for (const [rel, text] of Object.entries(files)) write(rel, text)
  const project = labProjectName(repo)
  const boot = async ({ engineRepo = repo, reached = [] } = {}) => {
    const onHost = path => join(repo, relative(engineRepo, path))
    const networks = { default: { name: `${project}_default` } }
    const lab = Object.entries(services(engineRepo)).map(([name, s]) => [
      name,
      { networks: { default: null }, ...s },
    ])
    const model = { name: project, services: Object.fromEntries(lab), networks }
    model.services.web.expose = ['3000']
    const builds = {}
    const read = (name, input) => {
      // Compose merges the override on stdin into the lab file; `!reset` drops what the lab file has.
      const override = JSON.parse(String(input).replaceAll('!reset []', 'null'))
      const { context, ...build } = {
        ...model.services[name].build,
        ...override.services[name].build,
      }
      const dockerfile = build.dockerfile ?? 'Dockerfile'
      const file = isAbsolute(dockerfile) ? dockerfile : join(onHost(context), dockerfile)
      const text = build.dockerfile_inline ?? readFileSync(file, 'utf8')
      const seen = buildFolder(onHost(context), build.dockerfile_inline ? 'none' : file)
      const hash = createHash('sha256').update(text)
      for (const rel of seen)
        hash.update(`\0${rel}\0`).update(readFileSync(join(onHost(context), rel)))
      builds[name] = { files: seen, key: hash.digest('hex'), dockerfile: basename(dockerfile) }
    }
    const engine = {
      kovoProject: 'kovo',
      compose: async (args, options) => {
        if (args.includes('config')) return ok(JSON.stringify(model))
        if (args.includes('build')) read(args.at(-1), options.input)
        const state = { Service: 'web', State: 'running', Health: '' }
        return ok(args.includes('ps') ? JSON.stringify(state) : '')
      },
      docker: async args => {
        const cmd = args.join(' ')
        if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
        if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
        if (cmd.includes('.NetworkSettings.Networks')) return ok('{"kovo_default":{}}')
        if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
        if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
        return ok()
      },
    }
    const answers = {
      workspaceData: { projects: [] },
      createProject: { id: '00000000-0000-4000-8000-0000000000b1' },
      registerLabVendorRoutes: { hosts: [] },
    }
    const buildLog = reached
      .map(host => JSON.stringify({ kovoEgress: 'reached', phase: 'build', host, via: 'proxy' }))
      .join('\n')
    const ctx = {
      cwd: repo,
      now: () => 0,
      sleep: async () => {},
      // What the build reads goes to the distro; this one reads it here.
      runner: async cmd => (cmd === 'wsl' ? ok() : assert.fail('a plain folder never runs git')),
    }
    const result = await labBoot(ctx, {
      ...{ repo, home, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
      labSource: async () => ({ kind: engineRepo === repo ? 'host' : 'distro', path: engineRepo }),
      engine: withEgressFakes(engine, { calls: [], buildLog: `${buildLog}\n` }),
      rpc: async name => answers[name] ?? assert.fail(name),
      enableLocalLab: async () => assert.fail('consent given'),
      onProgress: () => {},
      knownProjectId: null,
      learnBuildHosts: false,
      fetch: async () => assert.fail('no network'),
    })
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    return builds
  }
  return { repo, home, write, boot }
}

const WHOLE = 'FROM scratch\nCOPY . .\n'
const APP = { Dockerfile: WHOLE, 'package.json': '{}', 'src/main.js': 'app 1' }
const SEEDED = { ...APP, '.kovo/seed.sql': 'insert 1;', '.kovo/.env': 'API_KEY=not-for-an-image\n' }
/** The usual lab: the app built from the whole folder, and test data mounted into its database. */
const seeded = repo => ({
  web: { build: { context: repo } },
  db: {
    image: 'postgres:16',
    volumes: [
      {
        type: 'bind',
        source: `${repo}/.kovo/seed.sql`,
        target: '/docker-entrypoint-initdb.d/seed.sql',
      },
    ],
  },
})

test('Kovo writing lab.json and the user changing test data cause no rebuild; a changed app file does', async t => {
  const app = appLab(t, SEEDED, seeded)
  const first = await app.boot({ reached: ['files.example'] })
  assert.deepEqual(first.web.files, ['Dockerfile', 'package.json', 'src/main.js'])
  const manifest = JSON.parse(readFileSync(join(app.repo, '.kovo/lab.json'), 'utf8'))
  assert.deepEqual(manifest, { buildHosts: ['files.example'] }, 'Kovo wrote after the build')

  assert.equal((await app.boot()).web.key, first.web.key, 'an unchanged app')
  app.write('.kovo/seed.sql', 'insert 2;')
  app.write('.kovo/.env', 'API_KEY=another\n')
  app.write('.kovo/notes.md', 'what to test')
  app.write('.kovo/runs/run-1/report.md', 'findings')
  assert.equal((await app.boot()).web.key, first.web.key, 'only the lab changed')

  app.write('src/main.js', 'app 2')
  assert.notEqual((await app.boot()).web.key, first.web.key, 'the app changed')
})

test('a copy of the app at another path, as on Windows, is built the same way', async t => {
  const app = appLab(t, SEEDED, seeded)
  const engineRepo = '/var/lib/kovo/apps/app-a-0123abcd'
  const first = await app.boot({ engineRepo })
  assert.deepEqual(first.web.files, ['Dockerfile', 'package.json', 'src/main.js'])
  app.write('.kovo/seed.sql', 'insert 2;')
  assert.equal((await app.boot({ engineRepo })).web.key, first.web.key)
})

test('a Dockerfile, a script and a build folder kept in .kovo/ still build, and a change there rebuilds', async t => {
  const files = {
    ...{
      ...SEEDED,
      '.kovo/Dockerfile': `# Lives in .kovo/ with the lab\n${WHOLE}RUN sh .kovo/build.sh\n`,
    },
    '.kovo/build.sh': '. "$(dirname "$0")/lib/common.sh"\n',
    '.kovo/lib/common.sh': 'echo common 1\n',
    '.kovo/mailer/Dockerfile': WHOLE,
    '.kovo/mailer/server.js': 'mail 1',
  }
  const app = appLab(t, files, repo => ({
    ...seeded(repo),
    web: { build: { context: repo, dockerfile: '.kovo/Dockerfile' } },
    mailer: { build: { context: `${repo}/.kovo/mailer` } },
  }))
  let before = await app.boot()
  const inLab = before.web.files.filter(rel => rel.startsWith('.kovo/'))
  assert.deepEqual(inLab, ['.kovo/build.sh', '.kovo/lib/common.sh'], 'what the build uses, no more')
  assert.deepEqual(before.mailer.files, ['Dockerfile', 'server.js'])
  app.write('.kovo/seed.sql', 'insert 2;')
  assert.deepEqual(await app.boot(), before)

  const changes = [
    ['web', '.kovo/build.sh', '. "$(dirname "$0")/lib/common.sh"\necho 2\n'],
    ['web', '.kovo/lib/common.sh', 'echo common 2\n'],
    ['web', '.kovo/Dockerfile', `${WHOLE}RUN sh .kovo/build.sh --again\n`],
    ['mailer', '.kovo/mailer/server.js', 'mail 2'],
  ]
  for (const [service, rel, text] of changes) {
    app.write(rel, text)
    const now = await app.boot()
    assert.notEqual(now[service].key, before[service].key, rel)
    before = now
  }
})

test('a Dockerfile that takes the whole .kovo/ folder gets it, without the files of Kovo itself', async t => {
  const copies = 'FROM scratch\nCOPY .kovo /lab\n'
  const app = appLab(t, { ...SEEDED, Dockerfile: copies, '.kovo/lab.json': '{}' }, seeded)
  const { web } = await app.boot()
  assert.deepEqual(
    web.files.filter(rel => rel.startsWith('.kovo/')),
    ['.kovo/seed.sql'],
  )
})

test('a file the lab runs from the image stays in it; the same file mounted at that path does not', async t => {
  const files = {
    ...{ ...SEEDED, 'package.json': '{"scripts":{"fill":"node .kovo/fill.mjs"}}' },
    '.kovo/fill.mjs': 'fill 1',
    '.kovo/seed.sh': 'seed 1',
  }
  const command = ['sh', '-c', 'cd /app\nsh .kovo/seed.sh\nnpm run fill']
  const lab = volumes => repo => ({
    ...seeded(repo),
    seed: { build: { context: repo }, command, volumes: volumes(repo) },
  })
  const inLab = ({ files: seen }) => seen.filter(rel => rel.startsWith('.kovo/'))
  const inImage = await appLab(
    t,
    files,
    lab(() => []),
  ).boot()
  assert.deepEqual(inLab(inImage.seed), ['.kovo/fill.mjs', '.kovo/seed.sh'])
  assert.deepEqual(inImage.seed, inImage.web, 'one build folder, so both services share its layers')

  const mount = repo => [
    { type: 'bind', source: `${repo}/.kovo/seed.sh`, target: '/app/.kovo/seed.sh' },
  ]
  const mounted = await appLab(t, files, lab(mount)).boot()
  assert.deepEqual(inLab(mounted.seed), ['.kovo/fill.mjs'])
  const elsewhere = repo => [{ type: 'bind', source: `${repo}/.kovo/seed.sh`, target: '/seed.sh' }]
  const other = await appLab(t, files, lab(elsewhere)).boot()
  assert.deepEqual(inLab(other.seed), ['.kovo/fill.mjs', '.kovo/seed.sh'])
})

test("the app's own ignore file counts in both places Docker reads one, and the repo gets no new file", async t => {
  const files = {
    ...{ ...SEEDED, 'README.md': 'Test data: .kovo/seed.sql', '.gitignore': '.kovo/seed.sql' },
    ...{ 'local.db': 'x', 'src/huge.bin': 'x', '.kovo/build.sh': 'echo 1' },
    // The last rule wins in Docker: this one asks for `.kovo/` back.
    '.dockerignore': '# mine\n*.db\n!.kovo/**',
    'web.Dockerfile': `${WHOLE}RUN sh .kovo/build.sh\n`,
    'web.Dockerfile.dockerignore': 'src/*.bin\n.kovo/build.sh\n',
  }
  const app = appLab(t, files, repo => ({
    web: { build: { context: repo } },
    api: { build: { context: repo, dockerfile: 'web.Dockerfile' } },
    job: { build: { context: repo, dockerfile_inline: WHOLE } },
  }))
  const { web, api, job } = await app.boot()
  const own = ['web.Dockerfile', 'web.Dockerfile.dockerignore']
  // `.kovo/build.sh`: another Dockerfile of the app names it, and Kovo cannot know that this build never runs that one.
  const rest = ['src/huge.bin', 'src/main.js', ...own]
  assert.deepEqual(web.files, [
    '.dockerignore',
    '.gitignore',
    '.kovo/build.sh',
    'Dockerfile',
    'README.md',
    'package.json',
    ...rest,
  ])
  assert.deepEqual(job.files, web.files, 'a Dockerfile written in the lab file')
  assert.deepEqual(api.files, [
    '.dockerignore',
    '.gitignore',
    'Dockerfile',
    'README.md',
    'local.db',
    'package.json',
    'src/main.js',
    ...own,
  ])
  assert.equal(api.dockerfile, 'web.Dockerfile', 'build logs keep the name')

  const outside = filesOf(app.repo).filter(rel => !rel.startsWith('.kovo/'))
  assert.deepEqual(
    outside.sort(),
    Object.keys(files)
      .filter(rel => !rel.startsWith('.kovo/'))
      .sort(),
  )
  assert.equal(readFileSync(join(app.repo, '.dockerignore'), 'utf8'), files['.dockerignore'])
  assert.deepEqual(
    filesOf(app.repo).filter(rel => /^\.kovo\/.*ignore$/.test(rel)),
    ['.kovo/.gitignore'],
  )
  assert.ok(
    !existsSync(join(app.home, 'lab-images', labProjectName(app.repo))),
    'gone after the build',
  )
})
