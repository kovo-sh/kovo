/**
 * One lab file for every folder: Kovo gives Compose the lab's own addresses as variables (`packages/cli/src/lab-own-names.mjs`), so a
 * copy of the app in another folder boots with its own, and an address of another folder's lab stops the boot. The real boot, restore
 * and check of a running lab run on an engine that is not there; its small Compose fills in variables as the real one does (the process
 * wins over the env files, `${X:?}` is an error) and follows `include` and `extends`. `lab-file-fits-every-folder-docker.test.ts` has
 * the real one.
 */
import assert from 'node:assert/strict'
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import yaml from 'js-yaml'
import { parseDotenv } from '../packages/cli/src/dotenv-read.mjs'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { hostVariable, labAlias } from '../packages/cli/src/lab-engine.mjs'
import { IDP_PROBE_SCRIPT } from '../packages/cli/src/lab-idp.mjs'
import { foreignAddresses, isOtherLabs } from '../packages/cli/src/lab-own-names.mjs'
import { planLab } from '../packages/cli/src/lab-plan.mjs'
import { labLive, labRestore } from '../packages/cli/src/lab-restore.mjs'
import { signInObservationFix } from '../packages/cli/src/persona-sign-in-observed.mjs'
import { otherFolderNote } from '../src/server/boundary/auth/sign-in-proof.ts'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const KOVO_ID = 'kovo0000f17f'
const ok = (stdout = '', stderr = '') => ({ code: 0, stdout, stderr })
const each = (value, change) =>
  Array.isArray(value)
    ? value.map(one => each(one, change))
    : value !== null && typeof value === 'object'
      ? Object.fromEntries(Object.entries(value).map(([key, one]) => [key, each(one, change)]))
      : typeof value === 'string'
        ? change(value)
        : value

/** What `docker compose config` prints. */
function composeConfig(args, { input, env = {} } = {}) {
  const given = flag => args.filter((_, i) => args[i - 1] === flag)
  const unset = new Set()
  const fill = known => text =>
    text.replace(/\$(?:\$|\{(\w+)(:\?[^}]*)?\})/g, (whole, name, needed) => {
      if (whole === '$$') return '$'
      if (known[name]) return known[name]
      if (needed) throw new Error(`required variable ${name} is missing a value`)
      unset.add(name)
      return ''
    })
  const known = { ...env }
  for (const file of given('--env-file'))
    for (const { name, value } of parseDotenv(readFileSync(file, 'utf8')))
      if (env[name] === undefined) known[name] = fill(known)(value)
  const load = (text, folder) => {
    const file = each(yaml.load(text), fill(known))
    const services = {}
    for (const path of file.include ?? [])
      Object.assign(services, read(resolve(folder, path)).services)
    for (const [name, { extends: from, ...own }] of Object.entries(file.services ?? {})) {
      const base = from === undefined ? {} : read(resolve(folder, from.file)).services[from.service]
      const service = { networks: { default: null }, ...base, ...own }
      service.environment = { ...base.environment, ...own.environment }
      if (own.build) service.build = { ...own.build, context: resolve(folder, own.build.context) }
      services[name] = service
    }
    return { ...file, include: undefined, services }
  }
  const read = path => load(readFileSync(path, 'utf8'), dirname(path))
  try {
    // The lab file, or what Kovo asks about one. What Kovo adds to a lab comes second, and is not looked at.
    const [file] = given('-f')
    const lab = file === '-' ? load(input.toString('utf8'), '/') : read(file)
    const project = given('-p')[0]
    const model = { networks: { default: { name: `${project}_default` } }, ...lab }
    const warnings = [...unset].map(
      name =>
        `time="now" level=warning msg="The \\"${name}\\" variable is not set. Defaulting to a blank string."\n`,
    )
    return ok(JSON.stringify(model), warnings.join(''))
  } catch (error) {
    return { code: 1, stdout: '', stderr: `${error.message}\n` }
  }
}

/** A computer with Mia's app in `mia/shop`, and what Compose was asked there. */
function computer(t, files) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-every-folder-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const home = join(top, 'home')
  const clock = { now: () => 0, sleep: async () => {}, platform: 'linux' }
  const calls = []
  /** The app in `folder`: its lab, and what the first service's settings are when it starts. */
  const app = folder => {
    const repo = join(top, folder)
    const project = labProjectName(repo)
    const at = service => labAlias(project, service)
    const lab = { up: null }
    const inner = withEgressFakes({
      kovoProject: 'kovo',
      compose: async (args, options) => {
        if (args.includes('config')) return composeConfig(args, options)
        if (args.includes('up')) {
          const { code, stdout, stderr } = composeConfig(args, options)
          assert.equal(code, 0, stderr)
          lab.up = JSON.parse(stdout).services
        }
        const row = Service => JSON.stringify({ Service, State: 'running', Health: '' })
        return ok(
          args.includes('ps')
            ? Object.keys(lab.up ?? {})
                .map(row)
                .join('\n')
            : '',
        )
      },
      docker: async (args, options) => {
        const cmd = args.join(' ')
        // The check of the lab's sign-in provider, which `cli-lab-emulate-bogus-credential-probe.test.ts` has.
        if (args.at(-1) === IDP_PROBE_SCRIPT) {
          const { checks } = JSON.parse(options.input.toString('utf8'))
          const to = { app_error: 'http://web:3000/?error=x', sign_in_page: '/kovo/sign-in' }
          return ok(
            JSON.stringify(checks.map(c => c.expects ?? (c.leadsTo ? [302, to[c.leadsTo]] : 400))),
          )
        }
        // The check of Kovo's WorkOS service, which `lab-workos-check.test.mjs` has.
        if (cmd.startsWith('ps') && cmd.includes('service=kovo-workos')) return ok('workos\n')
        if (args[0] === 'exec' && args[2] === 'workos')
          return ok(
            '{"kind":"asked","checks":[{"tried":"a made-up key","result":"refused","answered":true}]}',
          )
        if (cmd.startsWith('ps -q --filter'))
          return ok(cmd.includes('kovo-lab-') ? '' : `${KOVO_ID}\n`)
        if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
        if (cmd.includes('.NetworkSettings.Networks')) return ok('{"kovo_default":{}}\n')
        if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
        if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
        return ok()
      },
    })
    const compose = (args, options) => {
      if (args.includes(project))
        calls.push({ args, env: options?.env ?? {}, input: options?.input })
      return inner.compose(args, options)
    }
    const both = {
      ...{ repo, home, engine: { ...inner, compose }, onProgress: () => {}, sameApp: null },
      labSource: async () => ({ kind: 'host', path: repo }),
    }
    const answers = {
      createProject: { id: '00000000-0000-4000-8000-00000000f17f' },
      registerLabVendorRoutes: { hosts: [] },
      workspaceData: { projects: [] },
    }
    return {
      ...{ repo, project, at, lab, answers },
      write: (rel, text) => {
        mkdirSync(dirname(join(repo, rel)), { recursive: true })
        writeFileSync(join(repo, rel), text)
      },
      boot: (entry = {}) =>
        labBoot(
          { cwd: repo, ...clock, runner: async () => ok() },
          {
            ...{ ...both, composeFile: LAB_COMPOSE_FILE, service: null, port: null, ...entry },
            ...{ knownProjectId: null, learnBuildHosts: false, force: false },
            rpc: async method => answers[method] ?? {},
            enableLocalLab: async () => assert.fail('consent already given'),
          },
        ),
      restore: () => labRestore(clock, { ...both, rpc: noProjects }),
      live: () => labLive(clock, both.engine, home, repo, async () => true, 0),
    }
  }
  const mia = app('mia/shop')
  for (const [rel, text] of Object.entries({ '.kovo/lab.json': '{}', ...files }))
    mia.write(rel, text)
  return {
    ...{ calls, mia },
    copyTo: folder => (cpSync(mia.repo, join(top, folder), { recursive: true }), app(folder)),
  }
}
const isReady = result => assert.equal(result.kind, 'ready', JSON.stringify(result))
const lab = (web, rest = '') =>
  `services:\n  web:\n    image: a\n    expose: ['3000']\n    environment:\n${web
    .map(line => `      ${line}\n`)
    .join('')}${rest}`

/** Every place a variable can be: the lab file, a build argument, an env file, an included file and one that is extended. */
const EVERYWHERE = {
  [LAB_COMPOSE_FILE]: `include: [more.yml]
services:
  web:
    extends: { file: base.yml, service: base }
    build: { context: .., args: { NEXT_PUBLIC_API: 'http://\${KOVO_HOST_MY_API_TEST:?}:4000' } }
    expose: ['3000']
    environment:
      APP_URL: \${KOVO_APP_URL:?}
      FROM_ENV: \${API}
`,
  '.kovo/more.yml':
    "services: { my.api.test: { image: a, environment: { APP: '${KOVO_APP_URL}' } } }\n",
  '.kovo/base.yml':
    "services: { base: { image: a, environment: { SELF: '${KOVO_HOST_WEB:?}' } } }\n",
  '.env': 'API=http://${KOVO_HOST_MY_API_TEST}:4000\n',
  Dockerfile: 'FROM scratch\n',
}

test('the same files boot in two folders, each with its own addresses, and every call of Compose gets them', async t => {
  const { calls, mia, copyTo } = computer(t, EVERYWHERE)
  const tom = copyTo('tom/shop')
  assert.notEqual(tom.project, mia.project)
  for (const { boot, restore, live, at, lab: started, repo, project } of [mia, tom]) {
    calls.length = 0
    const app = `http://${at('web')}:3000`
    const api = `http://${at('my.api.test')}:4000`
    for (const start of [boot, restore]) {
      const result = await start()
      isReady(result)
      assert.equal(result.origin, app)
      assert.deepEqual(result.warnings, [])
      const { web, 'my.api.test': other } = started.up
      assert.deepEqual(web.environment, { SELF: at('web'), APP_URL: app, FROM_ENV: api })
      assert.deepEqual([web.build.args.NEXT_PUBLIC_API, other.environment.APP], [api, app])
    }
    assert.equal(planLab(repo, 'web', 3000).origin, app)
    const before = calls.length
    await live()
    assert.ok(calls.length > before, 'the check of a running lab reads the lab file')
    // `-f`: Compose reads something of the lab.
    const reads = calls.filter(({ args }) => args.includes('-f'))
    assert.ok(reads.length > 10, `${reads.length} calls`)
    // The first ones read files for the names of others, before the port of the app is known.
    const without = reads.filter(
      ({ env }) =>
        env.KOVO_HOST_WEB !== at('web') ||
        env.KOVO_HOST_MY_API_TEST !== at('my.api.test') ||
        ![app, 'http://kovo-app-url.invalid'].includes(env.KOVO_APP_URL),
    )
    const early = reads.findIndex(({ env }) => env.KOVO_APP_URL === app)
    assert.ok(
      reads.slice(early).every(({ env }) => env.KOVO_APP_URL === app),
      project,
    )
    assert.ok(without.every(({ args }) => args.includes('--project-directory')))
    assert.ok(!readdirSync(join(repo, '.kovo')).includes('.env'), 'nothing is written there')
  }
})

test('with `secureAddress` plan, boot, restore and check name the address that browsers take for a secure one', async t => {
  const { calls, mia, copyTo } = computer(t, {
    ...EVERYWHERE,
    '.kovo/lab.json': '{"secureAddress":true}',
  })
  const tom = copyTo('tom/shop')
  for (const { boot, restore, live, at, lab: started, repo, project, write } of [mia, tom]) {
    const slug = project.slice('kovo-lab-'.length)
    const app = `http://web.${slug}.localhost:3000`
    const api = `http://my-api-test.${slug}.localhost:4000`
    assert.equal(planLab(repo, 'web', 3000).origin, app)
    assert.equal(planLab(repo, 'web', 3000).supabase.url, `http://supabase.${slug}.localhost:8000`)
    // The setting is off again before the restart: only the next boot goes by it.
    for (const [start, setting] of [
      [boot, '{"secureAddress":true}'],
      [restore, '{}'],
    ]) {
      write('.kovo/lab.json', setting)
      calls.length = 0
      const result = await start()
      isReady(result)
      assert.equal(result.origin, app)
      const { web, 'my.api.test': other } = started.up
      assert.equal(web.environment.APP_URL, app)
      assert.equal(web.environment.SELF, `web.${slug}.localhost`)
      assert.deepEqual([web.build.args.NEXT_PUBLIC_API, other.environment.APP], [api, app])
      const up = calls.find(({ args }) => args.includes('up') && args.includes('--wait'))
      const { services } = yaml.load(
        up.input.toString('utf8').replaceAll(/!(?:reset|override)/g, ''),
      )
      for (const [service, name] of [
        ['web', 'web'],
        ['my.api.test', 'my-api-test'],
      ])
        assert.deepEqual(services[service].networks.default.aliases, [
          at(service),
          `${name}.${slug}.localhost`,
        ])
    }
    calls.length = 0
    await live()
    assert.ok(calls.length > 0)
    for (const { args, env } of calls.filter(call => call.args.includes('-f')))
      assert.equal(env.KOVO_APP_URL, app, args.join(' '))
  }
})

test('WorkOS leads back to the address the app is opened at, with `secureAddress` to the secure one alone', async t => {
  const ada = { email: 'ada@app-a.test', password: 'lab-ada', persona: { tenant: 'org-a' } }
  const workos = { redirectUris: ['/callback'], signOutUris: ['/'], accounts: [ada] }
  const { calls, mia } = computer(t, EVERYWHERE)
  const plain = `http://${mia.at('web')}:3000`
  const secure = `http://web.${mia.project.slice('kovo-lab-'.length)}.localhost:3000`
  // The setting is off again before the restart: only the next boot goes by it.
  for (const [start, setting, app] of [
    [mia.boot, {}, plain],
    [mia.boot, { secureAddress: true }, secure],
    [mia.restore, {}, secure],
  ]) {
    mia.write('.kovo/lab.json', JSON.stringify({ ...setting, workos }))
    calls.length = 0
    const result = await start()
    isReady(result)
    assert.equal(result.origin, app)
    const up = calls.find(({ args }) => args.includes('up') && args.includes('--wait'))
    const { configs } = yaml.load(up.input.toString('utf8').replaceAll(/!(?:reset|override)/g, ''))
    const { redirectUris, signOutUris } = JSON.parse(
      configs['kovo-workos-workos-settings.json'].content.replaceAll('$$', '$'),
    )
    assert.deepEqual([redirectUris, signOutUris], [[`${app}/callback`], [`${app}/`, app]])
  }
})

test("a sign-in address with a service's variable has the name of each folder, and an unknown one starts nothing", async t => {
  const pages = 'http://${KOVO_HOST_PAGES}:5173'
  const accounts = [{ email: 'ada@app-a.test', password: 'lab-ada' }]
  const client = {
    ...{ name: 'web', redirectUris: ['/callback', `${pages}/callback`], webOrigins: [pages] },
    ...{ logoutUris: [`${pages}/bye`], loginUri: `${pages}/login` },
  }
  const google = { redirectUris: [`${pages}/google`] }
  const signIn = { google, auth0: { domain: 'app-a.eu.auth0.com', clients: [client] }, accounts }
  const workos = { redirectUris: [`${pages}/workos`], accounts }
  const { calls, mia, copyTo } = computer(t, {
    [LAB_COMPOSE_FILE]: lab(['URL: x'], "  pages: { image: a, expose: ['5173'] }\n"),
    '.kovo/lab.json': JSON.stringify({ signIn, workos }),
  })
  const web = { service: 'web', port: 3000 }
  const apps = [mia, copyTo('tom/shop')]
  assert.notEqual(apps[0].at('pages'), apps[1].at('pages'))
  for (const app of apps) {
    calls.length = 0
    isReady(await app.boot(web))
    const up = calls.find(({ args }) => args.includes('up') && args.includes('--wait'))
    const text = up.input.toString('utf8')
    const at = `http://${app.at('pages')}:5173`
    for (const path of ['/callback', '/bye', '/login', '/google', '/workos'])
      assert.ok(text.includes(`${at}${path}`), `${app.project} ${path}`)
    assert.ok(!text.includes('KOVO_HOST_PAGES'))
  }

  mia.lab.up = null
  const typo = { ...client, loginUri: 'http://${KOVO_HOST_PAGE}:5173/login' }
  const wrong = { ...signIn, auth0: { ...signIn.auth0, clients: [typo] } }
  mia.write('.kovo/lab.json', JSON.stringify({ signIn: wrong }))
  const refused = await mia.boot(web)
  assert.deepEqual([refused.kind, refused.stage, mia.lab.up], ['failed', 'validate', null])
  assert.match(
    refused.hint,
    /signIn\.auth0\.clients\[0\]\.loginUri has \$\{KOVO_HOST_PAGE\}, .*It has \$\{KOVO_HOST_PAGES\}, \$\{KOVO_HOST_WEB\}/,
  )
})

test('an address from while `secureAddress` was on starts nothing, and neither does a setting that is no yes or no', async t => {
  const { mia, copyTo } = computer(t, { [LAB_COMPOSE_FILE]: lab(['URL: x']) })
  const secure = project => `http://web.${project.slice('kovo-lab-'.length)}.localhost:3000`
  mia.write(LAB_COMPOSE_FILE, lab([`URL: ${secure(mia.project)}`]))
  const before = await mia.boot()
  assert.equal(before.stage, 'validate')
  assert.match(
    before.hint,
    /They are those this lab had while `secureAddress` was on in \.kovo\/lab\.json\./,
  )
  assert.match(before.hint, /write `\$\{KOVO_APP_URL\}` in its place/)
  mia.write('.kovo/lab.json', '{"secureAddress":true}')
  // The project it had without the setting stays as it is.
  const old = { id: 'old', environment: 'local-lab', seeds: [`http://${mia.at('web')}:3000`] }
  mia.answers.workspaceData = { projects: [old], openRuns: [] }
  const switched = await mia.boot()
  isReady(switched)
  assert.equal(switched.projectId, mia.answers.createProject.id)
  assert.deepEqual(
    switched.warnings.map(({ code }) => code),
    ['lab_project_changed'],
  )
  // This lab file lists no accounts.
  assert.match(switched.warnings[0].message, /\.kovo\/lab\.json lists none\.$/)
  // The copy in another folder has other addresses.
  const other = await copyTo('tom/shop').boot()
  assert.match(
    other.hint,
    /They are those of the lab in another folder: every folder has its own\./,
  )
  mia.lab.up = null
  mia.write('.kovo/lab.json', '{"secureAddress":"yes"}')
  const wrong = await mia.boot()
  assert.deepEqual([wrong.stage, wrong.fixBy, mia.lab.up], ['validate', 'compose_file', null])
  assert.match(wrong.hint, /needs `secureAddress` to be true or false/)
  assert.throws(() => planLab(mia.repo, 'web', 3000), /needs `secureAddress` to be true or false/)
})

test('`--plan` without a service and a port keeps those of the last boot, and one flag alone is no whole choice', t => {
  const { mia } = computer(t, EVERYWHERE)
  const planned = planLab(mia.repo, undefined, null, { service: 'web', port: 3000 })
  assert.deepEqual(planned, planLab(mia.repo, 'web', 3000))
  const flags = [
    ['web', null],
    [undefined, 4000],
  ]
  for (const [service, port] of flags)
    assert.throws(
      () => planLab(mia.repo, service, port, { service: 'web', port: 3000 }),
      /--plan needs/,
    )
  assert.equal(planLab(mia.repo, 'api', 4000, { service: 'web', port: 3000 }).service, 'api')
  for (const saved of [null, {}, { service: 'web', port: '3000' }])
    assert.throws(() => planLab(mia.repo, undefined, null, saved), /--plan needs/)
})

test('no call of Compose on a lab is made without the names of the lab', () => {
  const src = resolve(import.meta.dirname, '../packages/cli/src')
  const found = readdirSync(src)
    .filter(file => file.endsWith('.mjs') && file !== 'lab-repo-config.mjs')
    .flatMap(file =>
      [...readFileSync(join(src, file), 'utf8').matchAll(/(?<![\w`])labCompose\((.*)/g)].map(
        ([, args]) => [file, args],
      ),
    )
  assert.deepEqual(
    Object.entries(Object.groupBy(found, ([file]) => file)).map(([file, all]) => [
      file,
      all.length,
    ]),
    [
      ['lab-address.mjs', 1],
      ['lab-app-mounts.mjs', 1],
      ['lab-file-reads.mjs', 3],
      ['lab-restore.mjs', 1],
      ['lab-standing.mjs', 1],
    ],
  )
  // The held model gets what the reading of the lab file ended with.
  for (const [file, args] of found)
    assert.match(args, file === 'lab-app-mounts.mjs' ? /\.\.\.bound\.env/ : /recordedLab|named\(\)/)
})

test('an address of another folder starts nothing, and is named with the variable to write', async t => {
  const { mia, copyTo } = computer(t, { '.env': '' })
  const app = `http://${mia.at('web')}:3000`
  mia.write(
    LAB_COMPOSE_FILE,
    lab(
      [
        `APP_URL: ${app}/`,
        `ORIGINS: http://localhost:3000,${app}`,
        `DB: postgres://u:pass-word@${mia.at('my.api.test')}:5432/x`,
        `SUPABASE: http://${mia.at('supabase')}:8000`,
        'MAIL: ${MAIL}',
        'ASSET: https://cdn.example.com/x-0123abcd-web/a.js',
        'OUTSIDE: https://x-0123abcd-web.example.com',
      ],
      `    build: { context: .., args: { HOST: ${mia.at('web')} } }\n  my.api.test: { image: a }\n`,
    ),
  )
  mia.write('.env', `MAIL=${app}/mail\n`)
  isReady(await mia.boot())
  const tom = copyTo('tom/shop')
  const result = await tom.boot()
  assert.deepEqual(
    [result.kind, result.stage, result.fixBy],
    ['failed', 'validate', 'compose_file'],
  )
  assert.equal(tom.lab.up, null)
  const at = (setting, where, has, write) =>
    `services.web.${setting} (${where}) has \`${has}\`: write \`${write}\` in its place`
  const file = '.kovo/lab.compose.yml line'
  assert.deepEqual(result.services[0].logTail, [
    at('environment.APP_URL', `${file} 6`, app, '${KOVO_APP_URL}'),
    at('environment.ORIGINS', `${file} 6`, app, '${KOVO_APP_URL}'),
    at(
      'environment.DB',
      `${file} 8`,
      `${mia.at('my.api.test')}:5432`,
      '${KOVO_HOST_MY_API_TEST}:5432',
    ),
    at(
      'environment.SUPABASE',
      `${file} 9`,
      `http://${mia.at('supabase')}:8000`,
      '${KOVO_SUPABASE_URL}',
    ),
    at('environment.MAIL', `${file} 6`, app, '${KOVO_APP_URL}'),
    at('build.args.HOST', `${file} 6`, mia.at('web'), '${KOVO_HOST_WEB}'),
  ])
  assert.doesNotMatch(JSON.stringify(result), /pass-word/)
  // What it says to write is all it takes.
  tom.write(
    LAB_COMPOSE_FILE,
    lab(['APP_URL: ${KOVO_APP_URL}/', 'ORIGINS: http://localhost:3000,${KOVO_APP_URL}']),
  )
  isReady(await tom.boot())
  assert.equal(
    tom.lab.up.web.environment.ORIGINS,
    `http://localhost:3000,http://${tom.at('web')}:3000`,
  )
  // A restart reads the file again.
  tom.write(LAB_COMPOSE_FILE, lab([`APP_URL: ${app}`]))
  tom.lab.up = null
  const restored = await tom.restore()
  assert.deepEqual([restored.kind, restored.stage, tom.lab.up], ['failed', 'validate', null])
  assert.match(restored.hint, /write `\$\{KOVO_APP_URL\}` in its place/)
})

test('a name that is hashed for its length is known as the lab it is of', () => {
  assert.equal(hostVariable('my.api'), 'KOVO_HOST_MY_API')
  const project = `kovo-lab-${'a'.repeat(40)}-0123abcd`
  const service = 'a-service-with-a-long-name'
  const host = labAlias(project, service)
  assert.equal(host.length, 63)
  const model = { services: { [service]: { environment: { URL: `http://${host}` } } } }
  const lab = { repo: '/r', composeFile: 'x.yml', read: { opened: new Map(), names: {} } }
  assert.deepEqual(foreignAddresses(model, { ...lab, naming: { project, form: 'plain' } }), [])
  const [found] = foreignAddresses(model, {
    ...lab,
    naming: { project: 'kovo-lab-b-0123abcd', form: 'plain' },
  })
  assert.equal(found.write, `http://\${${hostVariable(service)}}`)
})

test('such a long name is also what the variable has', async t => {
  const folder = `mia/${'b'.repeat(40)}`
  const service = 'a-service-with-a-long-name'
  const { copyTo } = computer(t, {
    [LAB_COMPOSE_FILE]: lab(
      [`URL: '\${${hostVariable(service)}}'`],
      `  ${service}: { image: a }\n`,
    ),
  })
  const app = copyTo(folder)
  isReady(await app.boot())
  assert.equal(app.lab.up.web.environment.URL, app.at(service))
})

test('the address of the app is asked for when several ports could be it, only where the lab file uses it', async t => {
  const two = web => lab([web], "  admin: { image: a, expose: ['4000'] }\n")
  const { mia } = computer(t, { [LAB_COMPOSE_FILE]: two("URL: '${KOVO_APP_URL:?}'") })
  const asked = await mia.boot()
  assert.equal(asked.kind, 'needs_human')
  assert.match(asked.reason, /uses \$\{KOVO_APP_URL\}.*Say which service and port Kovo should test/)
  assert.deepEqual(asked.candidates, [
    { service: 'admin', port: 4000 },
    { service: 'web', port: 3000 },
  ])
  assert.equal(mia.lab.up, null)
  isReady(await mia.boot({ service: 'web', port: 3000 }))
  assert.equal(mia.lab.up.web.environment.URL, `http://${mia.at('web')}:3000`)
  isReady(await mia.boot())

  const { mia: other } = computer(t, { [LAB_COMPOSE_FILE]: two('URL: x # not ${KOVO_APP_URL}') })
  assert.doesNotMatch((await other.boot()).reason ?? '', /KOVO_APP_URL/)
})

test('a variable of no service, or of two, is refused in words', async t => {
  const { mia } = computer(t, { [LAB_COMPOSE_FILE]: lab(["URL: 'http://${KOVO_HOST_APPI:?}'"]) })
  const typo = await mia.boot()
  assert.equal(typo.stage, 'validate')
  assert.match(
    typo.hint,
    /uses \$\{KOVO_HOST_APPI\}.* no service of that name.*\$\{KOVO_HOST_WEB\}/,
  )
  const both = '  my.api.test: { image: a }\n  my-api-test: { image: a }\n'
  mia.write(LAB_COMPOSE_FILE, lab(["URL: 'http://${KOVO_HOST_MY_API_TEST}'"], both))
  assert.match(
    (await mia.boot()).hint,
    /my\.api\.test and my-api-test would both be \$\{KOVO_HOST_MY_API_TEST\}/,
  )
  mia.write(LAB_COMPOSE_FILE, lab(['URL: x'], both))
  isReady(await mia.boot())
})

test("the user's own value of such a variable is not used, which a boot and a restore say once", async t => {
  const { mia } = computer(t, {
    [LAB_COMPOSE_FILE]: lab(["URL: '${KOVO_APP_URL}'"]),
    '.env': 'KOVO_APP_URL=http://mine\n',
    '.kovo/.env': 'KOVO_APP_URL=\nOTHER=1\n',
  })
  const result = await mia.boot()
  isReady(result)
  assert.equal(mia.lab.up.web.environment.URL, `http://${mia.at('web')}:3000`)
  const said = result.warnings.filter(({ code }) => code === 'kovo_variable_not_used')
  assert.equal(said.length, 1)
  assert.match(said[0].message, /KOVO_APP_URL in \.env, KOVO_APP_URL in \.kovo\/\.env/)
  const restored = await mia.restore()
  isReady(restored)
  assert.deepEqual(
    restored.warnings.filter(({ code }) => code === 'kovo_variable_not_used'),
    said,
  )
})

test("a sign-in that leads to another folder's lab blames the lab file, and any other second address the persona", () => {
  const project = 'kovo-lab-shop-89abcdef'
  const page = 'http://shop-89abcdef-web:3000/login'
  const lab = { project, firebase: false, refusedToApp: { kind: 'read', hosts: [] } }
  const fixOf = (kind, url) =>
    signInObservationFix({ cause: { kind, refused: { url } } }, ['ada'], 'p', null, undefined, lab)
  const others = 'http://shop-0123abcd-web:3000/api/sign-in'
  for (const kind of ['origin_not_allowed', 'redirect_not_allowed']) {
    const [fix, ...more] = fixOf(kind, others)
    assert.deepEqual([fix.command, more], ['kovo lab boot --json', []])
    assert.match(
      fix.text,
      /do not remove the persona.*http:\/\/shop-0123abcd-web:3000.*KOVO_APP_URL/,
    )
    for (const url of ['http://shop-89abcdef-api:4000/in', 'https://id.example.test/in'])
      assert.match(JSON.stringify(fixOf(kind, url)), /remove the persona|Remove the persona/)
  }
  assert.match(otherFolderNote(page, others), /the cause is the lab file, not the account/)
  for (const url of ['http://shop-89abcdef-api:4000/in', 'https://id.example.test/in', null])
    assert.equal(otherFolderNote(page, url), '')
  assert.equal(otherFolderNote('https://shop.example.com/login', others), '')
  assert.ok(!isOtherLabs(project, 'x-0123abcd-web.example.com'))
  assert.ok(isOtherLabs(project, 'web.shop-0123abcd.localhost'))
  assert.ok(!isOtherLabs(project, 'web.shop-89abcdef.localhost'))
})
