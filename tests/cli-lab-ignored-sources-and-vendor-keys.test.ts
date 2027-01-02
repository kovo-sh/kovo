/**
 * `kovo lab boot` repo hygiene (hermetic, real `git` on temp repos, fake engine): a `.kovo/` mount or build source
 * holding a git-ignored file is refused (Kovo copies only what git would commit) unless a negation un-ignores it, and a
 * committable env file holding a live-vendor-shaped key becomes one of the envelope's `warnings`, naming file:line and the
 * variable, never the value.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ROOT = resolve(import.meta.dirname, '..')
const PKG_SRC = join(ROOT, 'packages', 'cli', 'src')
const lab: any = await import(pathToFileURL(join(PKG_SRC, 'lab-boot.mjs')).href)
const config: any = await import(pathToFileURL(join(PKG_SRC, 'lab-repo-config.mjs')).href)
const jobs: any = await import(pathToFileURL(join(PKG_SRC, 'setup-jobs.mjs')).href)

const PROJECT_ID = '00000000-0000-4000-8000-000000000003'
const KOVO_ID = 'kovo0000c0ffee'

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })

/** Real git, isolated from the user's global and system config (no global excludes file). */
const git = async (args: string[]): Promise<Res> => {
  const env = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }
  const res = spawnSync('git', args, { env, encoding: 'utf8' })
  return { code: res.status ?? 1, stdout: res.stdout, stderr: res.stderr }
}

async function gitRepo(t: test.TestContext, files: Record<string, string>) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-hygiene-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'app-a')
  const all = {
    '.kovo/lab.compose.yml': 'services:\n  web:\n    build: ..\n',
    '.kovo/.gitignore': '.env\nruns/\n',
    ...files,
  }
  for (const [rel, body] of Object.entries(all)) {
    mkdirSync(join(repo, ...rel.split('/').slice(0, -1)), { recursive: true })
    writeFileSync(join(repo, ...rel.split('/')), body)
  }
  assert.equal((await git(['-C', repo, 'init', '-q'])).code, 0)
  assert.equal((await git(['-C', repo, 'add', '-A'])).code, 0)
  return { repo, home: join(user, '.kovo-home'), project: lab.labProjectName(repo) }
}

function model(repo: string, project: string, web: Record<string, unknown> = {}) {
  return {
    name: project,
    services: {
      web: { build: { context: repo }, expose: ['3000'], networks: { default: null }, ...web },
    },
    networks: { default: { name: `${project}_default` } },
  }
}

function fakeEngine(m: unknown) {
  return {
    kovoProject: 'kovo',
    compose: async (args: string[]) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (rest[0] === 'config') return ok(JSON.stringify(m))
      if (rest[0] === 'build' || rest[0] === 'up') return ok()
      if (rest[0] === 'ps')
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async (args: string[]) => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{"kovo_default":{}}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      if (['network', 'cp', 'exec', 'volume'].includes(args[0])) return ok()
      if (cmd.startsWith('ps -aq --filter label=com.docker.compose.project=')) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
}

function boot(f: { repo: string; home: string }, m: unknown) {
  return lab.labBoot(
    {
      cwd: f.repo,
      now: () => 0,
      sleep: async () => {},
      runner: async (_cmd: string, args: string[]) => git(args),
    },
    {
      repo: f.repo,
      labSource: async () => ({ kind: 'host', path: f.repo }),
      composeFile: lab.LAB_COMPOSE_FILE,
      service: null,
      port: null,
      engine: withEgressFakes(fakeEngine(m)),
      rpc: async (name: string) =>
        name === 'createProject'
          ? { id: PROJECT_ID }
          : name === 'registerLabVendorRoutes'
            ? { hosts: [] }
            : name === 'workspaceData'
              ? { projects: [] }
              : assert.fail(name),
      home: f.home,
      enableLocalLab: async () => assert.fail('consent already given'),
      onProgress: () => {},
      knownProjectId: null,
    },
  )
}

const certFiles = (gitignore: string) => ({
  '.gitignore': gitignore,
  '.kovo/certs/dev.pem': 'lab-only cert\n',
})
const certMount = (repo: string) => ({
  volumes: [{ type: 'bind', source: join(repo, '.kovo', 'certs'), target: '/certs' }],
})

test('lab boot refuses a .kovo bind-mount source holding a file git ignores, naming the file and the negation fix', async t => {
  const f = await gitRepo(t, certFiles('node_modules\n*.pem\n'))
  const result = await boot(f, model(f.repo, f.project, certMount(f.repo)))
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'validate')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(
    result.hint,
    /\.kovo\/certs\/dev\.pem is ignored by git, and \.kovo\/lab\.compose\.yml reads \.kovo\/certs/,
  )
  assert.match(result.hint, /`!\.kovo\/\*\*`/)
  assert.match(result.hint, /git check-ignore -v \.kovo\/certs\/dev\.pem/)
})

test('lab boot refuses an ignored Dockerfile under .kovo/ used by a build at the repo root', async t => {
  const f = await gitRepo(t, {
    '.gitignore': 'Dockerfile.*\n',
    '.kovo/Dockerfile.lab': 'FROM scratch\n',
  })
  const build = { build: { context: f.repo, dockerfile: '.kovo/Dockerfile.lab' } }
  const result = await boot(f, model(f.repo, f.project, build))
  assert.equal(result.kind, 'failed')
  assert.match(result.hint, /^\.kovo\/Dockerfile\.lab is ignored by git/)
})

test('a .gitignore negation un-ignores the .kovo source and the lab boots; Kovo-owned .kovo/.env stays ignored', async t => {
  const f = await gitRepo(t, {
    ...certFiles('*.pem\n!.kovo/**\n'),
    '.kovo/.env': 'LAB_TOKEN=lab-only-value\n',
  })
  const whole = { volumes: [{ type: 'bind', source: join(f.repo, '.kovo'), target: '/lab' }] }
  const result = await boot(f, model(f.repo, f.project, whole))
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(result.warnings, [])
})

test('labModelSources lists repo-relative bind, build, Dockerfile, additional-context and secret files only', () => {
  const root = '/engine/app-a'
  const m = {
    services: {
      web: {
        volumes: [
          { type: 'bind', source: '/engine/app-a/.kovo/certs' },
          { type: 'volume', source: 'db-data' },
          { type: 'bind', source: '/etc/outside' },
        ],
        build: {
          context: root,
          dockerfile: '.kovo/Dockerfile',
          additional_contexts: { seed: '/engine/app-a/.kovo/seed' },
        },
      },
    },
    secrets: { tls: { file: '/engine/app-a/.kovo/tls.key' } },
  }
  assert.deepEqual(config.labModelSources(m, root), [
    '.kovo/Dockerfile',
    '.kovo/certs',
    '.kovo/seed',
    '.kovo/tls.key',
  ])
})

test('a committed live-vendor-shaped key becomes a warning with file:line and the variable, never the value', async t => {
  const clerk = (host: string) => `pk_${'test'}_${Buffer.from(`${host}$`).toString('base64')}`
  const stripeLive = `sk_${'live'}_${'A1b2C3d4'.repeat(4)}`
  const githubToken = `ghp_${'Z9y8X7w6'.repeat(5)}`
  const realClerk = clerk('clerk.app-a.example.com')
  const env = [
    '# app-a env',
    `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=${realClerk}`,
    `LAB_CLERK_KEY=${clerk('clerk.test')}`,
    'STRIPE_SECRET_KEY="sk_live_your_key_here"',
    `export STRIPE_LIVE="${stripeLive}"`,
  ].join('\n')
  const f = await gitRepo(t, {
    '.env': `${env}\n`,
    'apps/api/.env.production': `GITHUB_TOKEN=${githubToken}\n`,
    'src/keys.txt': `${stripeLive}\n`,
    // The override is a test key: a live one there stops the boot (`lab-clerk-persona-live-secret-key.test.mjs`).
    '.kovo/.env': `STRIPE_SECRET_KEY=${stripeLive.replace('live', 'test')}\n`,
  })
  const result = await boot(f, model(f.repo, f.project))
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  const where = result.warnings.map((w: any) => [w.code, w.file, w.line, w.variable])
  assert.deepEqual(where, [
    ['committed_vendor_key', '.env', 2, 'NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY'],
    ['committed_vendor_key', '.env', 5, 'STRIPE_LIVE'],
    ['committed_vendor_key', 'apps/api/.env.production', 1, 'GITHUB_TOKEN'],
  ])
  assert.match(
    result.warnings[0].message,
    /^\.env:2 sets NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY .*live Clerk/,
  )
  assert.match(
    result.warnings[0].message,
    /Override NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY under \.kovo\/ with a fake/,
  )

  const data = jobs.labData({ ...result, hostPorts: { kind: 'ports', ports: [] } })
  assert.ok(!('warnings' in data), 'the envelope has a place for them')
  const wire = JSON.stringify([data, result.warnings])
  for (const value of [realClerk, stripeLive, githubToken])
    assert.ok(!wire.includes(value), 'no key value in the envelope')
})
