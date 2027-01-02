/**
 * A lab with a `neon` block on a real engine, for the tests that need one: a small Next.js app with the unchanged `@neon/auth` and
 * `pg` at Neon's own address, its seed, and three accounts in two organizations. What stands for Kovo's server is the test's own choice.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { strangerOwned } from './owner-labels.ts'

export const ROOT = resolve(import.meta.dirname, '..', '..')
export const cli = (file: string) =>
  import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', file)).href) as Promise<any>
const { GATE_IMAGE } = await cli('node-image.mjs')
const { labBoot, labDown, labProjectName, LAB_COMPOSE_FILE } = await cli('lab-boot.mjs')
const { labRestore } = await cli('lab-restore.mjs')
const { restLab } = await cli('lab-stop.mjs')

export const PROJECT_LABEL = 'com.docker.compose.project'
/** The one address of the app, for every client. */
export const neonAddress = (password: string) =>
  `postgresql://app:${password}@ep-kovo-lab.us-east-1.aws.neon.tech/app?sslmode=require`
const BASE_URL = 'https://ep-kovo-lab.neonauth.us-east-1.aws.neon.tech/neondb/auth'
export const DB_PASSWORD = 'lab-db-password'
export const account = (name: string, tenant: string, privilege: string) => ({
  ...{ email: `${name}@${tenant}.test`, password: `password-of-${name}` },
  persona: { tenant, privilege },
})
export const ADA = account('ada', 'org-a', 'admin')
export const CLEO = account('cleo', 'org-a', 'member')
export const BOB = account('bob', 'org-b', 'member')
/** `.kovo/lab.json` with the three accounts, and `password` as the one of the database. */
export const block = (password: string) => ({
  neon: {
    database: `postgres://app:${password}@db:5432/app`,
    auth: { organizations: true, accounts: [ADA, CLEO, BOB] },
  },
})

/** The app as Neon's guide has it: the library's route, and pages that ask it who is there and Postgres for the rest. */
const APP: Record<string, string> = {
  'lib/auth.js': `import { createNeonAuth } from '@neon/auth/next/server'
export const auth = createNeonAuth({
  baseUrl: process.env.NEON_AUTH_BASE_URL,
  cookies: { secret: process.env.NEON_AUTH_COOKIE_SECRET },
})
`,
  'lib/member.js': `import pg from 'pg'
import { auth } from './auth.js'
export const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL })
export async function member() {
  const { data } = await auth.getSession()
  if (!data?.user) return null
  const membership = 'select "organizationId" as organization, role from neon_auth.member where "userId" = $1'
  const { rows } = await pool.query(membership, [data.user.id])
  return { email: data.user.email, ...rows[0] }
}
`,
  'app/api/auth/[...path]/route.js': `import { auth } from '../../../../lib/auth.js'
export const { GET, POST } = auth.handler()
`,
  'app/layout.js': `export default ({ children }) => <html lang="en"><body>{children}</body></html>
`,
  'lib/client.js': `'use client'
import { createAuthClient } from '@neon/auth/next'
export const authClient = createAuthClient()
`,
  'app/login/page.js': `'use client'
import { useState } from 'react'
import { authClient } from '../../lib/client.js'
export default function Login() {
  const [said, say] = useState('')
  const signIn = async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.currentTarget))
    const { error } = await authClient.signIn.email({ email, password })
    if (error) say(error.message)
    else location.assign('/notes')
  }
  return (
    <form method="post" onSubmit={signIn}>
      <label>Email <input name="email" type="email" autoComplete="username" /></label>
      <label>Password <input name="password" type="password" autoComplete="current-password" /></label>
      <button>Sign in</button>
      <p role="alert">{said}</p>
    </form>
  )
}
`,
  'app/code/page.js': `'use client'
import { useState } from 'react'
import { authClient } from '../../lib/client.js'
export default function Code() {
  const [email, setEmail] = useState('')
  const [said, say] = useState('')
  const send = async event => {
    event.preventDefault()
    const to = new FormData(event.currentTarget).get('email')
    const { error } = await authClient.emailOtp.sendVerificationOtp({ email: to, type: 'sign-in' })
    if (error) say(error.message)
    else setEmail(to)
  }
  const signIn = async event => {
    event.preventDefault()
    const { error } = await authClient.signIn.emailOtp({ email, otp: new FormData(event.currentTarget).get('code') })
    if (error) say(error.message)
    else location.assign('/notes')
  }
  return (
    <form key={email} method="post" onSubmit={email === '' ? send : signIn}>
      {email === ''
        ? <label>Email <input name="email" type="email" autoComplete="username" /></label>
        : <label>Code <input name="code" autoComplete="one-time-code" /></label>}
      <button>Go on</button>
      <p role="alert">{said}</p>
    </form>
  )
}
`,
  'app/notes/sign-out.js': `'use client'
import { useEffect, useState } from 'react'
import { authClient } from '../../lib/client.js'
export default function SignOut() {
  const [ready, setReady] = useState(false)
  useEffect(() => setReady(true), [])
  const signOut = () => authClient.signOut().then(() => location.assign('/notes'))
  return <button disabled={!ready} onClick={signOut}>Sign out</button>
}
`,
  'app/page.js': `export default () => <p>welcome</p>
`,
  'app/notes/page.js': `import { member, pool } from '../../lib/member.js'
import SignOut from './sign-out.js'
export const dynamic = 'force-dynamic'
export default async function Notes() {
  const who = await member()
  if (who === null) return <p>[signed out]</p>
  const { rows } = await pool.query('select text from notes where organization = $1', [who.organization])
  return <><p>{'[' + who.email + ': ' + rows.map(row => row.text).join(', ') + ']'}</p><SignOut /></>
}
`,
  'app/admin/page.js': `import { member } from '../../lib/member.js'
export const dynamic = 'force-dynamic'
export default async function Admin() {
  const who = await member()
  return <p>{who?.role === 'admin' ? '[administrator]' : '[refused]'}</p>
}
`,
  'seed.mjs': `import pg from 'pg'
const client = new pg.Client(process.env.DATABASE_URL)
await client.connect()
await client.query('create table if not exists notes (organization uuid primary key references neon_auth.organization(id), text text)')
const note = "insert into notes select id, 'note of ' || slug from neon_auth.organization where slug = $1 on conflict do nothing"
for (const slug of ['org-a', 'org-b']) await client.query(note, [slug])
await client.end()
`,
}

type Res = { code: number; stdout: string; stderr: string }
const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
export async function docker(args: string[], { input }: { input?: Buffer } = {}): Promise<Res> {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.on('error', () => {}).end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
export const did = async (...args: string[]) => {
  const res = await docker(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

type Rpc = (name: string, data: unknown) => Promise<unknown>
/** Starts the container that the lab takes for Kovo's server, from an image, with a volume, both of that name. `folder` is free to use. */
export type Serve = (at: { name: string; folder: string }) => Promise<Rpc>

/** A container that only stands there, and the answers a boot needs from the server. */
export const standIn: Serve = async ({ name, folder }) => {
  const ext = `for (const port of [8080, 8081, 2525]) process.getBuiltinModule("node:net").createServer(s => s.destroy()).listen(port)`
  mkdirSync(folder)
  const lines = [
    `FROM ${GATE_IMAGE}`,
    `RUN mkdir -p /app/scripts && echo '${ext}' > /app/scripts/lab-ext.ts`,
  ]
  writeFileSync(join(folder, 'Dockerfile'), lines.join('\n'))
  await did('build', '-q', '-t', name, folder)
  await did(
    ...['run', '-d', ...strangerOwned, '--init', '--name', name],
    ...['--label', `${PROJECT_LABEL}=${name}`, '--label', 'com.docker.compose.service=kovo'],
    ...['-e', 'KOVO_ALLOW_LOCAL_LAB=1', '-v', `${name}:/data`, name, 'sleep', '1800'],
  )
  const answers: Record<string, unknown> = {
    createProject: { id: '00000000-0000-4000-8000-0000000000ef' },
    workspaceData: { projects: [] },
  }
  return async asked => answers[asked] ?? { hosts: [] }
}

export async function startLab(t: TestContext, manifest: object, serve: Serve) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-neon-lab-'))
  const repo = join(base, `app-${randomBytes(4).toString('hex')}`)
  const home = join(base, 'home')
  const project: string = labProjectName(repo)
  const [server, app] = [`${project}-server`, `${project}-app`]
  t.after(async () => {
    const mine = async (...list: string[]) =>
      (await docker([...list, '--filter', `label=${PROJECT_LABEL}=${project}`])).stdout
        .split(/\s+/)
        .filter(Boolean)
    await docker(['rm', '-f', '-v', server, ...(await mine('ps', '-aq'))])
    for (const kind of ['volume', 'network'])
      for (const name of await mine(kind, 'ls', '-q')) await docker([kind, 'rm', name])
    await docker(['volume', 'rm', server])
    await docker(['rmi', '-f', server, app])
    rmSync(base, { recursive: true, force: true })
  })

  // `pg` is found above the app's own packages.
  const image = join(base, 'image')
  mkdirSync(image)
  cpSync(join(ROOT, 'packages/cli/assets/lab-neon-install'), join(image, 'above'), {
    recursive: true,
  })
  cpSync(join(ROOT, 'tests/fixtures/lab-neon-client'), join(image, 'app'), { recursive: true })
  for (const [path, text] of Object.entries(APP)) {
    mkdirSync(join(image, 'app', path, '..'), { recursive: true })
    writeFileSync(join(image, 'app', path), text)
  }
  const install = 'npm ci --ignore-scripts --no-audit --no-fund'
  const dockerfile = [
    `FROM ${GATE_IMAGE}`,
    'ENV NEXT_TELEMETRY_DISABLED=1',
    'RUN mkdir /srv/app && chown -R node:node /srv',
    'USER node',
    'COPY --chown=node:node above/package*.json /srv/',
    'COPY --chown=node:node app/package*.json /srv/app/',
    `RUN cd /srv && ${install} && cd app && ${install}`,
    'WORKDIR /srv/app',
    'COPY --chown=node:node app/ ./',
    // The library wants a secret of 32 characters at the build too; this one is used for nothing.
    `RUN NEON_AUTH_COOKIE_SECRET=${'b'.repeat(32)} node_modules/.bin/next build`,
  ]
  writeFileSync(join(image, 'Dockerfile'), dockerfile.join('\n'))
  await did('build', '-q', '-t', app, image)
  const rpc = await serve({ name: server, folder: join(base, 'server') })

  mkdirSync(join(repo, '.kovo'), { recursive: true })
  const environment = { DATABASE_URL: neonAddress(DB_PASSWORD) }
  const services = {
    db: {
      image: 'postgres:16-alpine',
      environment: { POSTGRES_USER: 'app', POSTGRES_PASSWORD: DB_PASSWORD, POSTGRES_DB: 'app' },
      volumes: ['data:/var/lib/postgresql/data'],
      // By the socket, where Postgres answers while it still sets itself up, as many lab files have it.
      // It waits by itself: on a busy computer the first start takes longer than three tries, one second apart.
      healthcheck: {
        test: ['CMD-SHELL', 'until pg_isready -U app; do sleep 1; done'],
        interval: '1s',
      },
    },
    seed: { image: app, init: true, command: ['node', 'seed.mjs'], environment },
    web: {
      ...{ image: app, init: true, command: ['node_modules/.bin/next', 'start', '-p', '3000'] },
      environment: {
        ...environment,
        NEON_AUTH_BASE_URL: BASE_URL,
        NEON_AUTH_COOKIE_SECRET: '${KOVO_NEON_COOKIE_SECRET}',
      },
      ...{ expose: ['3000'], ports: ['127.0.0.1::3000'] },
      depends_on: { seed: { condition: 'service_completed_successfully' } },
    },
  }
  writeFileSync(join(repo, LAB_COMPOSE_FILE), JSON.stringify({ services, volumes: { data: {} } }))
  const write = (manifest: object) =>
    writeFileSync(join(repo, '.kovo/lab.json'), JSON.stringify(manifest))
  write(manifest)

  const sleep = (ms: number) => new Promise(done => setTimeout(done, ms))
  const compose = (args: string[], options = {}) => docker(['compose', ...args], options)
  const engine = {
    ...{ kovoProject: server, docker, compose },
    sandbox: { homedir: base, env: {}, sleep, now: Date.now },
  }
  const stages: string[] = []
  const input = {
    ...{ repo, home, engine, fetch, knownProjectId: null, learnBuildHosts: false, force: false },
    ...{ sameApp: null, labSource: async () => ({ kind: 'host', path: repo }) },
    rpc,
    onProgress: ({ label }: { label: string }) => stages.push(label),
  }
  const clock = { now: Date.now, sleep, platform: process.platform }
  const runner = async () => ({ code: 1, stdout: '', stderr: 'no git here' })
  const boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner, env: {} },
      { ...input, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000, env: {} },
    )
  const container = (service: string) => `${project}-${service}-1`
  const sql = (query: string) =>
    did('exec', container('db'), 'psql', '-U', 'app', '-d', 'app', '-tAc', query)
  return {
    ...{ repo, home, project, server, stages, write, boot, container, sql },
    restore: () => labRestore({ ...clock, runner }, input),
    stop: () => restLab(clock, engine, home, project, { stopped: 'by the test' }),
    down: () => labDown(engine, home, project, 'remove'),
  }
}
