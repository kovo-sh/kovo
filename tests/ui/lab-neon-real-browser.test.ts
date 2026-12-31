/**
 * Kovo's own browser signs in to an app with Neon Auth, in a lab with `"secureAddress": true`. All of it is the real one: the lab's boot,
 * Kovo's server from this checkout in its own image, its Chromium, the `kovo persona` commands, and a small Next.js app with the unchanged
 * `@neon/auth` (`helpers/lab-neon-app.ts`).
 *
 * - `kovo persona add --all-lab-accounts` and `kovo persona test` say `ok` for three accounts of two organizations;
 * - with the session Kovo then holds each sees its own organization, and a member is refused the administrator's page;
 * - after a stop and a start of the lab Kovo goes on with the same sessions;
 * - a sign-out in the browser ends the one session and no other.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It builds the image of `Dockerfile`, which gets
 * packages from npm and Debian and Chromium from Playwright.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { Visit } from '../helpers/held-session-visits.ts'
import { allocatePort } from '../helpers/kovo-server.ts'
import {
  ADA,
  block,
  BOB,
  CLEO,
  cli,
  DB_PASSWORD,
  did,
  docker,
  PROJECT_LABEL,
  ROOT,
  startLab,
  type Serve,
} from '../helpers/lab-neon-app.ts'
import { strangerOwned } from '../helpers/owner-labels.ts'

const { runCli } = await cli('cli.mjs')
const { rpcCall } = await cli('rpc.mjs')

const VISITS = 'tests/helpers/held-session-visits.ts'
const HANDLES = ['ada', 'cleo', 'bob']

/** Kovo's server as `packages/cli/assets/docker-compose.yml` runs it, without a way to an engine: signing in needs none. */
async function kovoServer({ name, folder }: Parameters<Serve>[0]) {
  await did('build', '-q', '-t', name, ROOT)
  // The server's user reads it, whatever the rights are in this checkout.
  mkdirSync(folder)
  const visits = join(folder, 'visits.ts')
  writeFileSync(visits, readFileSync(join(ROOT, VISITS)))
  chmodSync(visits, 0o644)
  const port = await allocatePort()
  const url = `http://127.0.0.1:${port}`
  await did(
    ...['run', '-d', ...strangerOwned, '--init', '--name', name],
    ...['--label', `${PROJECT_LABEL}=${name}`, '--label', 'com.docker.compose.service=kovo'],
    ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--shm-size', '512m'],
    ...['--security-opt', `seccomp=${join(ROOT, 'docker/chromium-seccomp.json')}`],
    ...['--security-opt', 'apparmor=unconfined', '-p', `127.0.0.1:${port}:8000`],
    ...['-e', `KOVO_PORT=${port}`, '-e', 'KOVO_ALLOW_LOCAL_LAB=1', '-e', 'KOVO_TELEMETRY=0'],
    ...['-v', `${name}:/data`, '-v', `${visits}:/app/${VISITS}:ro`, name],
  )
  const answers = () =>
    fetch(`${url}/health`).then(
      ({ ok }) => ok,
      () => false,
    )
  while (!(await answers())) {
    const running = await did('inspect', '--format', '{{.State.Running}}', name)
    assert.equal(running, 'true', (await docker(['logs', name])).stderr)
    await new Promise(done => setTimeout(done, 200))
  }
  return { url, token: await did('exec', name, 'cat', '/data/local-session') }
}

test(
  "Kovo's browser signs three accounts in to an app with Neon Auth, keeps them over a stop of the lab, and a sign-out ends one",
  {
    skip:
      process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
        ? false
        : 'needs a container engine: run with KOVO_REQUIRE_DOCKER_TESTS=1',
  },
  async t => {
    let kovo = { url: '', token: '' }
    const lab = await startLab(t, { secureAddress: true, ...block(DB_PASSWORD) }, async at => {
      kovo = await kovoServer(at)
      const { url, token } = kovo
      return (name, data) => rpcCall({ env: {} }, { url, origin: url, token }, name, data)
    })
    const said: string[] = []
    /** `kovo persona ...`, run in the app's folder. */
    const persona = async (...args: string[]) => {
      let out = ''
      await runCli(['persona', ...args, '--json', '--url', kovo.url, '--dir', lab.home], {
        ...{ env: { KOVO_TOKEN: kovo.token }, homedir: lab.home, cwd: lab.repo },
        stdout: (text: string) => (out += text),
        // How far a longer check is.
        stderr: (text: string) => said.push(text),
      })
      said.push(out)
      const { status, data } = JSON.parse(out)
      assert.equal(status, 'ok', out)
      return data
    }
    const sessions = ({ checks }: any) =>
      checks.map(({ persona: { handle }, check: { session } }: any) => [handle, session])

    const ready = await lab.boot()
    assert.equal(ready.kind, 'ready', JSON.stringify(ready, null, 1))
    assert.match(ready.origin, /^http:\/\/web\.app-[0-9a-f]{8}-[0-9a-f]{8}\.localhost:3000$/)
    assert.deepEqual(ready.warnings, [])
    const visit = async (...leaves: string[]): Promise<Visit[]> => {
      const seen = await did('exec', lab.server, 'node', `/app/${VISITS}`, ready.origin, ...leaves)
      return (JSON.parse(seen) as Visit[]).sort((a, b) => (a.notes < b.notes ? -1 : 1))
    }

    const login = `${ready.origin}/login`
    const { accounts } = await persona('add', '--all-lab-accounts', '--login-url', login)
    assert.deepEqual(
      accounts.map(({ handle, result }: any) => [handle, result]),
      HANDLES.map(handle => [handle, 'added']),
    )
    assert.deepEqual(
      sessions(await persona('test', ...HANDLES)),
      HANDLES.map(handle => [handle, 'signed_in']),
    )
    const itsOwn = [
      { notes: '[ada@org-a.test: note of org-a]', admin: '[administrator]', signedOut: null },
      { notes: '[bob@org-b.test: note of org-b]', admin: '[refused]', signedOut: null },
      { notes: '[cleo@org-a.test: note of org-a]', admin: '[refused]', signedOut: null },
    ]
    assert.deepEqual(await visit(), itsOwn)

    const wasStopped = await lab.stop()
    assert.notEqual(wasStopped?.kind, 'failed', JSON.stringify(wasStopped))
    const again = await lab.restore()
    assert.equal(again.kind, 'ready', JSON.stringify(again, null, 1))
    assert.equal(again.origin, ready.origin)
    assert.deepEqual(
      sessions(await persona('test', ...HANDLES)),
      HANDLES.map(handle => [handle, 'reused']),
    )
    assert.deepEqual(await visit(), itsOwn)

    const [ada, ...others] = itsOwn
    assert.deepEqual(await visit(ADA.email), [{ ...ada, signedOut: '[signed out]' }, ...others])
    const left =
      'select distinct email from neon_auth.session join neon_auth."user" u on "userId" = u.id'
    assert.equal(await lab.sql(`${left} order by email`), `${BOB.email}\n${CLEO.email}`)

    const { stdout, stderr } = await docker(['logs', lab.server])
    said.push(stdout, stderr, JSON.stringify([ready, again]))
    const env = readFileSync(join(lab.repo, '.kovo/.env'), 'utf8')
    const secrets = [...env.matchAll(/[0-9a-f]{64}/g)].map(([value]) => value)
    secrets.push(DB_PASSWORD, ...[ADA, BOB, CLEO].map(({ password }) => password))
    for (const secret of secrets) assert.ok(!said.some(text => text.includes(secret)))
  },
)
