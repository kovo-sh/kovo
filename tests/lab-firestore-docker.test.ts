/**
 * A lab with `firebase.firestore` on a real engine: the real boot, Google's emulator behind Kovo's server, and an app with the unchanged
 * `firebase` library. One lab goes through all of it, in this order:
 *
 * - unchanged servers with `firebase-admin` 13 and 14 and with Python's `google-cloud-firestore` read, query, count, change its data and
 *   listen to it;
 * - an unchanged Next.js app builds a page with Ada's note on the server, and is refused Bob's;
 * - the 239 plain questions, the 25 of an app's server (gRPC, self-made tokens, transactions that hold a document) and those of group V
 *   get the real service's answers, words included, over the lab's own names, gate and certificates;
 * - the 239 plain ones get the same from where Kovo's server is, over the address that the boot registered for the project;
 * - the 47 questions a page asks through its two channels do too, but for the messages that may differ, and so do 29 of them in gRPC
 *   streams, as the browser library sends them in Node;
 * - the app's server signs Ada in, reads her note and is refused Bob's; another service reaches Kovo's server and not the emulator;
 * - in Chromium a page of `firebase/firestore`, of today and of version 8, signs Ada in, shows her note, hears of a change by somebody
 *   else, changes it, which a server with `firebase-admin` hears, and is refused Bob's; 50 pages that listen at once cost both containers what the test then says;
 * - a server that does not read what it listens to is waited for, and hears the rest later;
 * - the lab stops and starts twice: documents of every kind are the same, and the rules are in force;
 * - an ordinary container of the lab sends what no request may do to the others, without a token, and is refused at once;
 * - the server's process is killed: it comes back by itself, with its data and its rules;
 * - the emulator alone is killed, twice, then the server's container: a restart brings both back, with the last save, or with all of it.
 *   A crash is told, and saves that were cut off are told and removed;
 * - a damaged save starts the lab empty, is named and stays;
 * - a rules file with a mistake fails the boot with the line and the column;
 * - control: an emulator that listens on every address fails the boot; `kovo lab down` leaves only the download, which all labs share.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine or no browser. It downloads two pinned images,
 * Google's emulator (140 MB, kept in a volume), a Python image and eight pinned packages of npm and PyPI. A container stands in for
 * Kovo's server.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { connectHttp2, fetchTo, FIRESTORE } from './helpers/firestore-lab.ts'
import { framed, openCall } from './helpers/firestore-questions/grpc.ts'
import { createCalls } from './helpers/firestore-questions/lab.ts'
import { LIBRARIES, startPages, type LibraryFiles } from './helpers/firestore-pages.ts'
import {
  askFirestore,
  differences,
  type FirestorePlace,
} from './helpers/firestore-questions/index.ts'
import { NEXT_APP, NODE_APPS, PYTHON_APP, SEEN } from './helpers/firestore-server-apps.ts'
import {
  askMessages,
  CHANNEL_QUESTIONS,
  messageDifferences,
  PLAIN_QUESTIONS,
  SERVER_QUESTIONS,
  STREAM_QUESTIONS,
  withLooks,
} from './helpers/firestore-slice.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { GATE_IMAGE }: any = await cli('node-image.mjs')
const { labBoot, labDown, labProjectName, LAB_COMPOSE_FILE }: any = await cli('lab-boot.mjs')
const { labRestore }: any = await cli('lab-restore.mjs')
const { restLab, stopLab }: any = await cli('lab-stop.mjs')
const { currentOverride }: any = await cli('lab-egress.mjs')
const { jwtOf }: any = await import('./helpers/lab-firebase-rig.mjs' as string)
const { messageBytes }: any = await import(
  '../packages/cli/assets/lab-firestore/protobuf.mjs' as string
)

const RULES = readFileSync(new URL('./fixtures/firestore-questions.rules', import.meta.url), 'utf8')
const PROJECT_LABEL = 'com.docker.compose.project'
const PROJECT = 'app-a-lab'
const WEB_KEY = `AIza${'Ab1_-'.repeat(7)}`
const ADA = { email: 'ada@app-a.test', password: 'lab-ada', id: 'ada' }
const BOB = { email: 'bob@app-a.test', password: 'lab-bob', id: 'bob' }
const BLOCK = {
  ...{ projectId: PROJECT, webKey: WEB_KEY, accounts: [ADA, BOB] },
  firestore: { rules: 'firestore.rules' },
}

type Res = { code: number; stdout: string; stderr: string }
type Options = { input?: Buffer; onLine?: (line: string) => void }
const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function docker(args: string[], { input }: Options = {}): Promise<Res> {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.on('error', () => {}).end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
const did = async (...args: string[]) => {
  const res = await docker(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

/** The app: its server signs a user in with the library and reads a note as that user. */
const APP = `import { createServer } from 'node:http'
import { initializeApp } from 'firebase/app'
import { getAuth, signInWithEmailAndPassword } from 'firebase/auth'
import { doc, getDoc, getFirestore } from 'firebase/firestore/lite'
const app = initializeApp(JSON.parse(process.env.FIREBASE_CONFIG))
createServer(async (req, res) => {
  const note = new URL(req.url, 'http://app').searchParams.get('note')
  if (note === null) return res.end('ok')
  try {
    await signInWithEmailAndPassword(getAuth(app), process.env.EMAIL, process.env.PASSWORD)
    const read = await getDoc(doc(getFirestore(app), 'kc_notes', note))
    res.end(JSON.stringify({ exists: read.exists(), data: read.data() }))
  } catch (error) {
    res.end(JSON.stringify({ code: error.code }))
  }
}).listen(3000)
`
/** Hands connections on to Google's addresses as the lab leads them, so that this test comes in the way the app does. */
const RELAY = `const net = require("net"); net.createServer(from => {
  const to = net.connect(443, "${FIRESTORE}")
  for (const [a, b] of [[from, to], [to, from]]) a.pipe(b).on("error", () => a.destroy())
}).listen(4430)`

/** Hands connections on to the project's address of Firestore, from where Kovo's server is. */
const TO_ADDRESS = `const net = require("net"); const { hostname, port } = new URL(process.argv[1])
net.createServer(from => {
  const to = net.connect(port, hostname)
  for (const [a, b] of [[from, to], [to, from]]) a.pipe(b).on("error", () => a.destroy())
}).listen(8088)`

/** What both of Kovo's programs read the time from, once this test sets one: `KOVO_TEST_CLOCK` names a file with milliseconds. */
const CLOCK =
  "import{readFileSync}from'node:fs';const real=Date.now;" +
  "Date.now=()=>{try{return Number(readFileSync(process.env.KOVO_TEST_CLOCK,'utf8'))}catch{return real()}}"
const withClock = (services: any) => {
  const folders = {
    'kovo-firebase': `/home/node/projects/${PROJECT}`,
    'kovo-firestore': '/kovo-firebase',
  }
  for (const [name, folder] of Object.entries(folders))
    services[name].environment = {
      ...services[name].environment,
      NODE_OPTIONS: `--import=data:text/javascript,${encodeURIComponent(CLOCK).replaceAll("'", '%27')}`,
      KOVO_TEST_CLOCK: `${folder}/test-clock`,
    }
}

async function startLab(t: TestContext) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-firestore-lab-'))
  const repo = join(base, `app-${randomBytes(4).toString('hex')}`)
  const home = join(base, 'home')
  const project: string = labProjectName(repo)
  const [server, app] = [`${project}-server`, `${project}-app`]
  const serverApps = [...NODE_APPS, PYTHON_APP]
  const imageOf = (name: string) => `${project}-${name}`
  t.after(async () => {
    const mine = async (...list: string[]) =>
      (await docker([...list, '--filter', `label=${PROJECT_LABEL}=${project}`])).stdout
        .split(/\s+/)
        .filter(Boolean)
    await docker(['rm', '-f', '-v', server, ...(await mine('ps', '-aq'))])
    for (const kind of ['volume', 'network'])
      for (const name of await mine(kind, 'ls', '-q')) await docker([kind, 'rm', name])
    await docker(['volume', 'rm', server])
    const others = [...serverApps, NEXT_APP].map(({ name }) => imageOf(name))
    await docker(['rmi', '-f', server, app, ...others])
    rmSync(base, { recursive: true, force: true })
  })
  const build = async (
    tag: string,
    lines: string[],
    files: Record<string, string> = {},
    from: string = GATE_IMAGE,
  ) => {
    const dir = join(base, tag)
    mkdirSync(dir)
    for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text)
    writeFileSync(join(dir, 'Dockerfile'), [`FROM ${from}`, ...lines].join('\n'))
    await did('build', '-q', '-t', tag, dir)
  }
  const versions = `firebase@${LIBRARIES.new} old@npm:firebase@${LIBRARIES.old}`
  const install = `npm install --ignore-scripts --no-audit --no-fund ${versions}`
  await build(app, ['WORKDIR /app', `RUN ${install}`, 'COPY --chmod=644 app.mjs .', 'USER node'], {
    'app.mjs': APP,
  })
  await Promise.all([
    build(imageOf(NEXT_APP.name), NEXT_APP.lines, NEXT_APP.files),
    ...serverApps.map(({ name, from, install, files }) => {
      const copy = `COPY --chmod=644 ${Object.keys(files).join(' ')} ./`
      return build(
        imageOf(name),
        ['WORKDIR /app', `RUN ${install}`, copy, 'USER 1000'],
        files,
        from,
      )
    }),
  ])
  const ext = `for (const port of [8080, 8081, 2525]) process.getBuiltinModule("node:net").createServer(s => s.destroy()).listen(port)`
  await build(server, [`RUN mkdir -p /app/scripts && echo '${ext}' > /app/scripts/lab-ext.ts`])
  await did(
    ...['run', '-d', ...strangerOwned, '--init', '--name', server],
    ...['--label', `${PROJECT_LABEL}=${server}`, '--label', 'com.docker.compose.service=kovo'],
    ...['-e', 'KOVO_ALLOW_LOCAL_LAB=1', '-v', `${server}:/data`, '-p', '127.0.0.1::8088'],
    ...[server, 'sleep', '1800'],
  )

  mkdirSync(join(repo, '.kovo'), { recursive: true })
  const config = JSON.stringify({ apiKey: WEB_KEY, projectId: PROJECT })
  const node = (command: string[]) => ({ image: app, init: true, command })
  const services = {
    web: {
      ...node(['node', '/app/app.mjs']),
      environment: { FIREBASE_CONFIG: config, EMAIL: ADA.email, PASSWORD: ADA.password },
      expose: ['3000'],
    },
    other: node(['sleep', '1800']),
    [NEXT_APP.name]: {
      ...{ image: imageOf(NEXT_APP.name), init: true, command: NEXT_APP.command },
      environment: { FIREBASE_CONFIG: config },
    },
    ...Object.fromEntries(
      serverApps.map(({ name }) => {
        const image = imageOf(name)
        const environment = {
          GOOGLE_APPLICATION_CREDENTIALS: '/etc/kovo-firebase/service-account.json',
          ...(name === PYTHON_APP.name ? { GOOGLE_CLOUD_PROJECT: PROJECT } : {}),
        }
        return [name, { image, init: true, command: ['sleep', '1800'], environment }]
      }),
    ),
    relay: { ...node(['node', '-e', RELAY]), ports: ['127.0.0.1::4430'] },
  }
  writeFileSync(join(repo, LAB_COMPOSE_FILE), JSON.stringify({ services }))
  writeFileSync(join(repo, '.kovo/lab.json'), JSON.stringify({ firebase: BLOCK }))
  const writeRules = (text: string) => writeFileSync(join(repo, 'firestore.rules'), text)
  writeRules(RULES)

  /** What changes in Kovo's own services before compose gets them. */
  const revise = { more: (_services: any): void => {} }
  const compose = (args: string[], options: Options = {}) => {
    const text = options.input?.toString() ?? ''
    if (!args.includes('up') || !text.includes('"kovo-firestore"'))
      return docker(['compose', ...args], options)
    const revised = currentOverride(text, (all: any) => {
      withClock(all)
      revise.more(all)
    })
    return docker(['compose', ...args], { ...options, input: Buffer.from(revised) })
  }
  const sleep = (ms: number) => new Promise(done => setTimeout(done, ms))
  const engine = {
    ...{ kovoProject: server, docker, compose },
    sandbox: { homedir: base, env: {}, sleep, now: Date.now },
  }
  const answers: Record<string, unknown> = {
    createProject: { id: '00000000-0000-4000-8000-0000000000ef' },
    workspaceData: { projects: [] },
  }
  /** The address of Firestore that each boot gave the project. */
  const registered: string[] = []
  let labGateway: object = { kind: 'none' }
  /** The stages of a start, each with the second it began in. */
  const stages: string[] = []
  let last = ''
  let began = Date.now()
  const input = {
    ...{ repo, home, engine, fetch, knownProjectId: null, learnBuildHosts: false, force: false },
    ...{ sameApp: null, labSource: async () => ({ kind: 'host', path: repo }) },
    rpc: async (name: string, data: any) => {
      if (name === 'registerLabGateway') {
        registered.push(data.gateway.origin)
        labGateway = data.gateway
      }
      if (name === 'projectData') return { project: { labGateway }, assets: [] }
      return answers[name] ?? { hosts: [] }
    },
    onProgress: ({ label }: { label: string }) => {
      if (label === last) return
      last = label
      stages.push(`${((Date.now() - began) / 1000).toFixed(1)} ${label}`)
    },
  }
  const clock = { now: Date.now, sleep, platform: process.platform }
  const runner = async () => ({ code: 1, stdout: '', stderr: 'no git here' })
  const boot = () => {
    began = Date.now()
    return labBoot(
      { cwd: repo, ...clock, runner, env: {} },
      { ...input, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000, env: {} },
    )
  }
  const restore = () => labRestore({ ...clock, runner }, input)
  const container = (service: string) => `${project}-${service}-1`
  const inside = (service: string, script: string) =>
    did('exec', container(service), 'node', '-e', script)
  const down = () => labDown(engine, home, project, 'remove')
  /** The library as pages load it, out of the app's own packages. */
  const libraryFiles = async (): Promise<LibraryFiles> => {
    const print = `const read = (dir, name) => require('fs').readFileSync('/app/node_modules/' + dir + '/firebase-' + name + '.js', 'utf8')
      const files = [['new', 'firebase'], ['old', 'old']].flatMap(([as, dir]) => ['app', 'auth', 'firestore'].map(name => [as + '/' + name, read(dir, name)]))
      process.stdout.write(JSON.stringify(Object.fromEntries(files)))`
    return JSON.parse(await inside('web', print))
  }
  const stops = {
    'kovo down': () => stopLab(clock, engine, home, project, repo),
    'kovo lab stop': () => restLab(clock, engine, home, project, { stopped: 'by the test' }),
  }
  return {
    ...{ home, project, stages, boot, down, stops, restore, container, inside, writeRules, revise },
    ...{ server, registered },
    libraryFiles,
  }
}
type Lab = Awaited<ReturnType<typeof startLab>>

/** The port of this computer that leads to Google's addresses in the lab. */
async function portInto({ container }: Lab): Promise<number> {
  const published = await did('port', container('kovo-egress'))
  return Number(/127\.0\.0\.1:(\d+)/.exec(published)?.[1])
}

/** `place`, whose Firestore is asked over the project's address, by a program where Kovo's server is. */
async function fromKovo({ server, registered }: Lab, place: FirestorePlace) {
  const [origin] = registered
  assert.match(origin ?? '', /^http:\/\/app-[0-9a-f]+-[0-9a-f]+-firestore:8080$/)
  await did('exec', '-d', server, 'node', '-e', TO_ADDRESS, String(origin))
  const port = Number(/:(\d+)$/m.exec(await did('port', server, '8088'))?.[1])
  const there = fetchTo(() => ({ protocol: 'http:', port }))
  const fetch: FirestorePlace['fetch'] = (url, init) =>
    (new URL(url).host === FIRESTORE ? there : place.fetch)(url, init)
  for (let i = 0; (await fetch(DOCUMENTS, {}).catch(() => null)) === null; i++) {
    assert.ok(i < 100, 'the relay in the container of Kovo did not start')
    await new Promise(done => setTimeout(done, 100))
  }
  return { ...place, fetch }
}

/** The lab as the questions see it: every request goes in through the relay, with the lab's own certificates. */
async function placeOf(lab: Lab): Promise<FirestorePlace> {
  const { home, project, inside } = lab
  const labs = join(home, 'labs')
  const folder = readdirSync(labs).find(name => name === `${project}.ca`) ?? assert.fail('no CA')
  const ca = readFileSync(join(labs, folder, 'ca.pem'))
  const port = await portInto(lab)
  const fetch = fetchTo(() => ({ port, ca }))
  const read = `process.stdout.write(require('fs').readFileSync('/etc/kovo-firebase/service-account.json'))`
  const account = JSON.parse(await inside('web', read))
  let at: number | null = null
  const now = () => at ?? Math.floor(Date.now() / 1000)
  let access = { token: '', until: 0 }
  return {
    ...{ project: PROJECT, webKey: WEB_KEY, now, fetch, quietMs: 5000 },
    connect: () => connectHttp2(port, { ca }),
    serviceAccount: {
      ...{ email: account.client_email, key: account.private_key },
      keyId: account.private_key_id,
    },
    administrator: async () => {
      if (access.until > now() + 60) return access.token
      const iat = now()
      const claims = {
        ...{ iss: account.client_email, aud: account.token_uri, iat, exp: iat + 3600 },
        scope: 'https://www.googleapis.com/auth/cloud-platform',
      }
      const { createPrivateKey } = await import('node:crypto')
      const assertion = jwtOf({ typ: 'JWT' }, claims, createPrivateKey(account.private_key))
      const form = { grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }
      const answer = await fetch('https://oauth2.googleapis.com/token', {
        ...{ method: 'POST', body: new URLSearchParams(form) },
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
      })
      const text = await answer.text()
      assert.equal(answer.status, 200, text)
      access = { token: JSON.parse(text).access_token, until: iat + 3600 }
      return access.token
    },
    passUntil: async second => {
      at = second
      const file = `/home/node/projects/${PROJECT}/test-clock`
      await inside('kovo-firebase', `require('fs').writeFileSync('${file}', '${second * 1000}')`)
    },
  }
}

const DOCUMENTS = `https://${FIRESTORE}/v1/projects/${PROJECT}/databases/(default)/documents`
/** Puts a note there as the administrator, and what the status of reading it is. */
async function noteOf(place: FirestorePlace, id: string) {
  const headers = { authorization: `Bearer ${await place.administrator()}` }
  const url = `${DOCUMENTS}/kc_notes/${id}`
  return {
    write: async (owner: string) => {
      const body = JSON.stringify({ fields: { owner: { stringValue: owner } } })
      assert.equal((await place.fetch(url, { method: 'PATCH', headers, body })).status, 200)
    },
    asAdministrator: async () => (await place.fetch(url, { headers })).status,
    asVisitor: async () => (await place.fetch(url, {})).status,
  }
}

/** A document with a value of every kind, one without any, and one below a document that does not exist. */
async function writeEveryKind(place: FirestorePlace) {
  const names = `projects/${PROJECT}/databases/(default)/documents`
  const fields = {
    nothing: { nullValue: null },
    flag: { booleanValue: true },
    ...{ whole: { integerValue: '9007199254740993' }, double: { doubleValue: 3 } },
    ...{ notANumber: { doubleValue: 'NaN' }, endless: { doubleValue: '-Infinity' } },
    ...{ time: { timestampValue: '2026-01-02T03:04:05.123456Z' }, text: { stringValue: 'ü€😀' } },
    ...{ early: { timestampValue: '0001-01-01T00:00:00Z' }, bytes: { bytesValue: 'AAEC/w==' } },
    reference: { referenceValue: `${names}/kc_notes/ada` },
    place: { geoPointValue: { latitude: 1.25, longitude: -2.5 } },
    list: { arrayValue: { values: [{ integerValue: '1' }, { mapValue: { fields: {} } }] } },
    map: { mapValue: { fields: { 'a.b': { mapValue: { fields: { c: { stringValue: '' } } } } } } },
    long: { stringValue: 'x'.repeat(100_000) },
  }
  const writes = [
    { update: { name: `${names}/kc_kinds/all`, fields } },
    { update: { name: `${names}/kc_kinds/none`, fields: {} } },
    { update: { name: `${names}/kc_missing/one/below/two`, fields: { is: fields.flag } } },
  ]
  const headers = { authorization: `Bearer ${await place.administrator()}` }
  const body = JSON.stringify({ writes })
  const answer = await place.fetch(`${DOCUMENTS}:commit`, { method: 'POST', headers, body })
  assert.equal(answer.status, 200, await answer.text())
}
/** Those documents and the notes. Not their times: the emulator counts a document from when it was loaded. */
async function storedIn(place: FirestorePlace) {
  const headers = { authorization: `Bearer ${await place.administrator()}` }
  const lists = ['kc_kinds', 'kc_missing', 'kc_missing/one/below', 'kc_notes'].map(async path => {
    const answer = await place.fetch(`${DOCUMENTS}/${path}?showMissing=true&pageSize=300`, {
      headers,
    })
    const { documents = [] }: any = await answer.json()
    return documents.map(({ name, fields }: any) => ({ name, fields }))
  })
  return Promise.all(lists)
}

/** Tries ports of `kovo-firestore` from a service of the app. */
const tryPorts = (lab: Lab, ports: number[]) =>
  lab.inside(
    'other',
    `Promise.all(${JSON.stringify(ports)}.map(port => new Promise(done => require('net').connect(port, 'kovo-firestore')
      .on('connect', () => done('open')).on('error', error => done(error.code)))))
      .then(all => { console.log(JSON.stringify(all)); process.exit(0) })`,
  )

/** Pages that the app's server builds, for Ada and for somebody who has not signed in. */
async function inNext(t: TestContext, { inside }: Lab, place: FirestorePlace) {
  const url = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${WEB_KEY}`
  const { email, password } = ADA
  const signIn = await place.fetch(url, {
    ...{ method: 'POST', headers: { 'content-type': 'application/json' } },
    body: JSON.stringify({ email, password, returnSecureToken: true }),
  })
  const { idToken }: any = await signIn.json()
  for (const [note, cookie, says] of [
    ['ada', `session=${idToken}`, ADA.id],
    ['bob', `session=${idToken}`, 'permission-denied'],
    ['ada', '', 'permission-denied'],
  ] as const) {
    const start = Date.now()
    const html = await inside(
      'other',
      `fetch('http://next:3000/notes/${note}', { headers: { cookie: '${cookie}' } }).then(async res => console.log(await res.text()))`,
    )
    assert.ok(html.includes(`<p>${says}</p>`), html)
    t.diagnostic(`Next.js built the page of ${note} with "${says}" in ${Date.now() - start} ms`)
  }
}

/** A server that stops to read what it listens to, while a document of nearly 1 MB changes many times. */
async function slowReader(place: FirestorePlace, memory: (when: string) => Promise<void>) {
  const calls = createCalls(place, () => true)
  const session = place.connect()
  const stream = await openCall(calls, session, 'Listen', 'admin')
  const big = (n: number) =>
    calls.patch('admin', 'kc_open/big', { text: `#${n} ${'x'.repeat(900_000)}` })
  await big(0)
  let rest = ''
  // Only the numbers are looked for, wherever the text is cut.
  const numbers = new Set<number>()
  stream.on('data', (piece: Buffer) => {
    rest = rest.slice(-20) + piece.toString('latin1')
    for (const [, n] of rest.matchAll(/#(\d+) x/g)) numbers.add(Number(n))
  })
  const documents = { documents: [calls.nameOf('kc_open/big')] }
  const asked = { database: calls.DB, addTarget: { targetId: 1, documents } }
  stream.write(framed(messageBytes('ListenRequest', asked)))
  const hears = async (n: number) => {
    for (let i = 0; !numbers.has(n); i++) {
      assert.ok(i < 600 && !stream.closed, `it did not hear of change ${n}`)
      await new Promise(done => setTimeout(done, 100))
    }
  }
  await hears(0)
  await memory('before a reader stops')
  stream.pause()
  for (let n = 1; n <= 100; n++) assert.equal((await big(n)).status, 200)
  await memory('after 100 changes of 900 KB that it did not read')
  stream.resume()
  await hears(100)
  stream.close()
  session.close()
}

/** What one request without a token could do to everybody, from a container that has nothing to do with the app. */
async function oneRequest(t: TestContext, { inside }: Lab) {
  const script = `const http2 = require('http2')
    const session = http2.connect('https://${FIRESTORE}')
    const ask = (path, type, body) => new Promise((done, fail) => {
      const from = performance.now()
      const stream = session.request({ ':method': body === null ? 'GET' : 'POST', ':path': path, 'content-type': type, te: 'trailers' })
      let status = 0
      stream.on('response', head => (status = head[':status'])).on('trailers', head => (status = 'gRPC ' + head['grpc-status']))
      stream.on('error', fail).on('close', () => done([status, Math.round(performance.now() - from)])).resume()
      if (typeof body !== 'function') return stream.end(body ?? undefined)
      const go = () => { while (!stream.destroyed && !stream.closed) if (!stream.write(body())) return stream.once('drain', go) }
      go()
    })
    const documents = '/v1/projects/${PROJECT}/databases/(default)/documents'
    let isOver = false
    let slowest = 0
    const beside = (async () => {
      while (!isOver) slowest = Math.max(slowest, (await ask(documents + '/kc_open/none', '', null))[1])
    })()
    const form = 'count=40000&ofs=0' + Array.from({ length: 40000 }, (_, i) => '&req' + i + '___data__=%7B%7D').join('')
    const spaces = Buffer.alloc(65536, ' ')
    ;(async () => {
      const said = [
        await ask('/google.firestore.v1.Firestore/Commit', 'application/grpc', Buffer.alloc(700000)),
        await ask('/google.firestore.v1.Firestore/Listen/channel?VER=8', 'application/x-www-form-urlencoded', form),
        await ask(documents + ':commit', 'application/json', () => spaces),
      ]
      isOver = true
      await beside
      session.close()
      console.log(JSON.stringify({ said, slowest }))
    })()`
  const { said, slowest } = JSON.parse(await inside('other', script))
  assert.deepEqual(
    said.map(([status]: [unknown]) => status),
    ['gRPC 3', 200, 400],
  )
  const took = said.map(([, ms]: [unknown, number]) => `${ms} ms`).join(', ')
  t.diagnostic(
    `three requests without a token: ${took}; the slowest small call beside them took ${slowest} ms`,
  )
}

/** Pages of the browser library, in the same lab as everything else. The lab's clock has not been moved yet. */
async function inChromium(
  t: TestContext,
  lab: Lab,
  place: FirestorePlace,
  memory: (when: string) => Promise<void>,
) {
  const port = await portInto(lab)
  const config = { apiKey: WEB_KEY, projectId: PROJECT, authDomain: `${PROJECT}.firebaseapp.com` }
  const pages = await startPages(t, {
    ...{ files: await lab.libraryFiles(), config, portOf: () => port },
  })
  const [adas, bobs] = ['kc_notes/ada', 'kc_notes/bob']
  const listener = lab.container('admin-14')
  await did('exec', '-d', listener, 'node', '/app/listener.mjs', adas, '/tmp/heard')
  /** Waits until the app's server, which listens to her note, has heard this. */
  const serverHears = async (words: string) => {
    for (let i = 0; i < 300; i++) {
      const { stdout } = await docker(['exec', listener, 'cat', '/tmp/heard'])
      if (stdout.includes(words)) return
      await new Promise(done => setTimeout(done, 100))
    }
    assert.fail(`the server did not hear ${words}`)
  }
  const somebodyWrites = async (text: string) => {
    const headers = { authorization: `Bearer ${await place.administrator()}` }
    const fields = { owner: { stringValue: ADA.id }, text: { stringValue: text } }
    const more = { method: 'PATCH', headers, body: JSON.stringify({ fields }) }
    assert.equal((await place.fetch(`${DOCUMENTS}/${adas}`, more)).status, 200)
  }
  for (const library of ['new', 'old'] as const) {
    await somebodyWrites('first')
    await serverHears('"first"')
    const page = await pages.open(library)
    await page.signIn(ADA.email, ADA.password)
    const took: string[] = []
    const timed = async (what: string, step: () => Promise<unknown>) => {
      const start = Date.now()
      await step()
      took.push(`${what} ${Date.now() - start} ms`)
    }
    await timed('her note', async () => {
      await page.watch(adas)
      await page.told('"first"')
    })
    await timed("somebody else's change", async () => {
      await somebodyWrites('second')
      await page.told('"second"')
    })
    await timed('her own change', async () =>
      assert.equal(await page.change(adas, { text: 'third' }), null),
    )
    await timed('until the server heard of that', () => serverHears('"third"'))
    await did('exec', listener, 'truncate', '-s', '0', '/tmp/heard')
    assert.deepEqual(await page.read(adas), { owner: ADA.id, text: 'third' })
    assert.deepEqual(await page.list(ADA.id), ['ada'])
    await timed("the refusal of Bob's", async () => {
      await page.watch(bobs)
      await page.told('refused "permission-denied"')
    })
    assert.equal(await page.read(bobs), 'permission-denied')
    assert.equal(await page.change(bobs, { text: 'hers' }), 'permission-denied')
    await somebodyWrites('fourth')
    await page.told('"fourth"')
    t.diagnostic(`firebase ${LIBRARIES[library]} in Chromium: ${took.join(', ')}`)
    await page.leave()
  }

  await memory('before 50 pages')
  const open = []
  for (let i = 0; i < 50; i++) {
    const page = await pages.open('new')
    await page.signIn(ADA.email, ADA.password)
    await page.watch(adas)
    await page.told('"fourth"')
    open.push(page)
  }
  t.diagnostic(`pages that signed in again because the network changed: ${pages.signedInAgain()}`)
  const start = Date.now()
  await somebodyWrites('to all')
  await Promise.all(open.map(page => page.told('"to all"')))
  t.diagnostic(`50 pages heard of a change after ${Date.now() - start} ms`)
  await memory('with 50 open pages')
  await Promise.all(open.map(page => page.leave()))
}

test(
  'a lab with Firestore answers as the real service does, and nobody gets past the server',
  { skip: process.env['KOVO_REQUIRE_DOCKER_TESTS'] !== '1' && 'set KOVO_REQUIRE_DOCKER_TESTS=1' },
  async t => {
    const lab = await startLab(t)
    const memory = async (when: string) => {
      const names = ['kovo-firestore', 'kovo-firestore-emulator'].map(lab.container)
      const used = await did(
        'stats',
        '--no-stream',
        '--format',
        '{{.Name}} {{.MemUsage}}',
        ...names,
      )
      t.diagnostic(`${when}: ${used.replaceAll(`${lab.project}-`, '').replaceAll('\n', '; ')}`)
    }
    const began = Date.now()
    const ready = await lab.boot()
    assert.equal(ready.kind, 'ready', JSON.stringify(ready))
    t.diagnostic(
      `ready after ${((Date.now() - began) / 1000).toFixed(1)} s: ${lab.stages.join('; ')}`,
    )
    assert.ok(!ready.warnings.some(({ code }: any) => code.startsWith('lab_firestore_')))
    const saved = `/home/ubuntu/${PROJECT}/current`
    assert.match(
      await did('exec', lab.container('kovo-firestore-emulator'), 'cat', saved),
      /^save-/,
      'the boot saved',
    )
    await memory('after the boot')

    // The app comes first: the questions end with a clock that stands hours ahead.
    let place = await placeOf(lab)
    await (await noteOf(place, 'ada')).write(ADA.id)
    await (await noteOf(place, 'bob')).write(BOB.id)
    const app = async (note: string) =>
      JSON.parse(
        await lab.inside(
          'web',
          `fetch('http://127.0.0.1:3000/?note=${note}').then(async res => console.log(await res.text()))`,
        ),
      )
    assert.deepEqual(await app('ada'), { exists: true, data: { owner: 'ada' } })
    assert.deepEqual(await app('bob'), { code: 'permission-denied' })
    let ran = Date.now()
    for (const [{ name, command }, how] of [
      ...NODE_APPS.flatMap(one => ['file', 'cert', 'rest'].map(way => [one, [way]] as const)),
      [PYTHON_APP, []] as const,
    ]) {
      const args = [...command, ...how, `kc_${[name, ...how].join('_')}`]
      const said = await did('exec', lab.container(name), ...args)
      assert.deepEqual(JSON.parse(said), SEEN, args.join(' '))
      t.diagnostic(`${args.at(-1)}: ${((Date.now() - ran) / 1000).toFixed(1)} s`)
      ran = Date.now()
    }
    await inNext(t, lab, place)
    assert.equal(
      await tryPorts(lab, [9443, 8080, 8081, 8082]),
      '["open","open","ECONNREFUSED","ECONNREFUSED"]',
    )

    await inChromium(t, lab, place, memory)
    await slowReader(place, memory)

    assert.equal(PLAIN_QUESTIONS.length, 239)
    assert.equal(SERVER_QUESTIONS.length, 7 + 8 + 10)
    const asked = Date.now()
    const rows = await askFirestore(place, [...PLAIN_QUESTIONS, ...SERVER_QUESTIONS])
    t.diagnostic(`${rows.length} questions in ${((Date.now() - asked) / 1000).toFixed(1)} s`)
    assert.equal(rows.length, 239 + 25)
    assert.deepEqual(differences(rows), [])
    const overAddress = await askFirestore(await fromKovo(lab, place), PLAIN_QUESTIONS)
    assert.equal(overAddress.length, 239)
    assert.deepEqual(differences(overAddress), [])
    const messages = await askMessages(place)
    assert.equal(messages.length, 35)
    assert.deepEqual(messageDifferences(messages), [])
    const listened = Date.now()
    const channels = await askFirestore(withLooks(place), CHANNEL_QUESTIONS)
    t.diagnostic(
      `${channels.length} questions through channels in ${((Date.now() - listened) / 1000).toFixed(1)} s`,
    )
    assert.equal(channels.length, 22 + 8 + 7 + 2 + 2 + 6)
    assert.deepEqual(differences(channels), [])
    const streamed = Date.now()
    const streams = await askFirestore(withLooks(place), STREAM_QUESTIONS, 'grpc')
    t.diagnostic(
      `${streams.length} of them in gRPC streams in ${((Date.now() - streamed) / 1000).toFixed(1)} s`,
    )
    assert.equal(streams.length, 19 + 8 + 2)
    assert.deepEqual(differences(streams), [])
    await memory('after all questions')
    await lab.inside(
      'kovo-firebase',
      `require('fs').rmSync('/home/node/projects/${PROJECT}/test-clock')`,
    )

    /** Starts the lab again, whose rules are then in force, and what it says about data that is lost. */
    const startAgain = async () => {
      const again = await lab.restore()
      assert.equal(again.kind, 'ready', JSON.stringify(again))
      place = await placeOf(lab)
      assert.equal(await (await noteOf(place, 'ada')).asVisitor(), 403, 'the rules are in force')
      return again.warnings.filter(({ code }: any) => code.startsWith('lab_firestore_'))
    }
    place = await placeOf(lab)
    await writeEveryKind(place)
    // The questions have notes of their own.
    await (await noteOf(place, 'ada')).write(ADA.id)
    await (await noteOf(place, 'bob')).write(BOB.id)
    const stored = await storedIn(place)
    assert.deepEqual(
      stored.slice(0, 3).map(list => list.length),
      [2, 1, 1],
    )
    for (const [how, stop] of Object.entries(lab.stops)) {
      const from = Date.now()
      assert.equal((await stop()).kind, 'stopped')
      t.diagnostic(`${how}: ${((Date.now() - from) / 1000).toFixed(1)} s`)
      assert.deepEqual(await startAgain(), [], how)
      assert.deepEqual(await storedIn(place), stored, how)
      assert.equal((await app('ada')).exists, true)
      assert.deepEqual(await app('bob'), { code: 'permission-denied' })
    }

    await oneRequest(t, lab)
    // The process below the one that Docker started, which is the first after the engine's own init.
    const kill = `const { readFileSync, readdirSync } = require('fs')
      const parentOf = pid => Number(/^PPid:\\s+(\\d+)/m.exec(readFileSync('/proc/' + pid + '/status', 'utf8'))[1])
      const pids = readdirSync('/proc').filter(name => /^\\d+$/.test(name) && Number(name) !== process.pid).map(Number)
      const program = pids.find(pid => pid !== 1 && parentOf(pid) === 1)
      process.kill(pids.find(pid => parentOf(pid) === program), 'SIGKILL')`
    await (await noteOf(place, 'late')).write(ADA.id)
    const crashed = Date.now()
    await lab.inside('kovo-firestore', kill)
    const comesBack = async () => {
      for (let i = 0; ; i++) {
        const late = await noteOf(place, 'late')
        const status = await late.asAdministrator().catch(() => 0)
        if (status !== 0) return status
        assert.ok(i < 600, 'it did not come back')
        await new Promise(done => setTimeout(done, 100))
      }
    }
    assert.equal(await comesBack(), 200, 'what nobody has saved yet is there')
    t.diagnostic(`the server came back after ${Date.now() - crashed} ms`)
    assert.equal(await (await noteOf(place, 'ada')).asVisitor(), 403, 'the rules are in force')
    assert.match(
      (await docker(['logs', lab.container('kovo-firestore')])).stdout,
      /the server crashed \(SIGKILL\), so it starts again/,
    )

    // Without a signal the emulator cannot save. When only the server ends, Kovo stops the emulator before it starts both.
    const folder = `/home/ubuntu/${PROJECT}`
    const emulator = lab.container('kovo-firestore-emulator')
    for (const [killed, late, why] of [
      ['kovo-firestore-emulator', 404, 'saving it took longer'],
      ['kovo-firestore-emulator', 404, 'the lab ended without saving it'],
      ['kovo-firestore', 200, null],
    ] as const) {
      await (await noteOf(place, 'late')).write(ADA.id)
      const isEmulator = killed === 'kovo-firestore-emulator'
      if (why === 'saving it took longer')
        await did(
          'exec',
          emulator,
          'mkdir',
          ...['cutOne', 'cutTwo'].map(id => `${folder}/save-${id}`),
        )
      await did('kill', lab.container(killed))
      if (isEmulator)
        assert.equal(await did('wait', lab.container('kovo-firestore')), '1', 'the server ends too')
      const [older, ...more] = await startAgain()
      assert.deepEqual(more, [], killed)
      if (why === null) assert.equal(older, undefined)
      else {
        const [, since] = /since (\d{4}-\d\d-\d\dT[\d:]+\.000Z) is lost: /.exec(older.message) ?? []
        assert.ok(since !== undefined && older.message.includes(`${since} is lost: ${why}`))
      }
      assert.match(await did('exec', emulator, 'ls', folder), /^current\nrunning\nsave-(?!cut)\w+$/)
      assert.equal(await (await noteOf(place, 'late')).asAdministrator(), late, killed)
      assert.equal(await (await noteOf(place, 'ada')).asAdministrator(), 200, 'the save is back')
    }

    // Inside the first document: the emulator takes a file that ends between two of them for a whole one.
    const file = `${folder}/save-*/data/all_namespaces/all_kinds/output-0`
    const damage = `printf kovo | dd of=$(echo ${file}) bs=1 seek=10 conv=notrunc`
    await did('exec', emulator, 'bash', '-c', damage)
    await did('kill', emulator)
    const [told] = await startAgain()
    assert.match(told.message, /could not read the data that Kovo saved/)
    assert.equal(await (await noteOf(place, 'ada')).asAdministrator(), 404, 'it is empty')
    assert.match(await did('exec', emulator, 'ls', folder), /^unreadable-/m)

    const boots = async () => {
      const failed = await lab.boot()
      assert.equal(failed.kind, 'failed', JSON.stringify(failed))
      return failed
    }
    lab.writeRules(RULES.replace('allow read, write: if true;', 'allow read, write: true;'))
    const slip = await boots()
    assert.match(
      slip.hint,
      /security rules have a mistake: firestore\.rules, line 15, column \d+: Missing 'if'/,
    )
    assert.equal(slip.fixBy, 'compose_file')

    lab.writeRules(RULES)
    lab.revise.more = services => {
      const { entrypoint } = services['kovo-firestore-emulator']
      entrypoint[entrypoint.indexOf('--host') + 1] = '0.0.0.0'
    }
    const open = await boots()
    assert.match(open.hint, /emulator answers in the lab network .* \(port 8081, 8082/)
    assert.equal(await did('ps', '-q', '--filter', `label=${PROJECT_LABEL}=${lab.project}`), '')

    assert.equal((await lab.down()).kind, 'down')
    const ofLab = ['ls', '-q', '--filter', `label=${PROJECT_LABEL}=${lab.project}`]
    assert.equal(await did('volume', ...ofLab), '', 'the saved data goes with the lab')
    assert.equal(
      await did('volume', 'ls', '-q', '--filter', 'name=^kovo-firestore-emulator$'),
      'kovo-firestore-emulator',
      'the download is for all labs and stays',
    )
  },
)
