/**
 * The second port of the lab's Firestore server gives nobody more than the first: the same requests, byte for byte, at both, and what of
 * them reaches the emulator behind. On loopback, beside the lab's real sign-in service. Where the port can be reached from:
 * `lab-data-address-review-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { connect } from 'node:net'
import { test, type TestContext } from 'node:test'
import { connect as connectTls } from 'node:tls'
import { startFakeEmulator } from './helpers/fake-firestore-emulator.ts'
import { madeUpAccountValue } from '../src/server/boundary/auth/made-up-credential.ts'
import { FIRESTORE, PROJECT, startFirestoreLab } from './helpers/firestore-lab.ts'

const RULES = readFileSync(new URL('./fixtures/firestore-questions.rules', import.meta.url), 'utf8')
const DATABASE = `projects/${PROJECT}/databases/(default)`
const DOCUMENTS = `/v1/${DATABASE}/documents`

/** The bytes a server answers to `sent`, until it closes. */
const bytesOf = (port: number, isTls: boolean, sent: string) =>
  new Promise<string>((done, fail) => {
    const at = { host: '127.0.0.1', port }
    const own = { servername: FIRESTORE, rejectUnauthorized: false, ALPNProtocols: ['http/1.1'] }
    const socket = isTls ? connectTls({ ...at, ...own }) : connect(at)
    let said = ''
    socket.on('data', part => (said += part)).on('error', fail)
    socket.on('close', () => done(said))
    socket.write(sent)
  })
/** What counts of an answer: its status and its error, without the time of day. */
const gistOf = (said: string) => ({
  status: said.split('\r\n', 1)[0],
  error: /"status":\s*"(\w+)"/.exec(said)?.[1] ?? null,
})

async function startLab(t: TestContext) {
  const emulator = await startFakeEmulator(t)
  const lab = await startFirestoreLab(t, { emulator: emulator.address, rules: RULES })
  const { idToken } = await lab.rig.person()
  const administrator = await lab.place.administrator()
  /** The same request at the port for Google's address and at the one for plain calls, and what the emulator got of each. */
  const both = async (line: string, headers: readonly string[] = [], body = '') => {
    const lines = [`host: ${FIRESTORE}`, 'connection: close', ...headers]
    if (body !== '') lines.push(`content-length: ${Buffer.byteLength(body)}`)
    const sent = `${line} HTTP/1.1\r\n${lines.join('\r\n')}\r\n\r\n${body}`
    const answers = []
    for (const [port, isTls] of [
      [lab.started.port, true],
      [lab.started.plainPort, false],
    ] as const) {
      const before = emulator.received().length
      const said = gistOf(await bytesOf(port, isTls, sent))
      const reached = emulator.received().slice(before)
      const asked = reached.map(({ method, path, authorization }) => [method, path, authorization])
      answers.push({ ...said, asked })
    }
    return { google: answers[0]!, plain: answers[1]! }
  }
  return {
    lab,
    emulator,
    both,
    user: `Bearer ${idToken}`,
    administrator: `Bearer ${administrator}`,
  }
}

test('requests that try to be more than they are get the same answer at both ports', async t => {
  const { both, user, administrator } = await startLab(t)
  const open = `${DOCUMENTS}/kc_open/a`
  const json = 'content-type: application/json'
  const commit = JSON.stringify({
    writes: [{ update: { name: `${DATABASE}/documents/kc_open/x`, fields: {} } }],
  })
  const forged = `${user.slice(0, -4)}AAAA`
  const other = open.replace(PROJECT, 'app-b')
  const cases: [string, string, string[], string?][] = [
    ['a visitor', `GET ${open}`, []],
    ['a user', `GET ${open}`, [`authorization: ${user}`]],
    ['the administrator', `GET ${open}`, [`authorization: ${administrator}`]],
    [
      "the emulator's own word for the administrator",
      `GET ${open}`,
      ['authorization: Bearer owner'],
    ],
    ['a token whose signature is another', `GET ${open}`, [`authorization: ${forged}`]],
    ['two tokens', `GET ${open}`, [`authorization: ${user}`, `authorization: ${administrator}`]],
    ['a token in the address', `GET ${open}?access_token=${administrator.slice(7)}`, []],
    ['another scheme', `GET ${open}`, ['authorization: Basic b3duZXI6']],
    ['another project', `GET ${other}`, [`authorization: ${user}`]],
    ['a write by a visitor', `POST ${DOCUMENTS}:commit`, [json], commit],
    ['a write by a user', `POST ${DOCUMENTS}:commit`, [json, `authorization: ${user}`], commit],
    ['a rollback by a user', `POST ${DOCUMENTS}:rollback`, [json, `authorization: ${user}`], '{}'],
    [
      'the collections, by a user',
      `POST ${DOCUMENTS}:listCollectionIds`,
      [json, `authorization: ${user}`],
      '{}',
    ],
    ['another method in a header', `POST ${open}`, [json, 'x-http-method-override: DELETE'], '{}'],
    [
      'the rules of the emulator',
      `PUT /emulator/v1/projects/${PROJECT}:securityRules`,
      [json],
      '{}',
    ],
    ['the data of the emulator', `DELETE /emulator/v1/${DATABASE}/documents`, []],
    ['a path that climbs', `GET ${DOCUMENTS}/../../../../../emulator/v1/projects/${PROJECT}`, []],
    ['a hidden slash', `GET ${DOCUMENTS}/kc_notes%2Fa`, [`authorization: ${user}`]],
  ]
  const refused: string[] = []
  for (const [what, line, headers, body] of cases) {
    const { google, plain } = await both(line, headers, body)
    assert.deepEqual(plain, google, what)
    assert.match(plain.status ?? '', /^HTTP\/1\.1 [2-5]\d\d /, what)
    if (plain.asked.length === 0) refused.push(what)
  }
  for (const what of [
    ...["the emulator's own word for the administrator", 'a token whose signature is another'],
    ...['two tokens', 'a token in the address', 'another scheme', 'another project'],
    ...['the rules of the emulator', 'the data of the emulator', 'a path that climbs'],
  ])
    assert.ok(refused.includes(what), `${what} reached the emulator`)
})

test('the port for plain calls speaks no HTTP/2, opens no channel, and an open connection is nobody by itself', async t => {
  const { lab, emulator, user } = await startLab(t)
  const at = (sent: string) => bytesOf(lab.started.plainPort, false, sent)
  const host = `host: ${FIRESTORE}\r\nconnection: close`
  const before = emulator.received().length
  const preface = await at('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n')
  assert.ok(!preface.includes('200'), preface)
  const call = '/google.firestore.v1.Firestore'
  for (const [path, type] of [
    [`${call}/Listen/channel?VER=8&RID=1&CVER=22`, 'application/x-www-form-urlencoded'],
    [`${call}/Listen`, 'application/grpc'],
    [`${call}/Commit`, 'application/grpc+proto'],
    [`${call}/GetDocument`, 'application/grpc-web'],
  ])
    assert.match(
      await at(
        `POST ${path} HTTP/1.1\r\n${host}\r\nauthorization: ${user}\r\ncontent-type: ${type}\r\ncontent-length: 0\r\n\r\n`,
      ),
      /^HTTP\/1\.1 404 /,
    )
  assert.equal(emulator.received().length, before)

  // A user's request and a visitor's over one connection: the second one brings no token along.
  const get = (more: string, end: string) =>
    `GET ${DOCUMENTS}/kc_open/a HTTP/1.1\r\nhost: ${FIRESTORE}\r\nconnection: ${end}\r\n${more}\r\n`
  await at(get(`authorization: ${user}\r\n`, 'keep-alive') + get('', 'close'))
  const [first, second] = emulator.received().slice(before)
  assert.ok(first?.authorization !== undefined && second !== undefined)
  assert.equal(second.authorization, undefined)
  assert.ok(!lab.log.join('\n').includes('eyJ'), 'the log holds no token')
})

test('two made-up tokens of the same account are refused alike, as the check of a script login needs it', async t => {
  const { both, user, lab } = await startLab(t)
  const [header, payload] = user.slice('Bearer '.length).split('.')
  const whole = randomBytes(256).toString('base64url')
  // The last character of 256 bytes holds two bits of them and four that a whole text leaves at zero.
  const cut = `${whole.slice(0, -1)}${whole.endsWith('B') ? 'C' : 'B'}`
  const statuses = []
  for (const signature of [whole, cut]) {
    const authorization = `authorization: Bearer ${header}.${payload}.${signature}`
    const { plain } = await both(`GET ${DOCUMENTS}/kc_open/a`, [authorization])
    assert.deepEqual(plain.asked, [], 'neither goes on')
    statuses.push(plain.status)
  }
  assert.equal(statuses[0], statuses[1], 'refused in two ways')
  // What Kovo sends itself: one answer for all of them, the recorded one for a token that nobody signed.
  const own = { path: `${DOCUMENTS}/kc_open/a`, port: lab.started.plainPort }
  const answers = new Map<number, number>()
  for (let sent = 0; sent < 400; sent += 1) {
    const authorization = `Bearer ${madeUpAccountValue(user.slice('Bearer '.length))}`
    const { status } = await fetch(`http://127.0.0.1:${own.port}${own.path}`, {
      headers: { authorization },
    })
    answers.set(status, (answers.get(status) ?? 0) + 1)
  }
  assert.deepEqual([...answers], [[403, 400]])
})
