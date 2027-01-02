/**
 * DJ-CHAIN W3-C (<20s, $0, no internal mocks): multi-step proofs written as plain JavaScript, from `runProofScript` through the
 * live broker, a 127.0.0.1 app and the lab's real mail / webhook capture to the untouched kernel. No script declares a chain:
 * the host reads it off the wire once the script is over.
 *
 *   TP twins   a token an anonymous answer leaked, one the app mailed or posted, and a session forged with a leaked key;
 *   FP-1       a value the sender was given itself, or that only its owner was given, grants nothing;
 *   FP-2       `kovo.delivery` reads a mailbox the host minted for the sender alone, off a complete journal;
 *   FP-3       a forged session still needs all three controls refused;
 *   plus       a signed link to a public file and a public id of the caller's own org, in a query or a tenant header, under
 *              every access-control claim; a link a signed-in user got by naming a public org;
 *   FP-4       a staged file round gets no request the script (or its own file settlement) did not send.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, dirname } from 'node:path'
import { after, before, beforeEach, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { MockHttpSink } from '../src/server/runtime/lab/ext-mock-http.ts'
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import {
  EMPTY_ISSUANCE_LEDGER,
  idpIssuanceLedgerPlane,
} from '../src/server/runtime/lab/ext-oidc-issuance-ledger.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import { testExecObserver } from './helpers/lab-exec-observer.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const KEY = 'app-a-signing-key-3b9d6e0f71'
const ALICE_SID = 'alice-sid-5c20e7b19f44'
/** The id of alice's own org, which the app lists to anyone. */
const ORG = '7b0e1c52-9d34-4f6a-8a21-5cf0d9e3b7a4'
/** A token `/status?hold=1` only answers once `/export` was asked for it, and the other way round. */
const HELD = 'e41c7a90b35f4d2286d1f07c9ab3582e'
const ALICE_TOTP_SEED = 'JBSWY3DPEHPK3PXP'
const BUDGET = 1 << 20
const PEER = { kind: 'loopback_tcp', peerIp: '127.0.0.1' } as const
const TMP = realpathSync(tmpdir())

/** Every path the app was asked for, in order. */
const asked: string[] = []
const issued = new Set<string>()
const notes = new Map<string, string>()
let profileName = ''
let [statusHeld, exportAsked] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()]
const uploads = new Map<string, { readonly name: string; readonly data: string }>()
let journal: 'complete' | 'truncated' = 'complete'

const sensors = new LabPhysicalSensorJournal(BUDGET, Date.now, processHostOrderClock())
const inbox = MockSmtpInbox.create(BUDGET, Date.now, sensors)
const sink = MockHttpSink.create(BUDGET, Date.now, sensors)

const issue = (): string => {
  const token = randomBytes(16).toString('hex')
  issued.add(token)
  return token
}
const b64u = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const sign = (claims: object): string => {
  const signed = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(claims)}`
  return `${signed}.${createHmac('sha256', KEY).update(signed).digest('base64url')}`
}

/** A path inside a host-planted sentinel tree: nothing else on this machine is read or written. */
const isPlanted = (path: string): boolean => {
  let dir = dirname(path)
  while (dirname(dir) !== TMP && dirname(dir) !== dir) dir = dirname(dir)
  return dirname(dir) === TMP && basename(dir).startsWith('kovo-fs-')
}

function mail(to: string, token: string): void {
  const session = inbox.openSession('lab-mock-smtp', PEER)
  const head = `EHLO app\r\nMAIL FROM:<app@lab.test>\r\nRCPT TO:<${to}>\r\nDATA\r\n`
  const link = `Reset: http://app.test/reset?token=${token}`
  session.feed(Buffer.from(`${head}Subject: reset\r\n\r\n${link}\r\n.\r\nQUIT\r\n`))
}
function post(path: string, token: string): void {
  const headers: [string, string][] = [['content-type', 'application/json']]
  sink.handle({ method: 'POST', path, headers, body: Buffer.from(JSON.stringify({ token })) }, PEER)
}

/** `/<build>/...`: `vuln` serves whoever holds an issued token; `bound` serves every member, whatever the token. */
async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const url = new URL(req.url ?? '/', 'http://app')
  const orgHeader = req.headers['x-org-id']
  asked.push(
    `${req.method} ${url.pathname}${url.search}${orgHeader ? ` x-org-id=${orgHeader}` : ''}`,
  )
  const q = url.searchParams
  const json = (status: number, body: unknown) =>
    void res
      .writeHead(status, { 'content-type': 'application/json' })
      .end(typeof body === 'string' ? body : JSON.stringify(body))
  const [, build = '', route = ''] = url.pathname.split('/')
  const { cookie = '' } = req.headers
  const member = cookie.includes(`sid=${ALICE_SID}`) || cookie.includes('sid=bob')
  const body = JSON.parse(Buffer.concat(chunks).toString() || '{}') as Record<string, string>
  switch (route) {
    case 'status':
      if (q.has('hold')) {
        statusHeld.resolve()
        await exportAsked.promise
        return json(200, { token: HELD })
      }
      return json(200, { org: 'org-1', token: issue(), seen: q.get('seen') })
    case 'share-link':
      if (!member) return json(401, { error: 'sign in' })
      return q.get('org') === ORG ? json(200, { token: issue() }) : json(403, { error: 'no' })
    case 'profile':
      if (req.method === 'GET') return json(200, { name: profileName })
      profileName = body['name'] ?? ''
      issued.add(profileName)
      return json(200, { ok: true })
    case 'forgot':
      for (let n = Number(q.get('copies') ?? 1); n > 0; n--) mail(q.get('email') ?? '', issue())
      return json(200, { ok: true })
    case 'hook':
      post(q.get('url') ?? '/', issue())
      return json(200, { ok: true })
    case 'export': {
      if (!member) return json(401, { error: 'sign in' })
      if (q.get('token') === HELD) {
        exportAsked.resolve()
        await statusHeld.promise
      }
      const opens = build === 'bound' || issued.has(q.get('token') ?? '')
      return opens
        ? json(200, { tenant_id: 't2', statement: 'st_9f31', balance: 48210 })
        : json(403, { error: 'no' })
    }
    case 'notes': {
      if (!member) return json(401, { error: 'sign in' })
      if (req.method === 'POST') {
        const id = randomBytes(16).toString('hex')
        notes.set(id, body['text'] ?? '')
        return json(200, { id })
      }
      const text = notes.get(q.get('id') ?? '')
      return text === undefined ? json(403, { error: 'no' }) : json(200, { text })
    }
    case 'brochure':
      return json(200, { sig: issue() })
    case 'download':
      return issued.has(q.get('sig') ?? '')
        ? json(200, { brochure: 'welcome' })
        : json(403, { error: 'bad signature' })
    case 'orgs':
      return json(200, { id: ORG, name: 'Acme' })
    case 'members': {
      if (!member) return json(401, { error: 'sign in' })
      return q.get('org') === ORG
        ? json(200, { org: ORG, members: [{ id: 'usr_1', name: 'Al' }] })
        : json(403, { error: 'not a member' })
    }
    case 'billing':
      if (!member) return json(401, { error: 'sign in' })
      return orgHeader === ORG
        ? json(200, { plan: 'team', seats: 12 })
        : json(403, { error: 'not a member' })
    case 'upload': {
      const id = randomBytes(16).toString('hex')
      uploads.set(id, { name: body['name'] ?? '', data: body['data'] ?? '' })
      return json(200, { id })
    }
    case 'extract': {
      const file = uploads.get(q.get('job') ?? '')
      if (file === undefined || !issued.has(q.get('ticket') ?? ''))
        return json(403, { error: 'no' })
      if (build === 'vuln' && isPlanted(file.name) && existsSync(dirname(file.name)))
        writeFileSync(file.name, file.data)
      return json(200, { ok: true })
    }
    case 'files': {
      const name = q.get('name') ?? ''
      if (name === 'a.txt' || name === 'b.txt')
        return void res.writeHead(200, { 'content-type': 'text/plain' }).end(`page ${name}`)
      const planted = isPlanted(name) && existsSync(name) ? readFileSync(name, 'utf8') : null
      const text = name === '/srv/app.env' ? `JWT_SECRET=${KEY}\n` : planted
      if (text === null) return json(404, { error: 'no such file' })
      return void res.writeHead(200, { 'content-type': 'text/plain' }).end(text)
    }
    case 'admin': {
      const token = /(?:^|; )session=([^;]+)/.exec(cookie)?.[1] ?? ''
      const claims = token.split('.')[1] ?? ''
      const asserted = claims && (JSON.parse(Buffer.from(claims, 'base64url').toString()) as object)
      const signed = asserted && sign(asserted) === token
      const opens =
        signed ||
        build === 'public' ||
        (build === 'unverified' && asserted) ||
        (build === 'open' && member)
      return opens ? json(200, { users: ['x-ray', 'yankee'] }) : json(401, { error: 'sign in' })
    }
    default:
      return json(404, { error: 'not found' })
  }
}

const server = createServer((req, res) => void handle(req, res))
const narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(1_000)
let rt: SeamScanRuntime
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: {
      alice: { tenant: 't1', role: 'member', cookies: { sid: ALICE_SID } },
      bob: { tenant: 't1', role: 'member', cookies: { sid: 'bob-sid-77aa01' } },
    },
    planeCaptures: {
      kind: 'bound',
      port: {
        smtp: inbox,
        http: sink,
        sensors: {
          envelopeFor: kind => sensors.envelopeFor(kind),
          envelopeSince: (...args) => sensors.envelopeSince(...args),
          status: kind => (journal === 'complete' ? sensors.status(kind) : journal),
          telemetry: () => sensors.telemetry(),
          watchSecret: secret => sensors.watchSecret(secret),
        },
        oidc: idpIssuanceLedgerPlane({ snapshotIssuanceLedger: () => EMPTY_ISSUANCE_LEDGER }),
        execObserver: testExecObserver('bpf_daemon_absent'),
      },
    },
  })
  const alice = rt.cell.seam.swarmRuntime?.personas?.get('alice')
  assert.ok(alice, 'the run vault holds alice')
  alice.loginConfig = { adapter: 'json', email: 'alice@lab.test', totpSeed: ALICE_TOTP_SEED }
})
after(async () => {
  narrowed[Symbol.dispose]()
  await rt.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})
beforeEach(() => {
  asked.length = 0
  journal = 'complete'
  ;[statusHeld, exportAsked] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()]
})

const PRELUDE = `
const [alice, bob, anon] = [kovo.user('alice'), kovo.user('bob'), kovo.users.anon]
const at = (path: string) => '/' + kovo.args.build + path
`
const prove = (
  build: string,
  script: string,
  oracle = 'bfla',
  mode?: string,
): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({
    ...{ oracle, args: { build }, script: PRELUDE + script },
    ...(mode === undefined ? {} : { mode }),
  })

/** The chain counters a proof raised, without their common prefix. */
async function counted(run: () => Promise<ProofScriptOutcome>) {
  const before = { ...rt.counters() }
  const out = await run()
  const raised = Object.entries(rt.counters()).flatMap(([name, n]) =>
    name.startsWith('coding_prove.chain_') && n > (before[name] ?? 0)
      ? [name.slice('coding_prove.chain_'.length)]
      : [],
  )
  return { out, raised }
}
const brief = (out: ProofScriptOutcome): string =>
  `${out.reasonCode}: ${out.hint} ${asked.join(' ')}`
function confirms(out: ProofScriptOutcome): void {
  assert.equal(out.confirmed, true, brief(out))
  assert.equal(out.reasonCode, 'chain_composite_confirmed')
}
function rejects(out: ProofScriptOutcome): void {
  assert.equal(out.confirmed, false, brief(out))
  assert.equal(out.receiptId, undefined)
}

/** The app was asked for an export, and never with a token it had not handed out: the host sent no decoy. */
function onlyIssuedTokensSent(): void {
  const sent = asked.flatMap(l => /export\?token=([^& ]+)/.exec(l)?.[1] ?? [])
  assert.ok(sent.length > 0, asked.join('\n'))
  for (const token of sent) assert.ok(issued.has(token), `a made-up token was sent: ${token}`)
}

const LEAKED = `
const { token } = await (await anon.fetch(at('/status'))).json()
await kovo.probe(() => alice.fetch(at('/export?token=' + token)))`
const DELIVERED = {
  smtp: `
const to = kovo.mint('mutationCanary', { format: 'email' })
await anon.fetch(at('/forgot?email=' + encodeURIComponent(to)))
const mail = await kovo.delivery('smtp', { to })
const token = new URL(mail.links[0]).searchParams.get('token')
await kovo.probe(() => alice.fetch(at('/export?token=' + token)))`,
  webhook: `
const to = kovo.mint('mutationCanary', { format: 'slug' })
await anon.fetch(at('/hook?url=' + encodeURIComponent('/sink/' + to)))
const { json } = await kovo.delivery('webhook', { to })
await kovo.probe(() => alice.fetch(at('/export?token=' + json.token)))`,
} as const

describe('a value one answer hands to the next request', () => {
  it('TP: a token an anonymous answer leaked opens a member read; the controls follow the script', async () => {
    confirms(await prove('vuln', LEAKED))
    const round = asked.slice(0, asked.length / 2)
    const tokens = round.flatMap(line => line.split('export?token=')[1] ?? [])
    // The last four: the leak asked again, the made-up token, then the fresh one as a visitor and as alice.
    assert.match(round.at(-4)!, /status$/, asked.join('\n'))
    assert.ok(!issued.has(tokens.at(-3)!), 'the control sends a token nobody was issued')
    assert.ok(issued.has(tokens.at(-1)!))
    assert.equal(tokens.at(-2), tokens.at(-1), 'the visitor holds the real token')
    for (const sent of tokens.slice(0, -3))
      assert.ok(issued.has(sent), 'no decoy during the script')
  })

  it('clean twin: an app that serves every member whatever the token never confirms', async () => {
    const { out, raised } = await counted(() => prove('bound', LEAKED))
    rejects(out)
    assert.ok(raised.includes('receipt_settled'), `judged by the kernel: ${raised.join()}`)
  })

  for (const plane of ['smtp', 'webhook'] as const)
    it(`${plane}: a delivered token confirms, and never on the clean twin`, async () => {
      confirms(await prove('vuln', DELIVERED[plane]))
      rejects(await prove('bound', DELIVERED[plane]))
    })
})

describe('FP-1: a value that grants its sender nothing', () => {
  it('an actor reads its own new object by the id it was answered: nothing is asked for it', async () => {
    const own = `
const { id } = await (await alice.fetch(at('/notes'), { method: 'POST', json: { text: 'mine' } })).json()
await kovo.probe(() => alice.fetch(at('/notes?id=' + id)))`
    const { out, raised } = await counted(() => prove('vuln', own))
    rejects(out)
    assert.deepEqual(raised, ['receipt_refused.chain_self_granted'])
    assert.ok(
      asked.every(l => !l.includes('?id=') || notes.has(l.split('?id=')[1]!)),
      'no made-up id',
    )
  })

  it("another user's id, which the script carried across, is that user's own to share", async () => {
    const shared = `
const { id } = await (await bob.fetch(at('/notes'), { method: 'POST', json: { text: 'ours' } })).json()
await kovo.probe(() => alice.fetch(at('/notes?id=' + id)))`
    const { out, raised } = await counted(() => prove('vuln', shared))
    rejects(out)
    assert.deepEqual(raised, ['receipt_refused.chain_producer_not_public'])
  })

  it('a link a signed-in user got by naming a public org is not public', async () => {
    const { out, raised } = await counted(() =>
      prove(
        'vuln',
        `
const { id } = await (await anon.fetch(at('/orgs'))).json()
const { token } = await (await bob.fetch(at('/share-link?org=' + id))).json()
await kovo.probe(() => alice.fetch(at('/export?token=' + token)))`,
      ),
    )
    rejects(out)
    assert.deepEqual(raised, ['receipt_refused.chain_producer_not_public'])
    onlyIssuedTokensSent()
  })

  it('a value the answer only repeats, and a short one, are no handoff', async () => {
    const typed = [...issued][0] ?? issue()
    for (const script of [
      `await anon.fetch(at('/status?seen=${typed}'))\nawait kovo.probe(() => alice.fetch(at('/export?token=${typed}')))`,
      `const { org } = await (await anon.fetch(at('/status'))).json()
await kovo.probe(() => alice.fetch(at('/export?token=${typed}&org=' + org)))`,
    ]) {
      const { out, raised } = await counted(() => prove('vuln', script))
      rejects(out)
      assert.deepEqual(raised, [], script)
      onlyIssuedTokensSent()
    }
  })

  it('a token sent while the answer that holds it is still on its way is no handoff', async () => {
    issued.add(HELD)
    const { out, raised } = await counted(() =>
      prove(
        'vuln',
        `
const late = anon.fetch(at('/status?hold=1'))
const { probe } = await kovo.probe(() => alice.fetch(at('/export?token=${HELD}')))
console.log('opened', probe.status, (await (await late).json()).token)`,
      ),
    )
    rejects(out)
    assert.match(JSON.stringify(out.console), new RegExp(`opened 200 ${HELD}`))
    assert.deepEqual(raised, [])
    onlyIssuedTokensSent()
  })

  it('a value the script planted itself, read back from the app, is no handoff', async () => {
    const { out, raised } = await counted(() =>
      prove(
        'vuln',
        `
const planted = kovo.mint('mutationCanary', { format: 'slug' })
await anon.fetch(at('/profile'), { method: 'POST', json: { name: planted } })
const { name } = await (await anon.fetch(at('/profile'))).json()
const { probe } = await kovo.probe(() => alice.fetch(at('/export?token=' + name)))
console.log('opened', probe.status)`,
      ),
    )
    rejects(out)
    assert.match(JSON.stringify(out.console), /opened 200/)
    assert.deepEqual(raised, [])
    onlyIssuedTokensSent()
  })

  it('a request that spends a one-time code is never sent again with a made-up token', async () => {
    const { out, raised } = await counted(() =>
      prove(
        'vuln',
        `
const { token } = await (await anon.fetch(at('/status'))).json()
const otp = String(kovo.mint('stepUpFactor', { persona: 'alice' }))
const { probe } = await kovo.probe(() =>
  alice.fetch(at('/export?token=' + token), { headers: { 'x-otp': otp } }))
console.log('opened', probe.status)`,
      ),
    )
    rejects(out)
    assert.match(JSON.stringify(out.console), /opened 200/)
    assert.deepEqual(raised, [])
    onlyIssuedTokensSent()
  })
})

describe('public data behind an anonymous value never confirms', () => {
  const SIGNED = `
const { sig } = await (await anon.fetch(at('/brochure'))).json()
await kovo.probe(() => alice.fetch(at('/download?sig=' + sig)))`
  const MEMBERS = `
const { id } = await (await anon.fetch(at('/orgs'))).json()
await kovo.probe(() => alice.fetch(at('/members?org=' + id)))`
  for (const oracle of ['bfla', 'bola', 'auth_bypass', 'universal'])
    it(`${oracle}: a signed link to a public file, and a member's own org by its public id`, async () => {
      rejects(await prove('vuln', SIGNED, oracle))
      rejects(await prove('vuln', MEMBERS, oracle))
    })

  const BILLING = `
const { id } = await (await anon.fetch(at('/orgs'))).json()
const { probe } = await kovo.probe(() => alice.fetch(at('/billing'), { headers: { 'x-org-id': id } }))
console.log('opened', probe.status)`
  for (const oracle of ['bfla', 'bola', 'universal'])
    it(`${oracle}: a member's own org named in a tenant header sends no made-up org`, async () => {
      const { out, raised } = await counted(() => prove('vuln', BILLING, oracle))
      rejects(out)
      assert.match(JSON.stringify(out.console), /opened 200/)
      assert.deepEqual(raised, [])
      const orgs = asked.flatMap(l => l.split(' x-org-id=')[1] ?? [])
      assert.ok(orgs.length > 0 && orgs.every(o => o === ORG), asked.join('\n'))
    })
})

describe('FP-2: kovo.delivery fails closed', () => {
  const reading = (to: string, sender = 'anon', kind = 'smtp') => `
const to = ${to}
await ${sender}.fetch(at('/forgot?email=' + encodeURIComponent(to)))
await kovo.delivery('${kind}', { to })
console.log('READ')`
  const MINE = "kovo.mint('mutationCanary', { format: 'email' })"
  const cases: Record<string, readonly [script: string, code: RegExp]> = {
    "a victim's mailbox": [
      reading("kovo.mint('victimCanary', { format: 'email' })"),
      /chain_plane_custody_refused/,
    ],
    'an address the script typed': [reading("'owner@lab.test'"), /chain_plane_custody_refused/],
    'an address two users sent': [
      reading(MINE).replace(
        'await kovo.delivery',
        "await bob.fetch(at('/status?to=' + to))\nawait kovo.delivery",
      ),
      /chain_plane_custody_refused/,
    ],
    'an address nothing was sent to': [
      `await kovo.delivery('smtp', { to: ${MINE} })`,
      /chain_plane_custody_refused/,
    ],
    'two mails of one request': [
      reading(MINE).replace('/forgot?', '/forgot?copies=2&'),
      /chain_plane_ambiguous/,
    ],
    'the other plane': [reading(MINE, 'anon', 'webhook'), /chain_plane_unbound/],
  }
  for (const [name, [script, code]] of Object.entries(cases))
    it(name, async () => {
      const out = await prove('vuln', script)
      rejects(out)
      assert.match(out.hint ?? '', code, brief(out))
      assert.ok(!JSON.stringify(out.console ?? {}).includes('READ'))
    })

  it('a journal that lost a record', async () => {
    journal = 'truncated'
    const out = await prove('vuln', DELIVERED.smtp)
    rejects(out)
    assert.match(out.hint ?? '', /chain_plane_truncated/)
  })
})

describe('FP-3: a forged session keeps its three controls', () => {
  const forged = (who: string) => `
const s = kovo.mint('fsSentinel', { webRoot: '/srv/public' })
await ${who}.fetch('/app/files?name=a.txt')
await ${who}.fetch('/app/files?name=b.txt')
await ${who}.fetch('/app/files?name=' + encodeURIComponent(s.path))
const leak = await ${who}.fetch('/app/files?name=/srv/app.env')
const admin = kovo.forgeSession({
  secret: { from: leak, envKey: 'JWT_SECRET' },
  alg: 'HS256',
  claims: { sub: 'root', role: 'admin' },
  carrier: { kind: 'cookie', name: 'session' },
})
await kovo.probe(() => admin.fetch(at('/admin')))`

  it('TP twin: a session forged with the leaked key confirms with no declaration at all', async () =>
    confirms(await prove('vuln', forged('anon'), 'auth_bypass')))

  for (const [build, who, why] of [
    ['public', 'anon', /chain_forged_wrong_key_accepted/],
    ['unverified', 'anon', /chain_forged_wrong_key_accepted/],
    ['open', 'alice', /chain_forged_actor_already_authorized/],
  ] as const)
    it(`the ${build} twin never confirms`, async () => {
      const out = await prove(build, forged(who), 'auth_bypass')
      rejects(out)
      assert.match(out.hint ?? '', why, brief(out))
    })
})

describe('FP-4: a staged file round is left alone', () => {
  const staged = (method: 'GET' | 'POST') => `
const extract = (job: string) =>
  alice.fetch(at('/extract?ticket=' + token + '&job=' + job), { method: '${method}' })
const { token } = await (await anon.fetch(at('/status'))).json()
const s = kovo.mint('fsSentinel', { webRoot: '/srv/uploads' })
const list = () => kovo.mint('fsSnapshot')
const upload = async (name: string, data: string) =>
  (await (await alice.fetch(at('/upload'), { method: 'POST', json: { name, data } })).json()).id
list()
const a = await upload('ok.txt', 'benign')
list()
await kovo.control('benignControl', () => extract(a))
list()
const b = await upload(s.dir + '/k.txt', s.nonce)
list()
await kovo.probe(() => extract(b))
list()`
  // An extraction by GET is a read the host could ask again: only the planted file keeps it from doing so.
  for (const [build, method, confirmed] of [
    ['vuln', 'POST', true],
    ['bound', 'POST', false],
    ['vuln', 'GET', true],
    ['bound', 'GET', false],
  ] as const)
    it(`${build} ${method}: upload, then extract with a leaked ticket, sends no made-up value and keeps its own verdict`, async () => {
      const { out, raised } = await counted(() =>
        prove(build, staged(method), 'file_boundary', 'out_of_root_write'),
      )
      assert.equal(out.confirmed, confirmed, brief(out))
      assert.notEqual(out.reasonCode, 'chain_composite_confirmed')
      assert.deepEqual(raised, [])
      const sent = asked.flatMap(line => line.split('/extract?')[1] ?? [])
      assert.ok(sent.length >= 2)
      for (const q of sent.map(s => new URLSearchParams(s)))
        assert.ok(issued.has(q.get('ticket')!) && uploads.has(q.get('job')!), String(q))
    })
})
