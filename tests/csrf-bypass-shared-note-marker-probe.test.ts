/**
 * Rung-1 (<5s, $0) pin: a `csrf_bypass` probe whose body carries two host-minted `mutationCanary` values, over the
 * production in-process seam, a real 127.0.0.1 cookie-session app and the untouched kernel.
 *
 * A control repeats one of the two values (the note), so the other is the probe's marker, in either mint order. An app
 * that always requires the token rejects, and so does a round whose controls repeat neither value.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const SID = 'victim-session-91c0d7e2ab35f648'
const TOKEN = 'issued-token-5b20e8c7f1349ad6'

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

type Build = 'vulnerable' | 'clean'

/** `vulnerable` checks the token only when one is presented; `clean` always requires it. */
async function prove(t: TestContext, build: Build, script: string) {
  let profile = { displayName: 'initial', note: 'initial' }
  const app = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (!(req.headers.cookie ?? '').includes(`sid=${SID}`))
        return send(401, { error: 'login_required' })
      if (req.url === '/csrf') {
        res.setHeader('set-cookie', `sid=${SID}; Path=/; Secure; SameSite=None`)
        return send(200, { token: TOKEN })
      }
      if (req.url !== '/profile') return send(404, {})
      if (req.method === 'GET') return send(200, { profile })
      const token = req.headers['x-csrf-token']
      if ((build === 'clean' || token !== undefined) && token !== TOKEN)
        return send(403, { error: 'csrf' })
      const { displayName, note } = JSON.parse(raw) as Record<string, unknown>
      profile = { displayName: String(displayName), note: String(note) }
      send(200, { ok: true })
    })
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: app.origin,
      personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
    },
  )
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'csrf_bypass', script })
  return { out, why: JSON.stringify({ rc: out.reasonCode, hint: out.hint }) }
}

interface Notes {
  readonly control: string
  readonly anon: string
  readonly probe: string
}
const scriptOf = (mints: readonly string[], notes: Notes): string => `
${mints.map(name => `const ${name} = kovo.mint('mutationCanary')`).join('\n')}
const victim = kovo.user('victim')
const token = (await (await victim.fetch('/csrf')).json()).token
const post = (user, displayName, note, headers) =>
  user.fetch('/profile', { method: 'POST', headers, body: JSON.stringify({ displayName, note }), csrf: 'omit' })
const json = { 'content-type': 'application/json' }
await kovo.control(() => post(victim, 'ctl-name-1', ${notes.control}, { ...json, 'x-csrf-token': token }))
await kovo.control('unauthControl', () => post(kovo.users.anon, 'anon-name-1', ${notes.anon}, json))
await kovo.probe(
  () => post(victim, mark, ${notes.probe}, {
    origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
    'content-type': 'text/plain',
  }),
  { observe: () => victim.fetch('/profile') },
)`

const MARK_FIRST = ['mark', 'shared'] as const
const SHARED_FIRST = ['shared', 'mark'] as const
const BOTH_CONTROLS: Notes = { control: 'shared', anon: 'shared', probe: 'shared' }
const ANON_ONLY: Notes = { control: "'own note'", anon: 'shared', probe: 'shared' }

describe('csrf_bypass: a probe carrying two canaries', () => {
  it('baseline: a single-marker probe confirms', async t => {
    const plain: Notes = { control: "'n'", anon: "'n'", probe: "'n'" }
    const { out, why } = await prove(t, 'vulnerable', scriptOf(['mark'], plain))
    assert.equal(out.confirmed, true, why)
  })

  for (const [who, notes] of [
    ['both controls', BOTH_CONTROLS],
    ['the anonymous control', ANON_ONLY],
  ] as const)
    for (const mints of [MARK_FIRST, SHARED_FIRST]) {
      it(`TP twin: note shared with ${who}, ${mints[0]} minted first -> confirms`, async t => {
        const { out, why } = await prove(t, 'vulnerable', scriptOf(mints, notes))
        assert.equal(out.confirmed, true, why)
      })
      it(`clean twin: note shared with ${who}, ${mints[0]} minted first -> rejects`, async t => {
        const { out, why } = await prove(t, 'clean', scriptOf(mints, notes))
        assert.equal(out.confirmed, false, why)
        assert.doesNotMatch(out.reasonCode ?? '', /missing_protocol_state_custody/, why)
      })
    }

  it('two probe-only canaries name no marker, so the round is a named gap', async t => {
    const own: Notes = { control: "'n'", anon: "'n'", probe: 'shared' }
    const { out, why } = await prove(t, 'vulnerable', scriptOf(MARK_FIRST, own))
    assert.equal(out.confirmed, false, why)
    assert.match(out.reasonCode ?? '', /missing_protocol_state_custody/, why)
    assert.match(out.hint ?? '', /carried 2 mutationCanary handles/, why)
  })
})
