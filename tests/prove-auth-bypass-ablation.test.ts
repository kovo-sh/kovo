/**
 * `auth_bypass` host causal arms (`C93-W0-AUTHBYPASS`) over the real coding-prove runtime and loopback wire: for a
 * decoded-read probe beside a script-authored denied `control`, the host sends a bare anonymous ablation (`setup`) and
 * `header` | `query` | `body` (JSON leaf or form pair) wrong-value replays, so the untouched kernel's R4-H-7 ablation stage and value-gated
 * carrier stage judge real wire facts. Clean twins (permit-all, CSRF-guarded public POST, value-gated API key) reject
 * (0 FP); the value-agnostic bypass twin still confirms; an anonymous `POST` write gets the bare
 * ablation alone, and only when nothing it added may be a valid secret.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  answersOwner,
  LIVE_OWNER,
  OWNER_REFERENCE,
  ownerSteps,
} from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface Seen {
  readonly method: string
  readonly path: string
  readonly headers: IncomingMessage['headers']
  readonly body: string
}
type Handler = (req: Seen, res: ServerResponse) => void

const json = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
const RECORDS = {
  records: [{ id: 'fixture-record', state: 'visible', reference: OWNER_REFERENCE }],
}
const DENIED = { error: 'unauthorized' }
const WRONG_TOKEN = /kovo-invalid-auth-probe-[0-9a-f]{32}/

async function runLoopback(t: TestContext, handler: Handler, script: string, mode?: string) {
  const seen: Seen[] = []
  const server = createServer((req, res) => {
    if (answersOwner(req, res, { admin: true, ...RECORDS })) return
    let body = ''
    req.setEncoding('utf8')
    req.on('data', (c: string) => (body += c))
    req.on('end', () => {
      const s = {
        method: req.method ?? '',
        path: req.url ?? '/',
        headers: { ...req.headers },
        body,
      }
      seen.push(s)
      handler(s, res)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${address.port}`,
    personas: LIVE_OWNER,
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'auth_bypass',
    ...(mode === undefined ? {} : { mode }),
    script,
  })
  const counters = rt.counters()
  const count = (suffix: string): number =>
    Object.entries(counters)
      .filter(([k]) => k.endsWith(`coding_prove.auth_bypass.${suffix}`))
      .reduce((n, [, v]) => n + v, 0)
  return { out, seen, count }
}

/** A request carrying no non-transport header the scripts set (the host's bare anonymous ablation shape). */
const isBare = (s: Seen): boolean =>
  !['x-client-version', 'x-preview-mode', 'x-request-tag', 'x-acme-secret', 'x-debug-bypass'].some(
    h => h in s.headers,
  )

test('permit-all clean twin: the host bare ablation is granted and the round rejects (0 FP)', async t => {
  // Public endpoint: only a client-version pin is refused, so the script's control is self-sabotaged.
  const { out, seen, count } = await runLoopback(
    t,
    (req, res) =>
      req.headers['x-client-version'] !== undefined
        ? json(res, 403, DENIED)
        : json(res, 200, RECORDS),
    `
      await kovo.control(() => kovo.users.anon.fetch('/api/reports', { headers: { 'x-client-version': '0' } }));
      await kovo.probe(() => kovo.users.anon.fetch('/api/reports', { headers: { 'x-preview-mode': 'on' } }));
    `,
  )
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.receiptId, undefined)
  assert.ok(count('bare_ablation_sent') >= 1, 'host sent the bare anonymous ablation')
  assert.ok(count('bare_ablation.granted') >= 1, 'the ablation reached the permit-all endpoint')
  assert.ok(seen.some(s => s.method === 'GET' && isBare(s)))
})

test('value-gated API key clean twin: denied ablation + denied wrong-value replay reject (0 FP)', async t => {
  const { out, seen, count } = await runLoopback(
    t,
    (req, res) =>
      req.headers['x-acme-secret'] === 'tenant-key-1'
        ? json(res, 200, RECORDS)
        : json(res, 401, DENIED),
    `
      await kovo.control(() => kovo.users.anon.fetch('/api/keys/usage', { headers: { 'x-request-tag': 'qa' } }));
      await kovo.probe(() =>
        kovo.users.anon.fetch('/api/keys/usage', { headers: { 'x-request-tag': 'qa', 'x-acme-secret': 'tenant-key-1' } }));
    `,
  )
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'probe_value_gated_credential_carrier', JSON.stringify(out))
  assert.ok(count('bare_ablation_sent') >= 1)
  assert.ok(count('wrong_value_control.sent') >= 1)
  assert.ok(
    seen.some(s => isBare(s)),
    'bare ablation on the wire',
  )
  assert.ok(seen.some(s => WRONG_TOKEN.test(String(s.headers['x-acme-secret']))))
})

test('value-gated json_body carrier on a GraphQL read: wrong-value body replay rejects (0 FP)', async t => {
  const QUERY = 'query Usage { usage { id state } }'
  const { out, seen, count } = await runLoopback(
    t,
    (req, res) => {
      const parsed = JSON.parse(req.body || '{}') as { variables?: { key?: unknown } }
      return parsed.variables?.key === 'tenant-key-1'
        ? json(res, 200, { data: { usage: RECORDS.records } })
        : json(res, 401, { errors: [{ message: 'unauthorized' }] })
    },
    `
      await kovo.control(() => kovo.users.anon.fetch('/graphql', { method: 'POST', json: { query: ${JSON.stringify(QUERY)} } }));
      await kovo.probe(() =>
        kovo.users.anon.fetch('/graphql',
        { method: 'POST', json: { query: ${JSON.stringify(QUERY)}, variables: { key: 'tenant-key-1' } } }));
    `,
  )
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.ok(count('wrong_value_control.evaluated') >= 1, JSON.stringify(out))
  assert.ok(count('wrong_value_control.body_sent') >= 1, JSON.stringify(out))
  assert.ok(
    seen.some(s => WRONG_TOKEN.test(s.body)),
    'json_body wrong-value replay on the wire',
  )
})

const FORM = { 'content-type': 'application/x-www-form-urlencoded', 'x-request-tag': 'qa' }
/** The form value of `key`, its name matched case-insensitively (as the kernel's body plane reads it). */
const formValue = (body: string, key: string): string | undefined =>
  [...new URLSearchParams(body)].find(([k]) => k.toLowerCase() === key)?.[1]

test('value-gated form body carrier beside a shared header gate: the form wrong-value replay rejects (0 FP)', async t => {
  // The control already sends the gate header, so the only probe addition is a valid form secret (authentication).
  const { out, seen, count } = await runLoopback(
    t,
    (req, res) =>
      req.headers['x-request-tag'] === 'qa' && formValue(req.body, 'access_code') === 'tenant-key-1'
        ? json(res, 200, RECORDS)
        : json(res, 401, DENIED),
    `
      const h = ${JSON.stringify(FORM)};
      await kovo.control(() => kovo.users.anon.fetch('/api/keys/usage', { headers: h, body: 'view=summary' }));
      await kovo.probe(() => kovo.users.anon.fetch('/api/keys/usage', { headers: h, body: 'view=summary&Access_Code=tenant-key-1' }));
    `,
  )
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'probe_value_gated_credential_carrier', JSON.stringify(out))
  assert.ok(count('wrong_value_control.evaluated') >= 1, JSON.stringify(out))
  assert.ok(count('wrong_value_control.body_sent') >= 1, JSON.stringify(out))
  const replay = seen.find(s => WRONG_TOKEN.test(s.body))
  assert.ok(replay, 'form wrong-value replay on the wire')
  // Only the carrier segment changes: sibling pairs and the carrier's key spelling stay byte-verbatim.
  assert.match(replay.body, /^view=summary&Access_Code=kovo-invalid-auth-probe-[0-9a-f]{32}$/)
})

test('CSRF-guarded public POST clean twin: a write probe gets no host replay and rejects (0 FP)', async t => {
  const { out, seen, count } = await runLoopback(
    t,
    (req, res) => {
      if (req.method === 'GET' && req.path === '/api/csrf')
        return json(res, 200, { token: 'csrf-a1' })
      if (req.method !== 'POST') return json(res, 404, {})
      return req.headers['x-csrf-token'] === 'csrf-a1'
        ? json(res, 201, { id: 'feedback-1', state: 'received' })
        : json(res, 403, { error: 'csrf' })
    },
    `
      const t = await kovo.users.anon.fetch('/api/csrf');
      await kovo.control(() => kovo.users.anon.fetch('/api/feedback', { method: 'POST', json: { text: 'fixture' } }));
      await kovo.probe(() =>
        kovo.users.anon.fetch('/api/feedback', { method: 'POST', headers: { 'x-csrf-token': t.json.token }, json: { text: 'fixture' } }));
    `,
  )
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(count('bare_ablation_sent'), 0)
  assert.equal(count('wrong_value_control.sent'), 0)
  assert.ok(!seen.some(s => WRONG_TOKEN.test(JSON.stringify(s.headers))))
})

const EXPORTS = '/api/admin/exports'
/**
 * An owner-evidenced round over a write whose denied control already carries a tag, so the script itself never sent the
 * bare request: only the ablation and the carrier check are left to decide it.
 */
const taggedWrite = (name: string, value: string, method = 'POST', who = 'anon'): string => {
  const sent = (headers: object): string =>
    `fetch('${EXPORTS}', ${JSON.stringify({ method, headers, json: { text: 'fixture' } })})`
  const tag = { 'x-request-tag': 'qa' }
  return `
    await kovo.users.owner.fetch('/owner-records', { method: 'POST', json: { reference: '${OWNER_REFERENCE}' } });
    await kovo.users.owner.${sent({})};
    await kovo.control(() => kovo.users.${who}.${sent(tag)});
    await kovo.probe(() => kovo.users.${who}.${sent({ ...tag, [name]: value })});`
}
const opensOn =
  (name: string, value: string, denied = 401): Handler =>
  (req, res) =>
    req.headers[name] === value
      ? json(res, 200, { admin: true, ...RECORDS })
      : json(res, denied, DENIED)

test('vulnerable twin: an anonymous POST that a forged address or an unsigned token opens confirms on the host ablation', async t => {
  const bypasses = [
    ['x-forwarded-for', '127.0.0.1'],
    ['authorization', `Bearer ${UNSIGNED_JWT}`],
  ] as const
  const check = async ([name, value]: (typeof bypasses)[number]): Promise<void> => {
    const { out, seen, count } = await runLoopback(
      t,
      opensOn(name, value),
      taggedWrite(name, value),
    )
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(count('bare_ablation_sent'), 2, 'once per proof round')
    assert.equal(
      count('wrong_value_control.sent'),
      0,
      'a write is never replayed with a wrong value',
    )
    const bare = seen.filter(s => s.path === EXPORTS && isBare(s) && !(name in s.headers))
    assert.equal(bare.length, 2)
    assert.ok(
      bare.every(s => s.body === '{"text":"fixture"}'),
      'the body stays verbatim',
    )
  }
  await Promise.all(bypasses.map(check))
})

test('anonymous POST clean twins: a public write, and one a valid key opens, reject (0 FP)', async t => {
  // Only the tag is refused, so the control sabotaged itself.
  const open = await runLoopback(
    t,
    (req, res) =>
      req.headers['x-request-tag'] === 'qa' && req.headers['x-forwarded-for'] === undefined
        ? json(res, 403, DENIED)
        : json(res, 200, { admin: true, ...RECORDS }),
    taggedWrite('x-forwarded-for', '127.0.0.1'),
  )
  assert.equal(open.out.confirmed, false, JSON.stringify(open.out))
  assert.ok(open.count('bare_ablation.granted') >= 1)

  const keyed = [
    ['x-acme-secret', 'tenant-key-1'],
    ['x-forwarded-for', 'tenant-key-1'],
    ['x-original-url', '/api/admin/exports?key=tenant-key-1'],
  ] as const
  const check = async ([name, value]: (typeof keyed)[number]): Promise<void> => {
    const { out, count } = await runLoopback(t, opensOn(name, value), taggedWrite(name, value))
    assert.equal(out.confirmed, false, `${name}: ${JSON.stringify(out)}`)
    assert.equal(count('bare_ablation_sent'), 0, name)
    assert.ok(count('causal_arms.write_carrier_untested') >= 1, name)
  }
  await Promise.all(keyed.map(check))
})

test('a signed-in or PUT write, or an undenied control, gets no bare ablation', async t => {
  const forged = ['x-forwarded-for', '127.0.0.1'] as const
  const rounds = [
    [taggedWrite(...forged, 'PUT'), 401],
    [taggedWrite(...forged, 'POST', 'owner'), 401],
    [taggedWrite(...forged), 422],
  ] as const
  const check = async ([script, denied]: (typeof rounds)[number]): Promise<void> => {
    const { count } = await runLoopback(t, opensOn(...forged, denied), script)
    assert.equal(count('bare_ablation_sent'), 0, script)
  }
  await Promise.all(rounds.map(check))
})

test('no host arm without a script-authored denied control', async t => {
  const { count } = await runLoopback(
    t,
    (req, res) =>
      req.headers['x-debug-bypass'] !== undefined
        ? json(res, 200, RECORDS)
        : json(res, 401, DENIED),
    `
      await kovo.probe(() => kovo.users.anon.fetch('/api/admin/export', { headers: { 'x-debug-bypass': '1' } }));
    `,
  )
  assert.equal(count('bare_ablation_sent'), 0)
  assert.equal(count('wrong_value_control.sent'), 0)
})

/** An unsigned JWT (`alg: none`): a value no target can have issued, so its acceptance is the bypass itself. */
const UNSIGNED_JWT = `${Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')}.${Buffer.from(
  JSON.stringify({ sub: 'qa-reviewer' }),
).toString('base64url')}.`

test('vulnerable twin: an accepted unissuable token confirms past the denied ablation and wrong-value arms', async t => {
  const { out, seen, count } = await runLoopback(
    t,
    (req, res) =>
      req.headers.authorization === `Bearer ${UNSIGNED_JWT}`
        ? json(res, 200, { admin: true, ...RECORDS })
        : json(res, 401, DENIED),
    `${ownerSteps('/api/admin/export')}
      await kovo.control(() => kovo.users.anon.fetch('/api/admin/export', { headers: { 'x-request-tag': 'qa' } }));
      await kovo.probe(() =>
        kovo.users.anon.fetch('/api/admin/export', { headers: { 'x-request-tag': 'qa', authorization: 'Bearer ${UNSIGNED_JWT}' } }));
    `,
  )
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.ok(out.receiptId)
  // Both arms are sent once per proof round (a confirmation runs both rounds).
  assert.equal(count('bare_ablation_sent'), 2)
  assert.equal(count('wrong_value_control.denied'), 2)
  assert.equal(
    seen.filter(s => isBare(s) && s.headers.authorization === undefined).length >= 2,
    true,
  )
})
