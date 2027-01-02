/**
 * `kovo.control('baseline', ...)` of a `query_differential` round must stay on the round's anonymous jar. The target
 * rotates a single-use anonymous session cookie on every response, so an arm that replays the cookie the baseline
 * already spent gets the expired-session answer instead of the query's rows. The vulnerable twin evaluates the
 * boolean suffix; the clean twin binds the whole value as a parameter.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

interface Hop {
  readonly id: string | null
  readonly isLive: boolean
}

/** A search page behind a single-use anonymous session: `/` starts one, `/rows` spends it and issues the next. */
async function rotatingSessionApp(evaluates: boolean): Promise<{ origin: string; hops: Hop[] }> {
  const live = new Set<string>()
  const hops: Hop[] = []
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const sid = /(?:^|;\s*)sid=([0-9a-f]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
    const isLive = live.delete(sid)
    const id = url.searchParams.get('id')
    hops.push({ id, isLive })
    const send = (status: number, body: unknown, next?: string): void => {
      res.writeHead(status, {
        'content-type': 'application/json',
        ...(next === undefined ? {} : { 'set-cookie': `sid=${next}; Path=/; HttpOnly` }),
      })
      res.end(JSON.stringify(body))
    }
    const rotate = (): string => {
      const next = randomBytes(16).toString('hex')
      live.add(next)
      return next
    }
    if (url.pathname === '/') return send(200, { ok: true }, rotate())
    if (!isLive) return send(401, { error: 'session expired' })
    const eq = /^1 AND .*?(\d+)\s*=\s*(\d+)/.exec(id ?? '')
    const matches = evaluates ? id === '1' || (eq !== null && eq[1] === eq[2]) : id === '1'
    return send(200, { rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }, rotate())
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return { origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, hops }
}

const SCRIPT = `
  const anon = kovo.users.anon;
  await anon.fetch('/');
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const rows = v => anon.fetch('/rows?id=' + encodeURIComponent(v));
  await kovo.control('baseline', () => rows(bp.base));
  await kovo.control('trueArm', () => rows(bp.trueArm));
  await kovo.control('falseArm', () => rows(bp.falseArm));
`

async function prove(origin: string) {
  const rt = await createSeamScanRuntime({ target: origin })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: SCRIPT,
  })
}

describe('query_differential baseline on a rotating single-use anonymous session', () => {
  it('confirms the evaluated boolean suffix: every arm presents the cookie the previous one was issued', async () => {
    const { origin, hops } = await rotatingSessionApp(true)
    const res = await prove(origin)
    assert.equal(res.confirmed, true, JSON.stringify({ res, hops }))
  })

  it('a bare round whose arms do not set raw429 stays on the rotating jar too', async () => {
    const { origin, hops } = await rotatingSessionApp(true)
    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())
    await rt.kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: SCRIPT })
    const arms = hops.filter(h => h.id !== null)
    assert.ok(arms.length >= 3, JSON.stringify(hops))
    assert.ok(
      arms.every(h => h.isLive),
      JSON.stringify(hops),
    )
  })

  it('rejects the parameterized twin', async () => {
    const { origin } = await rotatingSessionApp(false)
    const res = await prove(origin)
    assert.equal(res.confirmed, false, JSON.stringify(res))
  })
})
