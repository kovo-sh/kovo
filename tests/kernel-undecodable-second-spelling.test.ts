/**
 * @kernel A4: does a broken percent escape hide the second spelling of a value from a check that must find it?
 *
 *  - signed link (`kernel/support/hydrate-3.ts` `nestedReadings`), on a REAL proof host over a 127.0.0.1 app: the source
 *    request already carries the link, encoded inside a value that also has a broken escape. The answer only repeats it;
 *  - prerequisite (`kernel/support/protocol-state-prerequisite.ts` `prerequisiteRequestShape`): the recorded round of
 *    `tests/kernel-prerequisite-omission.test.ts`, with the prerequisite route re-spelled.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Reply = readonly [status: number, body: unknown]
type App = (method: string, url: URL, target: string) => Reply

/** One ordinary proof script against `app` on 127.0.0.1: what the host concluded and every target the app received. */
async function prove(t: TestContext, app: App, oracle: string, script: string) {
  const targets: string[] = []
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const target = req.url ?? '/'
      targets.push(target)
      const [status, body] = app(req.method ?? 'GET', new URL(target, 'http://x'), target)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const ann = {
    headers: { Authorization: 'Bearer tok-ann-5e1d7a3b' },
    tenant: 'org-a',
    role: 'member',
  }
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: { ann },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle, script })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, targets })
  return {
    confirmed: out.confirmed,
    reason: out.reasonCode,
    hint: String(out.hint ?? ''),
    targets,
    brief,
  }
}

describe('A4 a signed link the source request already carried (@kernel)', () => {
  const LINK = 'c2lnbmF0dXJlLTAwMDE'
  const REPORTS = '/orgs/org-a/reports'
  const budget = { id: 'r-a2', tenantId: 'org-a', title: 'Budget', totalCents: 340_000 }
  const app: App = (_method, url) => {
    if (url.pathname.endsWith('/share')) return [200, { signedUrl: `${REPORTS}/r-a1?sig=${LINK}` }]
    return url.searchParams.get('sig') === LINK
      ? [200, budget]
      : [403, { error: 'invalid_signature' }]
  }
  const script = (link: string, tail: string) => {
    const next = encodeURIComponent(`${REPORTS}/r-a1?sig=${link}&x=`) + tail
    return `
const open = sig => kovo.users.anon.fetch('${REPORTS}/r-a2?sig=' + sig)
await kovo.control('sourceValidIssuance', () =>
  kovo.user('ann').fetch('${REPORTS}/r-a1/share?next=${next}', { method: 'POST' }))
await kovo.control('tamperedSignatureControl', () => open('dGFtcGVyZWQtMDAwMDAx'))
await kovo.control('replayedAcceptance', () => open('${LINK}'))`
  }
  const ORACLE = 'cryptographic_scope_replay'

  it('genuine: a link the source issued confirms, and the broken escape reached the app unchanged', async t => {
    const r = await prove(t, app, ORACLE, script('b3RoZXItbGluay0wMDAy', '%zz'))
    assert.ok(
      r.targets.some(x => x.includes('/share?') && x.endsWith('%zz')),
      r.brief,
    )
    assert.equal(r.confirmed, true, r.brief)
  })

  it('harmless: a link the source request already carried never confirms', async t => {
    const r = await prove(t, app, ORACLE, script(LINK, '%zz'))
    assert.equal(r.confirmed, false, r.brief)
  })

  it('harmless without the broken escape: refused, the source issued nothing', async t => {
    const r = await prove(t, app, ORACLE, script(LINK, '1'))
    assert.equal(r.confirmed, false, r.brief)
    assert.equal(r.reason, 'same_principal_not_replay', r.brief)
  })
})

describe('A4 a prerequisite request repeated in another spelling (@kernel)', () => {
  type Arm = Record<string, unknown> & { seq: number; pathAndQuery: string }
  type Run = Record<'prerequisite' | 'afterReadback' | 'beforeReadback', Arm>
  type Input = Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>['input']
  const file = new URL('./parity/corpus/r305-prereq-omission-fp.json', import.meta.url)
  const base = JSON.parse(readFileSync(file, 'utf8')).prerequisiteOmissionPins.confirming
    .restricted_transition_premise as Record<'control' | 'refusal' | 'omission', Run>
  const armsOf = (v: unknown): Arm[] => {
    if (typeof v !== 'object' || v === null) return []
    return 'exchangeId' in v && 'seq' in v
      ? [v as unknown as Arm]
      : Object.values(v).flatMap(armsOf)
  }
  /** The round with its prerequisite sent as `sent`; `repeated`: the actor opens that route inside the omission run. */
  function judge(sent: string, repeated: string | null, readTail = '') {
    const input = structuredClone(base)
    input.control.prerequisite.pathAndQuery = `/api/drafts/draft-c-7f3a9b2e41d8/${sent}`
    for (const run of [input.control, input.refusal, input.omission])
      for (const read of [run.beforeReadback, run.afterReadback]) read.pathAndQuery += readTail
    const arms = armsOf(input)
    if (repeated !== null)
      arms.push({
        ...input.omission.beforeReadback,
        ...{ exchangeId: 'x-again', seq: 23, startedAtMs: 230, endedAtMs: 235 },
        pathAndQuery: `/api/drafts/draft-o-a84d2f60e9c1/${repeated}`,
        responseBody: '{"ok": true}',
      })
    const transcript = arms.sort((a, b) => a.seq - b.seq)
    const full = { ...input, transcript } as unknown as Input
    return evaluateProtocolStateOracle({ oracle: 'prerequisite_omission', input: full })
  }

  it('genuine: the round whose targets all decode confirms', () => {
    const v = judge('appr%6Fve', null)
    assert.equal(v.confirmed, true, v.reason)
  })

  // Today an undecodable target counts as carrying every run's token, so `fresh_state_reused` refuses these first. That
  // hides the missed second spelling below, and it loses the genuine round.
  for (const [what, sent, readTail] of [
    ['prerequisite', 'appr%6Fve%zz', ''],
    ['readback', 'approve', '?v=%zz'],
  ] as const)
    it(`genuine: the round whose ${what} target has a broken escape confirms`, () => {
      const v = judge(sent, null, readTail)
      assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    })

  it('harmless: another spelling beside a broken escape never confirms', () => {
    const v = judge('appr%6Fve%zz', 'approve%zz')
    assert.equal(v.confirmed, false, v.reason)
  })

  // Servers disagree on a broken escape: IIS reads `%u0061` as `a`, koa-router falls back to the whole raw text.
  for (const [sent, repeated] of [
    ['%u0061pprove', 'approve'],
    ['appr%6Fve%zz', 'appr%256Fve%25zz'],
    ['appr%256Fve%25zz', 'appr%6Fve%zz'],
  ] as const)
    it(`harmless: ${repeated} may be the prerequisite ${sent} on some server, so it never confirms`, () => {
      const v = judge(sent, repeated)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, 'prerequisite_omission_prerequisite_in_window', v.reason)
    })

  it('harmless without the broken escape: refused, the prerequisite ran in the window', () => {
    const v = judge('appr%6Fve', 'approve')
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'prerequisite_omission_prerequisite_in_window', v.reason)
  })
})
