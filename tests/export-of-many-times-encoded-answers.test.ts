/**
 * A loopback app answers with a value whose percent sign is encoded many times over, in a `Location` header and in a body. The
 * real broker gets it, it is recorded as a scan records it, and the server functions of the report export finish with it.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { reportsRpc } from '../src/server/app/rpc/reports.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { repeatableRun, SESSION } from './helpers/repeatable-finding-run.mjs'
import { withEnv } from './helpers/with-env.ts'

/** `length` characters around the secret, which is encoded below all the layers. */
const encodedAround = (length: number): string => {
  const layers = '25'.repeat(length / 4)
  return `%${layers}2F${SESSION}%${layers}2F`
}
const LOCATION = `/next/${encodedAround(1_900)}`
const VALUE = encodedAround(64 * 1024)

test('the report export finishes with an answer that is encoded many times over', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  let isChanged = false
  const { origin } = await listenDisposable(t, (req, res) => {
    if (req.url === '/go') return void res.writeHead(302, { location: LOCATION }).end()
    isChanged ||= req.method === 'POST'
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ next: isChanged ? VALUE : 'none' }))
  })
  const grant: Grant = {
    ...{ origin, tier: 2, allowLocalLab: true, personas: new Map() },
    ...{ canRead: (o: string) => o === origin, audit: () => undefined },
  }
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const s = await repeatableRun(t, origin)
  const send = async (method: 'GET' | 'POST', pathAndQuery: string): Promise<string> =>
    s.record(
      await broker.executeHttp(
        {
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          ...{ origin, method, pathAndQuery, headers: {}, followRedirects: false },
        },
        grant,
        AbortSignal.timeout(10_000),
      ),
    )
  const ids = [
    await send('GET', '/go'),
    await send('GET', '/page'),
    await send('POST', '/change'),
    await send('GET', '/page'),
  ]
  const { id } = s.confirm(ids)
  const report = { runId: s.run.id, reportId: s.store.writeReport(s.store.run(s.run.id), false) }
  const texts = [
    reportsRpc.downloadReportMarkdown(s.context, report).content,
    JSON.stringify(s.reproductionOf(id)),
  ]
  assert.ok(!reportsRpc.exportReportText(s.context, report).content.includes(SESSION))
  for (const text of texts) {
    assert.ok(!text.includes(SESSION))
    for (const value of [LOCATION, VALUE])
      for (const side of value.split(SESSION))
        assert.ok(text.includes(side), 'what is around the secret is there as it was')
  }
})
