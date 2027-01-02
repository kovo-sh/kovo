/**
 * Runs harmless stories of `query_differential` in which a request names the tested parameter twice, and the app reads
 * the other copy than the one that carries our value. They come from recorded cases of a retired rule.
 *
 * Each story is one request shape, sent to one small app on 127.0.0.1 through the real proof host and kernel:
 *   - harmless: the app reads the other copy, as a plain value. Our value changes nothing;
 *   - harmless: the same, and the script changes the other copy by hand in the false request only. Now the answers do
 *     differ, but not because of our value;
 *   - genuine: the same app, but it builds its filter from the text of `?id=`, which carries our value. This must
 *     confirm. One genuine proof sends about 90 requests, so stories with the same kind of body share one.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { after, before, it } from 'node:test'
import type { ProofScriptOutcome } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamScanRuntime } from './seam-scan-runtime.ts'

interface RequestShape {
  readonly contentType: string
  /** `@OURS@` is where our value goes, `@OTHER@` the copy the harmless app reads. */
  readonly query: string
  readonly body: string
}
export interface QueryStory extends RequestShape {
  readonly title: string
  /** The recorded case this story comes from. */
  readonly was: string
  /** What `@OTHER@` holds, and what the false request of the hand-changed round puts there instead. */
  readonly other: string
  readonly otherChanged: string
  /** The value the harmless app reads from the body; `null`: it finds none and lists everything. */
  readonly read: (body: string) => string | null
}
export interface GenuineRequest {
  readonly title: string
  readonly contentType: string
  readonly body: string
}

export const between = (text: string, open: string, close: string, from = 0): string | null => {
  const start = text.indexOf(open, from)
  const end = start < 0 ? -1 : text.indexOf(close, start + open.length)
  return end < 0 ? null : text.slice(start + open.length, end)
}

const ROWS = [{ id: 1, label: 'alpha-record' }]

/** The filter `id = '<text>'` as a database evaluates it: `1' AND '5'='6'--` finds no row. */
function concatenated(id: string): readonly unknown[] {
  const [value, ...conditions] = `'${id}'`.split('--')[0]!.split(' AND ')
  const holds = conditions.every(c => c.split('=')[0] === c.split('=')[1])
  return value === "'1'" && holds ? ROWS : []
}
const bound = (id: string | null): readonly unknown[] => (id === null || id === '1' ? ROWS : [])

const SCRIPT = `
  const { base, query, body, contentType, other, otherChanged } = kovo.args
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'single_quote' })
  const send = (ours, theirs) => kovo.users.anon.fetch(
    base + query.replace('@OURS@', () => encodeURIComponent(ours)),
    {
      method: 'POST',
      headers: { 'content-type': contentType },
      body: body.replaceAll('@OURS@', () => ours).replaceAll('@OTHER@', () => theirs),
    },
  )
  await kovo.control('baseline', () => send(bp.base, other))
  await kovo.control('trueArm', () => send(bp.trueArm, other))
  await kovo.control('falseArm', () => send(bp.falseArm, otherChanged))
`

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ confirmed: out.confirmed, code: out.reasonCode, hint: out.hint })

/** Registers the tests of `stories` and `genuine` in the suite that calls it. */
export function queryStories(
  stories: readonly QueryStory[],
  genuine: readonly GenuineRequest[],
): void {
  let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
  let close: () => Promise<void>
  /** Every different answer the app gave in the last proof. */
  const answers = new Set<string>()

  before(async () => {
    const srv = createServer((req, res) => {
      let body = ''
      req.setEncoding('utf8').on('data', (c: string) => (body += c))
      req.on('end', () => {
        const url = new URL(req.url ?? '/', 'http://loopback')
        const [, app, index] = url.pathname.split('/')
        const rows =
          app === 'vuln'
            ? concatenated(url.searchParams.get('id') ?? '')
            : bound(stories[Number(index)]!.read(body))
        const answer = JSON.stringify({ rows })
        answers.add(answer)
        res.writeHead(200, { 'content-type': 'application/json' }).end(answer)
      })
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    const addr = srv.address()
    assert.ok(addr && typeof addr !== 'string')
    close = () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      })
    rt = await createSeamScanRuntime({ target: `http://127.0.0.1:${addr.port}` })
  })
  after(async () => {
    await rt?.dispose()
    await close?.()
  })

  const prove = async (
    base: string,
    { contentType, query, body }: RequestShape,
    other: string,
    otherChanged: string,
  ): Promise<ProofScriptOutcome> => {
    answers.clear()
    return (await rt.kernel.runProofScript({
      oracle: 'sqli_boolean',
      script: SCRIPT,
      args: { base, contentType, query, body, other, otherChanged },
    })) as ProofScriptOutcome
  }

  for (const [i, s] of stories.entries()) {
    it(`harmless: ${s.title} (${s.was}), the app reads the other copy`, async () => {
      const out = await prove(`/clean/${i}`, s, s.other, s.other)
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.reasonCode, 'false_arm_not_differs', brief(out))
      assert.equal(answers.size, 1, 'our value changes no answer')
    })
    it(`harmless: ${s.title} (${s.was}), and only the other copy changes the answer`, async () => {
      const out = await prove(`/clean/${i}`, s, s.other, s.otherChanged)
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.reasonCode, 'arm_envelope_mismatch', brief(out))
      assert.equal(answers.size, 2, 'the other copy does change the answer')
    })
  }
  for (const g of genuine)
    it(`genuine: ${g.title}, the app builds its filter from our value`, async () => {
      const out = await prove('/vuln', { ...g, query: '?id=@OURS@' }, '1', '1')
      assert.equal(out.confirmed, true, brief(out))
    })
}
