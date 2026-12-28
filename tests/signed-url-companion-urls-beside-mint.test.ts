// @kernel
/**
 * A signed-URL mint beside ordinary companions. The answer holds one cleanly readable upload URL and also shows ANOTHER
 * cloud URL (a preview, a link, a second upload): the upload URL is evidence on its own, even when a minified script puts
 * two single-quoted URLs side by side. An apostrophe is also a legal object-key character, so a control that shows a
 * signed URL only through one still fails closed, with a reason that names the true cause.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { extractSignedCloudUrls } from '../src/server/kernel/support/signed-url-exchange.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'
import type { SignedCloudUrlAmbiguityKind } from '../src/server/kernel/support/signed-url-parse.ts'

const sig = (n: string) => `${n}t3pQ8nZr1LkYw6XcB0mJ4hGsD9aE2uF7iTo5NqRyHb`
const url = (name: string, perm: string, s: string) =>
  `https://acct.blob.core.windows.net/uploads/${name}?sv=2022-11-02&se=2026-12-11T00:00:00Z&sp=${perm}&sig=${s}`
const UPLOAD = url('r.json', 'cw', sig('V'))
const UPLOAD2 = url('r2.json', 'cw', sig('X'))
const PREVIEW = url('p.png', 'r', sig('W'))
const ex = (
  status: number,
  body: string,
  headers: Record<string, string> = {},
): SignedUrlMintExchange => ({
  origin: 'https://upload-app.example.test',
  method: 'POST',
  pathAndQuery: '/upload-url',
  status,
  requestBody: '{"filename":"report.json","kind":"private"}',
  responseBody: body,
  ...(body.startsWith('{') ? { responseJson: JSON.parse(body) as unknown } : {}),
  responseHeaders: {
    'content-type': body.startsWith('{') ? 'application/json' : 'text/html',
    ...headers,
  },
})
const DENIED = '{"error":"unauthorized"}'
const script = (...urls: string[]) => `<script>u=[${urls.map(u => `'${u}'`).join(',')}]</script>`
const run = (probe: SignedUrlMintExchange, control = ex(401, DENIED)) =>
  assessSignedUrlMintDifferential({ control, probe })
const confirms = (name: string, probe: SignedUrlMintExchange) =>
  it(`TP: ${name}`, () => {
    const v = run(probe)
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

const REASON: Record<SignedCloudUrlAmbiguityKind, RegExp> = {
  dot_segment_key: /raw dot segment/,
  repeated_query_key: /repeats a query parameter/,
  decoded_or_header_carrier: /only in decoded text .* or in a response header other than Location/,
}
/** The control arm fails closed for exactly `kind`, and the reason names no other cause. */
const rejectsControl = (
  v: ReturnType<typeof assessSignedUrlMintDifferential>,
  kind: SignedCloudUrlAmbiguityKind,
) => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'signed_url_ambiguous_key', v.reason)
  assert.equal(v.evidence.ambiguousArm, 'control')
  assert.equal(v.evidence.ambiguousKind, kind)
  for (const [k, re] of Object.entries(REASON))
    assert.equal(re.test(v.reason), k === kind, v.reason)
}

describe('an unauthenticated upload-URL mint', () => {
  confirms('reference: the upload URL alone', ex(200, JSON.stringify({ url: UPLOAD })))
  confirms(
    'reference: a preview URL in its own member',
    ex(200, JSON.stringify({ url: UPLOAD, preview: PREVIEW })),
  )
  confirms(
    'a preview image inside an HTML member',
    ex(
      200,
      JSON.stringify({ url: UPLOAD, html: `<img src="${PREVIEW.replaceAll('&', '&amp;')}">` }),
    ),
  )
  confirms(
    'a preview in a Link header',
    ex(200, JSON.stringify({ url: UPLOAD }), { link: `<${PREVIEW}>; rel="preload"` }),
  )
  confirms('a script with two adjacent single-quoted URLs', ex(200, script(UPLOAD, PREVIEW)))
  confirms('the same two URLs, preview first', ex(200, script(PREVIEW, UPLOAD)))
  confirms('two adjacent single-quoted upload URLs', ex(200, script(UPLOAD, UPLOAD2)))
  confirms(
    'single-quoted object members around an upload URL',
    ex(200, `<script>s({p:'${PREVIEW}',k:'x',u:'${UPLOAD}',v:'${UPLOAD2}'})</script>`),
  )

  const probe = ex(200, JSON.stringify({ url: UPLOAD }))
  const held = url('q.json', 'cw', sig('Z'))
  it('FP: a control whose HTML member already shows a signed upload URL is not clean', () => {
    const html = `<a href="${held.replaceAll('&', '&amp;')}">`
    const control = ex(401, JSON.stringify({ error: 'x', html }))
    rejectsControl(run(probe, control), 'decoded_or_header_carrier')
  })
  it('FP: a control with a signed upload URL in a Link header is not clean', () => {
    const control = ex(401, DENIED, { link: `<${held}>; rel="upload"` })
    rejectsControl(run(probe, control), 'decoded_or_header_carrier')
  })
  it('FP: a control URL that repeats a query key names the repeated key', () => {
    const control = ex(401, JSON.stringify({ error: 'x', url: `${held}&SP=r` }))
    rejectsControl(run(probe, control), 'repeated_query_key')
  })
  it('FP: a repeat behind an apostrophe is not hidden by the clean text before it', () => {
    const control = ex(401, `<script>u="${held}&rscd=it's&sp=r"</script>`)
    rejectsControl(run(probe, control), 'repeated_query_key')
  })
  it('FP: a control URL with a dot-segment key names the dot segment', () => {
    const control = ex(
      401,
      JSON.stringify({ error: 'x', url: url('tmp/../q.json', 'cw', sig('Z')) }),
    )
    rejectsControl(run(probe, control), 'dot_segment_key')
  })
  it('names every cause when one arm has several', () => {
    const dotted = url('tmp/../q.json', 'cw', sig('Y'))
    const control = ex(401, JSON.stringify({ a: dotted, b: `${held}&SP=r` }))
    const kinds = extractSignedCloudUrls(control).ambiguousKinds
    assert.deepEqual([...kinds].sort(), ['dot_segment_key', 'repeated_query_key'])
    const { reason } = run(probe, control)
    assert.match(reason, REASON.dot_segment_key)
    assert.match(reason, REASON.repeated_query_key)
  })
})

describe('a key_traversal control that also grants the probe folder', () => {
  const gcs = (key: string, s: string) =>
    `https://storage.googleapis.com/media-bucket/${key}?X-Goog-Algorithm=GOOG4-RSA-SHA256` +
    '&X-Goog-Credential=svc%2F20261211%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20261211T000000Z' +
    `&X-Goog-Expires=300&X-Goog-SignedHeaders=host&X-Goog-Signature=${s}`
  const IN_PREFIX = gcs(
    'uploads/u-41/avatar.png',
    '93880f57f21ae59f192a965aa18fb540e068ff2abbec26cd22cac3714500aada',
  )
  const SHARED = gcs(
    "uploads/shared/bob\\'s.png",
    '4b947eed2a8de4c3f9a77683066ef5c0927232cfce34a83745370084290326c3',
  )
  const DOCS = 'https://docs.example.test/uploads?lang=en'
  const arm = (filename: string, body: string): SignedUrlMintExchange => ({
    ...ex(200, body),
    requestBody: JSON.stringify({ filename }),
  })
  const assess = (controlBody: string) =>
    assessSignedUrlMintDifferential({
      control: arm('avatar.png', controlBody),
      probe: arm(
        '../shared/escape.png',
        script(
          gcs(
            'uploads/shared/escape.png',
            'c5ef0927232cfce34a83745370084290326c34b947eed2a8de4c3f9a77683066',
          ),
        ),
      ),
    })

  it('TP twin: the in-prefix URL beside an unsigned link confirms', () => {
    for (const body of [script(IN_PREFIX), script(IN_PREFIX, DOCS), script(DOCS, IN_PREFIX)]) {
      const v = assess(body)
      assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
      assert.equal(v.variant, 'key_traversal')
    }
  })
  it('FP: an out-of-prefix signed URL with an apostrophe in its key rejects wherever it sits', () => {
    for (const body of [
      script(IN_PREFIX, SHARED),
      script(SHARED, IN_PREFIX),
      script(IN_PREFIX, DOCS, SHARED),
      script(IN_PREFIX, SHARED, DOCS),
      script(IN_PREFIX, SHARED.replace("\\'", '&#39;')),
      `<script>u=['${IN_PREFIX}',"${SHARED.replace('\\', '')}"]</script>`,
    ])
      rejectsControl(assess(body), 'decoded_or_header_carrier')
  })
})
