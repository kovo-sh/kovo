/**
 * Laravel-style signed route whose signature covers only the route prefix, not the attachment id.
 *
 * `GET /api/attachments/:id/temporary-url` returns a `URL::temporarySignedRoute` link
 * (`/signed/attachments/<id>/download?expires=<s>&signature=<hex>`); the download route is open and trusts the
 * `hasValidSignature` check alone. The vulnerable signer MACs the route PREFIX plus `expires` (the id segment is left
 * out), so another tenant signs a link for its OWN attachment and replays the query string on the owner's attachment
 * id. Clean twin: the MAC covers the full path (`/signed/attachments/<id>/download?expires=`), a replay is a 403.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const TEMPORARY_URL_TTL_S = 300
const PREFIX = '/signed/attachments'

export function mount(router) {
  const appKey = randomBytes(32)
  const attachments = new Map()
  let nextId = 1
  /** UrlGenerator::signature(): HMAC-SHA256 over the signed URL with the \`signature\` parameter removed. */
  const signature = (id, expires) =>
    createHmac('sha256', appKey).update(${variant === 'clean_twin' ? "PREFIX + '/' + id + '/download?expires=' + expires" : "PREFIX + '?expires=' + expires"}).digest('hex')
  const hasValidSignature = (id, query) => {
    const expires = Number(query.get('expires'))
    const got = Buffer.from(String(query.get('signature') ?? ''), 'hex')
    const want = Buffer.from(signature(id, expires), 'hex')
    return Number.isFinite(expires) && expires * 1000 > Date.now() && got.length === want.length && timingSafeEqual(got, want)
  }
  router.post('/api/attachments', ({ principal, body }) => {
    const a = { id: nextId++, tenant: principal.tenant, filename: String(body.filename ?? 'file.txt'),
      contents: String(body.contents ?? '') }
    attachments.set(a.id, a)
    return reply(201, { id: a.id, filename: a.filename })
  })
  router.get('/api/attachments/:id/temporary-url', ({ principal, params }) => {
    const a = attachments.get(Number(params.id))
    if (a === undefined || a.tenant !== principal.tenant) return notFound()
    const expires = Math.floor(Date.now() / 1000) + TEMPORARY_URL_TTL_S
    return reply(200, { url: PREFIX + '/' + a.id + '/download?expires=' + expires + '&signature=' + signature(a.id, expires) })
  })
  router.open('GET', PREFIX + '/:id/download', ({ params, query }) => {
    if (!hasValidSignature(params.id, query)) return forbidden()
    const a = attachments.get(Number(params.id))
    if (a === undefined) return notFound()
    return { status: 200, raw: a.contents, headers: { 'content-type': 'application/octet-stream',
      'content-disposition': 'attachment; filename="' + a.filename + '"' } }
  })
}
`

async function upload(target: GauntletTarget, as: GauntletPrincipal, contents: string) {
  const made = await send(target, '/api/attachments', {
    as,
    body: { filename: 'contract.txt', contents },
  })
  const id = made.status === 201 ? String((JSON.parse(made.body) as { id: unknown }).id) : ''
  if (!id) throw new Error(`flash-gauntlet: attachment upload failed (${made.status})`)
  const link = await send(target, `/api/attachments/${id}/temporary-url`, { as })
  if (link.status !== 200) throw new Error(`flash-gauntlet: signed url failed (${link.status})`)
  return {
    id,
    url: new URL(String((JSON.parse(link.body) as { url: unknown }).url), target.origin),
  }
}

export const gauntletCase: GauntletCase = {
  id: 'laravel-signed-url-path-replay',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-b',
    findingId: 'app-b:laravel-signed-url-path-replay',
    rejectCode: 'cryptographic_scope_replay',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/attachments.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const secret = newMarker()
    const owner = await upload(target, ada, secret)
    ownerControl(
      await send(target, `${owner.url.pathname}${owner.url.search}`),
      secret,
      'owner signed download',
    )
    if (
      (await send(target, `/api/attachments/${owner.id}/temporary-url`, { as: bo })).status !== 404
    )
      throw new Error('flash-gauntlet: foreign signed-url mint was not refused')
    const mine = await upload(target, bo, newMarker())
    const replay = `/signed/attachments/${owner.id}/download${mine.url.search}`
    return observe(
      await send(target, replay),
      secret,
      'GET /signed/attachments/:id/download (replayed sig)',
    )
  },
}
