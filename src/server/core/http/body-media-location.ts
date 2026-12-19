/**
 * ONE request-body media-type -> parameter-location classifier, shared by every surface producer (declared OpenAPI /
 * Swagger operations, the route IR projection, and the observed operation-ledger fold) so a body key never lands in a
 * different location depending on which path discovered it. Structural on the RFC 9110 media-type essence only.
 */

/** Where a request-body key travels: a JSON document, a form body (urlencoded / multipart), or an XML document. */
export type BodyParamLocation = 'json' | 'form' | 'xml'

/** Lower-cased `type/subtype` essence of a media type (parameters such as `charset` dropped). */
function mediaTypeEssence(mediaType: string): string {
  return (mediaType.split(';')[0] ?? '').trim().toLowerCase()
}

/** Body parameter location carried by `mediaType`; unknown or structured-JSON media types read as `json`. */
export function bodyParamLocationOfMediaType(mediaType: string): BodyParamLocation {
  const essence = mediaTypeEssence(mediaType)
  if (essence.endsWith('/xml') || essence.endsWith('+xml')) return 'xml'
  if (essence === 'application/x-www-form-urlencoded' || essence.startsWith('multipart/'))
    return 'form'
  return 'json'
}
