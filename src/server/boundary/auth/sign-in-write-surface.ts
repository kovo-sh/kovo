/**
 * Every text a page's request may carry a token in (`layer: boundary`), as sent and decoded: header values, the URL with
 * its path and query, and the body as text, as a form and as JSON. For `form-login-write-guard.ts`.
 */
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
  type DecodedParamPlaneParse,
} from '../../core/http/decoded-param-plane.ts'

/** The Playwright `Request` surface that shows it all; what a driver does not expose cannot be judged. */
export interface SignInWriteSurface {
  url(): string
  allHeaders?(): Promise<Record<string, string>>
  postDataBuffer?(): Buffer | null
}

/**
 * Names and values of each part, decoded by itself so that a malformed one hides no other; its raw text is part of the
 * surface anyway.
 */
function decodedParts(
  parts: readonly string[],
  parse: (part: string) => DecodedParamPlaneParse,
): string[] {
  return parts.flatMap(part => {
    const plane = parse(part)
    return plane.kind === 'malformed_percent_encoding' ? [] : plane.entries.flat()
  })
}

function jsonStrings(text: string): string[] {
  const strings: string[] = []
  try {
    JSON.parse(text, (_key, value: unknown) => {
      if (typeof value === 'string') strings.push(value)
      return value
    })
  } catch (err) {
    // Not JSON: its text and form values stand. Anything else (JSON nested too deep to walk) proves nothing.
    if (!(err instanceof SyntaxError)) throw err
  }
  return strings
}

/** Rejects when the driver does not tell the headers or the body. */
export async function sentTexts(request: SignInWriteSurface): Promise<string[]> {
  if (!request.allHeaders || !request.postDataBuffer)
    throw new Error('the sign-in browser does not tell what the request carries')
  const url = new URL(request.url())
  const body = request.postDataBuffer()?.toString('utf8') ?? ''
  return [
    ...Object.values(await request.allHeaders()),
    ...[url.href, ...decodedParts(url.pathname.split('/'), parseDecodedQueryPlane)],
    ...[...url.searchParams].flat(),
    ...[body, ...decodedParts(body.split('&'), parseDecodedFormUrlEncodedPlane)],
    ...jsonStrings(body),
  ]
}
