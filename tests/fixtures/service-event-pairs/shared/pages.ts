const ENTITIES: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
}
export const escape = (text: string): string =>
  text.replace(/[&<>"']/g, character => ENTITIES[character] ?? character)

export function page(title: string, body: string, init: ResponseInit = {}): Response {
  const headers = new Headers(init.headers)
  headers.set('content-type', 'text/html; charset=utf-8')
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escape(title)}</title></head>
<body><main><h1>${escape(title)}</h1>${body}</main></body></html>`
  return new Response(html, { ...init, headers })
}

export const redirect = (location: string, headers: HeadersInit = {}): Response => {
  const all = new Headers(headers)
  all.set('location', location)
  return new Response(null, { status: 303, headers: all })
}

/** A record as a reader sees it: names with their values, nested as deep as the record is. */
export function view(value: unknown): string {
  if (Array.isArray(value))
    return `<ul>${value.map(item => `<li>${view(item)}</li>`).join('')}</ul>`
  if (typeof value === 'object' && value !== null)
    return `<dl>${Object.entries(value)
      .map(([name, inner]) => `<dt>${escape(name)}</dt><dd>${view(inner)}</dd>`)
      .join('')}</dl>`
  return escape(String(value ?? ''))
}

export const SIGN_OUT_FORM =
  '<form method="post" action="/sign-out"><button>Sign out</button></form>'

export const field = (label: string, name: string, type: 'text' | 'password' = 'text'): string =>
  `<p><label>${escape(label)} <input name="${name}" type="${type}" required></label></p>`

/** The fields of a submitted HTML form. */
export async function formOf(request: Request): Promise<(name: string) => string> {
  const form = new URLSearchParams(await request.text())
  return name => form.get(name) ?? ''
}
