/**
 * The Web Platform seam of `kovo.d.ts` (`layer: verify`): the script-facing `Response` (`KovoResponse`, assignable to
 * the DOM `Response`), its fetch-`Headers` plane, the `user.fetch` init (a DOM `RequestInit` is assignable to it) and
 * `user.EventSource` (DOM `EventListener` / `{ handleEvent }` listeners accepted), so a script annotated with the
 * standard DOM types type-checks against exactly what the round realm implements (`prove-web-response.ts`,
 * `prove-realm-fetch-web.ts`, `prove-realm-event-source.ts`, `prove-actor-surface.ts`). `SDK_SURFACE_SPEC` renders it
 * inside its support declarations (after `KovoHttpOptions`, which `KovoFetchInit` narrows).
 *
 * Documentation only: nothing here admits, routes, or settles anything.
 */

/** The one rule of `redirect: 'follow'`: `KovoFetchInit` documents it and a proof round refuses with it. */
export const REDIRECT_FOLLOW_RULE =
  "redirect: 'follow' is explore-only; a proof exchange pairs one request with its own response " +
  "(send a second user.fetch of its 'location')"

export const KOVO_WEB_PLATFORM_DECLARATIONS = `
/** An array that is also an iterator over itself (one shared cursor: \`next()\`, \`take\` / \`drop\` / \`toArray\`). */
type KovoIterableList<T> = T[] & HeadersIterator<T>
/**
 * Fetch \`Headers\` of a fetched response (immutable: \`append\` / \`set\` / \`delete\` throw TypeError) over a lowercase-keyed
 * record (\`headers['content-type']\` also reads; repeated names joined by \`, \`, \`Set-Cookie\` lines by \`\\n\`).
 */
type KovoResponseHeaders = Readonly<Record<string, string>> & {
  entries(): KovoIterableList<[string, string]>; keys(): KovoIterableList<string>; values(): KovoIterableList<string>
} & Headers
/**
 * Web Platform \`Response\` (read-only, mint-scrubbed; assignable to DOM \`Response\`): \`await res.text()\`, \`await res.json()\`
 * (\`JSON.parse\`: rejects with SyntaxError on a non-JSON body), \`await res.bytes()\`, \`await res.blob()\`,
 * \`await res.formData()\`. The async readers are repeatable (they never consume the body); \`res.body\` is a one-shot byte
 * stream and reading or cancelling it sets \`bodyUsed\`. Read HTML with
 * \`new DOMParser().parseFromString(await res.text(), 'text/html')\`; \`Location\` with \`res.headers.get('location')\`
 * (by default a 3xx is the response: see \`redirect\` of \`KovoFetchInit\`). Kovo adds \`trailers\`,
 * \`bodyTruncated\` and \`exchangeId\`: a helper typed \`(res: Response)\` works, \`(res: KovoResponse)\` also reads those.
 */
interface KovoResponse extends Response {
  readonly status: number; readonly ok: boolean
  /** Always \`''\` (no recorded reason phrase; HTTP/2 has none). */
  readonly statusText: string; readonly type: 'basic'; readonly redirected: boolean
  /** The request URL (origin + path and query). */
  readonly url: string
  readonly headers: KovoResponseHeaders
  /** Trailer fields (HTTP/1.1 chunked / HTTP/2 trailing HEADERS; send \`te: 'trailers'\` to ask for them); empty if none. */
  readonly trailers: KovoResponseHeaders
  /** One-shot byte stream of the body (one chunk); \`null\` for a 101 / 103 / 204 / 205 / 304 status. */
  readonly body: ReadableStream<Uint8Array<ArrayBuffer>> | null
  /** \`true\` once \`body\` was read or cancelled (the async readers stay repeatable). */
  readonly bodyUsed: boolean
  text(): Promise<string>; json(): Promise<any>
  bytes(): Promise<Uint8Array<ArrayBuffer>>; arrayBuffer(): Promise<ArrayBuffer>; blob(): Promise<Blob>
  /** Fetch \`formData()\`: a multipart/form-data or url-encoded body by its \`content-type\` (else rejects TypeError). */
  formData(): ReturnType<Response['formData']>
  clone(): KovoResponse
  /** The broker cut the body at its response-size cap: every body reader returns only the prefix. */
  readonly bodyTruncated: boolean
  /** The host's id of the exchange; to fill a slot, return the response from \`kovo.control(name, fn)\`. */
  readonly exchangeId: string
}
/**
 * Fetch \`BodyInit\`: a string, \`URLSearchParams\`, \`FormData\`, or bytes (\`Blob\` / \`ArrayBuffer\` / any view, byte-exact).
 * A \`ReadableStream\` body is refused (Fetch needs \`duplex: 'half'\` for one): send \`await res.bytes()\` instead.
 */
type KovoBodyInit = BodyInit | ArrayBufferView
/** Fetch \`HeadersInit\`: a \`Headers\`, a record or \`[name, value]\` pairs (repeated names join with \`, \`). */
type KovoHeadersInit = HeadersInit | Record<string, string | number | boolean> | ReadonlyArray<readonly [string, string]>
/**
 * The init of every sender, \`user.fetch(...)\` and \`kovo.jar().fetch\` (a DOM \`RequestInit\` is assignable): the
 * Fetch fields \`method\`, \`headers\`, \`body\`, \`redirect\` plus
 * the kovo carriers (\`json\`, \`form\`, \`multipart\`, ...). \`credentials: 'include' | 'same-origin'\`, every \`cache\` and
 * \`mode\`, \`keepalive\`, \`priority\` and \`referrerPolicy\` are accepted and change nothing (the jar always sends its cookies;
 * every send reaches the target; every response is readable; \`Referer\` is framed the same way for every policy). A key set
 * to \`undefined\` is absent. Any other value or \`RequestInit\` key (\`credentials: 'omit'\`, \`signal\`) is
 * refused at run time: a request without the session is \`kovo.users.anon.fetch\`.
 * \`redirect\` defaults to \`'manual'\` (a 3xx is the response); \`'error'\` rejects a 3xx with a TypeError.
 * ${REDIRECT_FOLLOW_RULE}.
 */
type KovoFetchInit = Omit<KovoHttpOptions, 'body' | 'headers'> & {
  headers?: KovoHeadersInit; body?: KovoBodyInit | null; redirect?: RequestRedirect
  credentials?: RequestCredentials; cache?: RequestCache; mode?: RequestMode; keepalive?: boolean; priority?: RequestPriority
  referrerPolicy?: ReferrerPolicy
}
`

/** `user.EventSource` event and listener types (rendered after `KovoUser`, whose `EventSource` member names them). */
export const KOVO_EVENT_SOURCE_DECLARATIONS = `
/** Every \`user.EventSource\` event (\`open\`, \`error\`, messages): never bubbles, never cancelable. */
interface KovoEventSourceEvent {
  readonly type: string; readonly target: KovoEventSource; readonly bubbles: false; readonly cancelable: false
  readonly composed: false
  /** Milliseconds since the round realm started. */
  readonly timeStamp: number
}
/** A \`MessageEvent\` of a \`user.EventSource\` (\`type\` is \`'message'\` or the stream's \`event:\` name). */
interface KovoMessageEvent extends KovoEventSourceEvent {
  readonly data: string; readonly lastEventId: string; readonly origin: string
}
/** A message listener: a function or a \`{ handleEvent(ev) }\` object (a DOM \`EventListener\` is accepted too). */
type KovoMessageListener = ((ev: KovoMessageEvent) => unknown) | { handleEvent(ev: KovoMessageEvent): unknown }
/** \`options\`: \`{ once }\`; \`capture\` (or a boolean) only keys the listener, as on a DOM target with no tree. */
type KovoListenerOptions = boolean | { once?: boolean; capture?: boolean }
interface KovoEventSource {
  readonly url: string; readonly withCredentials: boolean; readonly readyState: 0 | 1 | 2
  onopen: ((ev: KovoEventSourceEvent) => unknown) | null; onmessage: ((ev: KovoMessageEvent) => unknown) | null
  onerror: ((ev: KovoEventSourceEvent) => unknown) | null
  addEventListener(type: string, listener: KovoMessageListener | null, options?: KovoListenerOptions): void
  addEventListener(type: string, listener: EventListenerOrEventListenerObject | null, options?: KovoListenerOptions): void
  removeEventListener(type: string, listener: KovoMessageListener | null, options?: KovoListenerOptions): void
  removeEventListener(type: string, listener: EventListenerOrEventListenerObject | null, options?: KovoListenerOptions): void
  close(): void
}
`
