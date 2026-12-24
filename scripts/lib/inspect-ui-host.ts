/**
 * The read-only React UI host of `kovo inspect serve`: mounts the built web UI (`vite build` -> `build/client` static
 * assets + `build/server/server.js` SSR entry, the layout `scripts/serve.ts` serves) on the same origin as
 * `/api/inspect/*`, so the UI's inspect dev mode (`src/components/run/dev-mode.tsx`) reaches its same-origin probe.
 *
 * - SSR renders through the bundle's `inspectEntry` (`src/server.ts`), never its default entry: no `initialize()`, so no
 *   `startupRecover()` and no `execution().start()`.
 * - The SSR server functions resolve their Store through the process-wide `getAppRuntime()` / `store()` registries for
 *   `KOVO_DATA_DIR`; the host binds the caller's read-only `initializeInspect` runtime (and its `readOnly` Store) there
 *   for its own lifetime, so every SSR read hits the read-only Store and every write fails with SQLITE_READONLY. It
 *   fails closed when the process already holds another runtime or Store for the data dir.
 * - `GET /` is the caller's static run picker page, not the SSR index: the app's project list has no use here.
 * - Method gating (`GET` / `HEAD` only, `405` otherwise) and the `Host` allowlist stay in `inspect-serve.ts`, ahead of
 *   this host; there is no login or cookie route, and `set-cookie` never leaves SSR.
 * - A missing or stale bundle is not fatal to the JSON API: UI routes answer `503` with the rebuild command.
 */
import { createReadStream, existsSync, statSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { join, resolve } from 'node:path'
import { Readable } from 'node:stream'
import type { ReadableStream as NodeReadableStream } from 'node:stream/web'
import { pipeline } from 'node:stream/promises'
import { fileURLToPath } from 'node:url'
import type { AppRuntime } from '../../src/server/app-runtime.ts'
import type { Store } from '../../src/server/store.ts'
import { mime } from './serve-http-guards.ts'

/** The repo's `vite build` output dir (`vite.config.ts`), the default `--ui-build`. */
export const DEFAULT_INSPECT_UI_BUILD_DIR = fileURLToPath(new URL('../../build', import.meta.url))
const SERVER_ENTRY = join('server', 'server.js')
const CLIENT_DIR = 'client'
const REBUILD_HINT = 'run `npm run build` in the kovo checkout (or pass --ui-build <dir>)'
/** The globalThis registries `src/server/app-runtime.ts` / `src/server/store.ts` key by resolved data dir. */
const APP_RUNTIME_REGISTRY = Symbol.for('kovo.appRuntime')
const STORE_REGISTRY = Symbol.for('kovo.storeSingleton')
const DATA_DIR_ENV = 'KOVO_DATA_DIR'
/** One URL path segment of a static asset under `build/client` (no `.` / `..`, no separators or escapes). */
const ASSET_SEGMENT = /^[A-Za-z0-9_-][A-Za-z0-9._-]*$/

/** The picker is static HTML with one inline stylesheet: nothing else may load or run. */
const PICKER_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

/** What every non-API route serves. */
export type InspectUiStatus =
  | { readonly kind: 'react'; readonly buildDir: string }
  | { readonly kind: 'missing_bundle'; readonly buildDir: string; readonly detail: string }

export interface InspectUiHost {
  readonly status: InspectUiStatus
  /** Answer one already method- and Host-checked `GET` / `HEAD` request outside `/api/inspect/`. */
  readonly serve: (req: IncomingMessage, res: ServerResponse, url: URL) => Promise<void>
  /** Unbind the runtime from the process registries (the caller disposes the runtime itself). */
  readonly close: () => void
}

interface InspectEntry {
  readonly fetch: (request: Request) => Promise<Response> | Response
}

const BASE_HEADERS = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
}

function sendText(res: ServerResponse, status: number, text: string): void {
  res.writeHead(status, {
    ...BASE_HEADERS,
    'content-type': 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(text),
  })
  res.end(text)
}

function sendRunPicker(res: ServerResponse, html: string): void {
  res.writeHead(200, {
    ...BASE_HEADERS,
    'content-type': 'text/html; charset=utf-8',
    'content-security-policy': PICKER_CSP,
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(html),
  })
  res.end(html)
}

function globalRegistry<T>(key: symbol): Map<string, T> {
  const g = globalThis as Record<symbol, Map<string, T> | undefined>
  const registry = g[key] ?? new Map<string, T>()
  g[key] = registry
  return registry
}

/** Bind `runtime` as this process's runtime + Store for `dataDir`; returns the unbind. */
function bindInspectRuntime(dataDir: string, runtime: AppRuntime): () => void {
  const dir = resolve(dataDir)
  const store = runtime.store
  if (!store.readOnly) throw new Error(`inspect UI host: the runtime for ${dir} is not read-only`)
  const runtimes = globalRegistry<AppRuntime>(APP_RUNTIME_REGISTRY)
  const stores = globalRegistry<Store>(STORE_REGISTRY)
  const priorRuntime = runtimes.get(dir)
  if ((priorRuntime !== undefined && !priorRuntime.isDisposed) || stores.has(dir)) {
    throw new Error(`inspect UI host: this process already holds a runtime or Store for ${dir}`)
  }
  const priorEnv = process.env[DATA_DIR_ENV]
  process.env[DATA_DIR_ENV] = dir
  runtimes.set(dir, runtime)
  stores.set(dir, store)
  return () => {
    if (runtimes.get(dir) === runtime) runtimes.delete(dir)
    if (stores.get(dir) === store) stores.delete(dir)
    if (priorEnv === undefined) delete process.env[DATA_DIR_ENV]
    else process.env[DATA_DIR_ENV] = priorEnv
  }
}

async function loadInspectEntry(
  buildDir: string,
): Promise<{ kind: 'ok'; entry: InspectEntry } | { kind: 'missing'; detail: string }> {
  const serverEntry = join(buildDir, SERVER_ENTRY)
  if (!existsSync(serverEntry)) return { kind: 'missing', detail: `${serverEntry} not found` }
  if (!existsSync(join(buildDir, CLIENT_DIR))) {
    return { kind: 'missing', detail: `${join(buildDir, CLIENT_DIR)} not found` }
  }
  // A literal lazy import: `kovo` starts without serve.ts, and test impact resolves the bundle as serve.ts's.
  const { importBuildServer } = await import('../serve.ts')
  const entry = (await importBuildServer(buildDir)).inspectEntry as
    | Partial<InspectEntry>
    | undefined
  if (typeof entry?.fetch !== 'function') {
    return { kind: 'missing', detail: `${serverEntry} has no inspectEntry export (stale build)` }
  }
  return { kind: 'ok', entry: entry as InspectEntry }
}

/** `build/client/<segments>` when `pathname` names a servable static asset, else `null` (an SSR route). */
function assetPath(clientDir: string, pathname: string): string | null {
  const segments = pathname.split('/').slice(1)
  const extension = segments.at(-1)?.split('.').at(-1)
  if (extension === undefined || !Object.hasOwn(mime, extension)) return null
  if (!segments.every(s => ASSET_SEGMENT.test(s))) return null
  return join(clientDir, ...segments)
}

async function serveAsset(req: IncomingMessage, res: ServerResponse, file: string): Promise<void> {
  let size: number
  try {
    const stat = statSync(file)
    if (!stat.isFile()) return sendText(res, 404, 'Asset not found.')
    size = stat.size
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT')
      return sendText(res, 404, 'Asset not found.')
    throw error
  }
  res.writeHead(200, {
    ...BASE_HEADERS,
    'content-type': mime[file.split('.').at(-1)!]!,
    'content-length': size,
    'cache-control': 'no-store',
  })
  if (req.method === 'HEAD') return void res.end()
  await pipeline(createReadStream(file), res)
}

async function serveSsr(
  entry: InspectEntry,
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
): Promise<void> {
  const headers = new Headers()
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined || name === 'cookie') continue
    for (const item of Array.isArray(value) ? value : [value]) headers.append(name, item)
  }
  const abort = new AbortController()
  res.once('close', () => abort.abort())
  const response = await entry.fetch(
    new Request(url, { method: req.method, headers, signal: abort.signal }),
  )
  for (const [name, value] of response.headers) {
    if (name !== 'set-cookie') res.setHeader(name, value)
  }
  for (const [name, value] of Object.entries(BASE_HEADERS)) res.setHeader(name, value)
  res.setHeader('cache-control', 'no-store')
  res.writeHead(response.status)
  if (response.body === null || req.method === 'HEAD') return void res.end()
  await pipeline(Readable.fromWeb(response.body as NodeReadableStream<Uint8Array>), res)
}

/**
 * Mount the built React UI from `buildDir` over the read-only `runtime` of `dataDir`. A missing / stale bundle yields a
 * `missing_bundle` host whose routes answer `503` with the rebuild command; the runtime is then never bound.
 */
export async function mountInspectUi(options: {
  readonly buildDir: string
  readonly dataDir: string
  readonly runtime: AppRuntime
  /** The `GET /` page, rendered per request. */
  readonly runPicker: () => string
}): Promise<InspectUiHost> {
  const buildDir = resolve(options.buildDir)
  const unbind = bindInspectRuntime(options.dataDir, options.runtime)
  let loaded: Awaited<ReturnType<typeof loadInspectEntry>>
  try {
    loaded = await loadInspectEntry(buildDir)
  } catch (error) {
    unbind()
    throw error
  }
  if (loaded.kind === 'missing') {
    unbind()
    const detail = loaded.detail
    const message =
      `kovo inspect serve: the React UI bundle is unavailable (${detail}); ${REBUILD_HINT}. ` +
      'The read-only JSON API under /api/inspect/ is unaffected.'
    return {
      status: { kind: 'missing_bundle', buildDir, detail },
      serve: async (_req, res) => sendText(res, 503, message),
      close: () => {},
    }
  }
  const { entry } = loaded
  const clientDir = join(buildDir, CLIENT_DIR)
  return {
    status: { kind: 'react', buildDir },
    serve: async (req, res, url) => {
      if (url.pathname === '/') return sendRunPicker(res, options.runPicker())
      const asset = assetPath(clientDir, url.pathname)
      return asset === null ? serveSsr(entry, req, res, url) : serveAsset(req, res, asset)
    },
    close: unbind,
  }
}
