/**
 * Host side of the proof realm's standard shims (`layer: verify`): the `URL` / `URLSearchParams` / `TextEncoder` /
 * `TextDecoder` / `btoa` / `atob` bridge the realm toolkit calls at script time, and the response-view shape a
 * fail-fast member read names. Every value it returns is a primitive or a realm value (`realmGuard`).
 */
import { isProxy } from 'node:util/types'
import { realmSearchParamsInitOf, registerRealmSearchParams } from './prove-form-carriers.ts'
import { type ProveRealmMembrane, realmGuard } from './prove-sandbox-binary.ts'

/** Host `URL` behind each realm `URL` shim (set by the shim constructor; the one source of the shim's parts). */
const URL_OF_SHIM = new WeakMap<object, URL>()
/** The host `URL` serializer, captured at load: it reads internal slots, never an own or patched `href`. */
const serializeUrl = URL.prototype.toString

/**
 * `v` as a url argument: the current `href` of a realm `URL` shim (its registered host `URL`) or of a host `URL`, as a
 * string; any other value unchanged (a forged or Proxy-wrapped `URL` has no registry entry). Never runs script code.
 */
export function urlArgumentOf(v: unknown): unknown {
  if (v === null || typeof v !== 'object') return v
  const isHostUrl = () => !isProxy(v) && Reflect.getPrototypeOf(v) === URL.prototype
  const host = URL_OF_SHIM.get(v) ?? (isHostUrl() ? v : undefined)
  if (host === undefined) return v
  try {
    return Reflect.apply(serializeUrl, host, [])
  } catch (err) {
    // `Object.create(URL.prototype)`: no host url behind it, so the caller refuses the value by shape.
    if (err instanceof TypeError) return v
    throw err
  }
}

/** The script-facing errors the bridge raises inside the realm (built by the sandbox API that owns their usage text). */
export interface RealmShimErrors {
  readonly poison: (name: string) => Error
}

/** `data fields ...; methods ...` of a response view, read from the view itself (never a hand-kept list). */
export function responseViewShapeOf(v: object): string {
  const keys = Object.keys(v)
  const isFn = (k: string) => typeof (v as Record<string, unknown>)[k] === 'function'
  const fields = keys.filter(k => !isFn(k)).map(k => `r.${k}`)
  const methods = keys.filter(isFn).map(k => `r.${k}()`)
  return `data fields (values, never call them): ${fields.join(', ')}; methods: ${methods.join(', ')}`
}

/** Host side of the realm shims: every value it returns is a primitive or a realm value. */
export function realmShimBridge(membrane: ProveRealmMembrane, errors: RealmShimErrors) {
  const guard = realmGuard(membrane)
  const hostUrlOf = (shim: object): URL => {
    const host = URL_OF_SHIM.get(shim)
    if (!host) throw new TypeError('URL accessor called on a non-URL receiver')
    return host
  }
  return {
    newParams: (init: unknown) => {
      try {
        const host = realmSearchParamsInitOf(init)
        return new URLSearchParams(
          host ?? (init as ConstructorParameters<typeof URLSearchParams>[0]),
        )
      } catch (err) {
        throw membrane.toRealmError(err)
      }
    },
    registerParams: registerRealmSearchParams,
    newUrl: (shim: object, url: string, base?: string) => {
      try {
        URL_OF_SHIM.set(shim, new URL(url, base))
      } catch (err) {
        throw membrane.toRealmError(err)
      }
    },
    canParseUrl: guard((url: string, base?: string) => URL.canParse(url, base)),
    urlPart: guard((shim: object, part: string, next?: string) => {
      const host = hostUrlOf(shim)
      if (next !== undefined) Reflect.set(host, part, next)
      return Reflect.get(host, part) as unknown
    }),
    /** Raw host params, handed only to realm-closure `#private` storage (never returned to the script). */
    urlParams: (shim: object) => {
      try {
        return hostUrlOf(shim).searchParams
      } catch (err) {
        throw membrane.toRealmError(err)
      }
    },
    get: guard((target: object, key: string) => (target as Record<string, unknown>)[key]),
    call: guard((target: object, method: string, args: unknown[]) =>
      (target as Record<string, (...a: unknown[]) => unknown>)[method]!(...args),
    ),
    pairs: guard((params: URLSearchParams) => [...params.entries()]),
    encode: guard((text: string) => new TextEncoder().encode(text)),
    newDecoder: (label: string, opts: { fatal: boolean; ignoreBOM: boolean }) => {
      try {
        return new TextDecoder(label, { fatal: opts.fatal, ignoreBOM: opts.ignoreBOM })
      } catch (err) {
        throw membrane.toRealmError(err)
      }
    },
    btoa: guard((text: string) => btoa(text)),
    atob: guard((text: string) => atob(text)),
    poison: (name: string) => membrane.toRealmError(errors.poison(name)),
  }
}
