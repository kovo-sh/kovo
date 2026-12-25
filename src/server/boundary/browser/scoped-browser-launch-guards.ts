import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  buildLabVendorRelayPlaywrightChromiumLaunchOptions,
  installBrowserContextEgressGuards,
  launchPlaywrightChromium,
} from './launch.ts'
import { labVendorRelayPin } from './lab-vendor-relay.ts'
import type { ChromiumPlaywrightLauncher } from './launch.ts'
import type { BrowserWsFrameTap } from './scoped-browser-ws-tap.ts'
import type { WsConnectPermits } from './ws-connect-permits.ts'
import type { Grant } from '../transport/broker.ts'
import { evaluateBrowserScopeRequest, isRouteDenylisted } from '../../core/scope/policy.ts'
import type {
  AssetOriginScope,
  PlaywrightContext,
  PlaywrightBrowserLike,
} from './scoped-browser-types.ts'
import { isAssetOriginAllowed } from './scoped-browser-request-policy.ts'
import {
  admitVisitHop,
  wireGuardRefuses,
  type BrowserRequestGuard,
} from './wire-tap-request-guard.ts'
import { BROWSER_MESSAGE_HANDLER_PREVIEW_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'

/**
 * Chars of raw `message` handler source kept per listener preview (registered ceiling). A clipped preview sets
 * `previewTruncated` and keeps the full `sourceChars`, so the advisory evidence never hides that it was cut.
 */
const HANDLER_SOURCE_PREVIEW_CHARS = BROWSER_MESSAGE_HANDLER_PREVIEW_BUDGETS.maxSourceChars

/**
 * Chars of sink input kept per DOM-sink trace preview. The hook clips in the page without a flag, so a preview that
 * fills this window is redacted on the host as clipped (a secret cut at the window is masked, fail closed).
 */
// kovo-cap: render:dom-sink-trace-preview (bounded sink excerpt in the visit report)
export const DOM_SINK_TRACE_PREVIEW_CHARS = 400

/**
 * Determine whether a CONNECT / WebSocket port is allowed for the active grant and scope policy.
 * Enforces explicit `grant.allowedPorts`, `scopePolicy` origin ports, and fails closed on
 * non-443 ports outside local-lab unless explicitly allowlisted by `canRead` or `assetScope`.
 */
export function isBrowserConnectPortAllowed(params: {
  port: number
  hostname: string
  grant: Pick<Grant, 'canRead' | 'allowedPorts' | 'scopePolicy'>
  allowLocalLab: boolean
  assetScope?: AssetOriginScope | undefined
}): boolean {
  const { port, hostname, grant, allowLocalLab, assetScope } = params
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return false
  if (grant.allowedPorts && grant.allowedPorts.length > 0) {
    return grant.allowedPorts.includes(port)
  }
  const bareHost = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
  const formattedHost = bareHost.includes(':') ? `[${bareHost}]` : bareHost
  const httpsOrigin = port === 443 ? `https://${formattedHost}` : `https://${formattedHost}:${port}`
  const httpOrigin = port === 80 ? `http://${formattedHost}` : `http://${formattedHost}:${port}`
  if (grant.scopePolicy) {
    const checkScope = (o: string): boolean =>
      evaluateBrowserScopeRequest(grant.scopePolicy!, {
        origin: o,
        method: 'GET',
        pathAndQuery: '/',
        redirectHop: true,
      }).allowed
    if (checkScope(httpsOrigin)) return true
    if (allowLocalLab && checkScope(httpOrigin)) return true
    return false
  }
  const isAssetOrigin = whenCanonicalOrigin(o => isAssetOriginAllowed(o, assetScope))
  if (grant.canRead(httpsOrigin) || isAssetOrigin(httpsOrigin)) return true
  if (allowLocalLab && (grant.canRead(httpOrigin) || isAssetOrigin(httpOrigin)))
    return true
  return false
}

/** Live scope a scoped-browser socket is checked against (`null` = no active grant: fail closed). */
export interface ScopedSocketScope {
  readonly grant: Pick<Grant, 'canRead' | 'allowedPorts' | 'scopePolicy' | 'audit'>
  readonly allowLocalLab: boolean
  readonly assetScope: AssetOriginScope | undefined
  /** The context's own request guard: it also judges every socket's upgrade and each message its page sends. */
  readonly requestGuard: BrowserRequestGuard
}

/**
 * Scope decision for a WebSocket upgrade, evaluated on its HTTP(S)-equivalent URL. Enforces the grant's
 * connect ports (`allowedPorts` / `scopePolicy` / local-lab), admits only `target` origins on non-denylisted
 * routes (sockets are bidirectional active channels, never `asset`/`auth`), and audits every denial.
 */
function isScopedWebSocketAllowed(httpEquivalent: URL, scope: ScopedSocketScope | null): boolean {
  if (!scope) return false
  const { grant, allowLocalLab, assetScope } = scope
  const origin = httpEquivalent.origin
  const deny = (): false => {
    grant.audit('denied', origin)
    return false
  }
  const port = httpEquivalent.port
    ? Number(httpEquivalent.port)
    : httpEquivalent.protocol === 'https:'
      ? 443
      : 80
  if (
    !isBrowserConnectPortAllowed({
      port,
      hostname: httpEquivalent.hostname,
      grant,
      allowLocalLab,
      assetScope,
    })
  ) {
    return deny()
  }
  if (grant.scopePolicy) {
    const wsPath = `${httpEquivalent.pathname}${httpEquivalent.search}`
    const decision = evaluateBrowserScopeRequest(grant.scopePolicy, {
      origin,
      method: 'GET',
      pathAndQuery: wsPath,
      redirectHop: false,
    })
    if (
      !decision.allowed ||
      decision.role !== 'target' ||
      isRouteDenylisted(grant.scopePolicy, wsPath)
    )
      return deny()
  }
  return grant.canRead(origin) ? true : deny()
}

/** Whether a socket of either scheme may connect: its scope admits it, then the context's request guard does. */
async function admitsWebSocket(
  httpEquivalent: URL,
  scope: ScopedSocketScope | null,
): Promise<boolean> {
  if (scope === null || !isScopedWebSocketAllowed(httpEquivalent, scope)) return false
  const upgrade = { method: 'GET', url: httpEquivalent.href, setCookie: false }
  if (!(await wireGuardRefuses(scope.requestGuard, upgrade))) return true
  scope.grant.audit('denied', httpEquivalent.origin)
  return false
}

/**
 * Install the canonical {@link installBrowserContextEgressGuards} (WebRTC/WebTransport denial plus scope-checked
 * WebSocket routing, constructor denial when `routeWebSocket` is unavailable) for a scoped-browser context.
 * `scope` is read per socket so pooled contexts follow their currently leased grant.
 */
export async function installScopedBrowserEgressGuards(
  context: Pick<PlaywrightContext, 'addInitScript' | 'routeWebSocket'>,
  scope: () => ScopedSocketScope | null,
  socket: { readonly tap: BrowserWsFrameTap; readonly permits: WsConnectPermits },
): Promise<void> {
  // HTTP routing is owned by WireTap (fulfill-only, 100% broker-routed), so only the init-script and socket
  // surfaces are handed to the canonical guard; it never installs a second `context.route` handler here.
  const routeWebSocket = context.routeWebSocket?.bind(context)
  const addInitScript = (script: string): Promise<void> => context.addInitScript(script)
  const guardSurface = { addInitScript, ...(routeWebSocket ? { routeWebSocket } : {}) }
  await installBrowserContextEgressGuards(guardSurface, {
    blockedReason: 'Blocked by Kovo scope.',
    // The scheme check alone: `allowWebSocket` then asks the scope and the request guard about `ws:` and `wss:` alike.
    allowPlaintextWebSocket: url => {
      const current = scope()
      if (current?.allowLocalLab === true) return true
      current?.grant.audit('denied', url.origin)
      return false
    },
    allowWebSocket: httpEquivalent => admitsWebSocket(httpEquivalent, scope()),
    wsRelay: {
      tap: socket.tap,
      admitClientMessage: async message => {
        const current = scope()
        if (current === null) throw new Error('no active grant: the message was not sent')
        await admitVisitHop(current.requestGuard, socket.permits, {
          kind: 'ws_c2s_frame',
          ...message,
        })
      },
      dial:
        scope()?.requestGuard.kind === 'unguarded'
          ? { kind: 'open', reason: 'the visit judges no request' }
          : { kind: 'permitted', permits: socket.permits },
    },
  })
}

/**
 * Typed marker for "the browser process itself could not start" (missing executable, sandbox refusal,
 * spawn ENOENT, disconnect before pool init). Every later page visit would fail identically, so callers
 * fail fast on `instanceof` instead of matching message text. Message, `code`, and `cause` are preserved.
 */
export class BrowserLaunchUnavailableError extends Error {
  readonly code?: string
  constructor(message: string, options?: { cause?: unknown; code?: string }) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause })
    this.name = 'BrowserLaunchUnavailableError'
    if (options?.code !== undefined) this.code = options.code
  }

  /** Wrap any launch failure once; an existing `BrowserLaunchUnavailableError` passes through unchanged. */
  static wrap(err: unknown): BrowserLaunchUnavailableError {
    if (err instanceof BrowserLaunchUnavailableError) return err
    const message = err instanceof Error ? err.message : String(err)
    const code = (err as NodeJS.ErrnoException | null)?.code
    return new BrowserLaunchUnavailableError(message, {
      cause: err,
      ...(typeof code === 'string' ? { code } : {}),
    })
  }
}

export async function launchChromium(deps?: {
  launch?: ChromiumPlaywrightLauncher<PlaywrightBrowserLike>['launch']
  env?: NodeJS.ProcessEnv
}): Promise<PlaywrightBrowserLike> {
  // The pooled scan browser may visit a lab's faked vendor pages, served by the lab vendor relay (`lab-vendor-relay.ts`).
  const launchOptions = buildLabVendorRelayPlaywrightChromiumLaunchOptions(labVendorRelayPin(), {
    env: deps?.env,
  })
  try {
    return await launchPlaywrightChromium(launchOptions, deps?.launch)
  } catch (err) {
    throw BrowserLaunchUnavailableError.wrap(err)
  }
}

export const postMessageInstrumentationScript = `
(() => {
  const state = {
    handlers: [],
    hasOnMessage: false,
    observedEvents: 0,
    canaryObserved: false,
    domCanaryTriggered: false,
    sinkTraces: [],
  };
  Object.defineProperty(window, '__kovoBrowserProbe', {
    value: state,
    writable: false,
    configurable: false,
    enumerable: false,
  });

  // Advisory evidence only: the raw handler source (bounded, truncation recorded). Whether a handler validates
  // event.origin is left to the reader; the canary verdict comes from observed effects in the probe snapshot.
  const inspectHandler = (fn) => {
    let src;
    try {
      src = typeof fn === 'function' ? Function.prototype.toString.call(fn) : String(fn);
    } catch (err) {
      src = '[uninspectable handler: ' + (err && err.name ? err.name : 'error') + ']';
    }
    state.handlers.push({
      preview: src.slice(0, ${HANDLER_SOURCE_PREVIEW_CHARS}),
      sourceChars: src.length,
      previewTruncated: src.length > ${HANDLER_SOURCE_PREVIEW_CHARS},
    });
  };

  const origAdd = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function(type, listener, options) {
    if (this === window && type === 'message' && listener) {
      inspectHandler(listener);
    }
    return origAdd.call(this, type, listener, options);
  };

  const desc = Object.getOwnPropertyDescriptor(window, 'onmessage') ||
               Object.getOwnPropertyDescriptor(Window.prototype, 'onmessage');
  if (desc && desc.set && desc.configurable) {
    Object.defineProperty(window, 'onmessage', {
      configurable: true,
      get() { return desc.get ? desc.get.call(this) : null; },
      set(fn) {
        if (typeof fn === 'function') {
          state.hasOnMessage = true;
          inspectHandler(fn);
        }
        return desc.set.call(this, fn);
      },
    });
  }

  origAdd.call(window, 'message', (ev) => {
    state.observedEvents += 1;
    try {
      const serialized = typeof ev.data === 'string' ? ev.data : JSON.stringify(ev.data ?? '');
      if (serialized && serialized.includes('kovo-pm-canary')) {
        state.canaryObserved = true;
      }
    } catch {}
  }, true);
})();
`

export function buildDomSinkHookScript(canaryToken: string | null): string {
  const tokenJson = JSON.stringify(canaryToken ?? '')
  return `
(() => {
  const probe = window.__kovoBrowserProbe;
  if (!probe || probe.__sinkHookInstalled) return;
  probe.__sinkHookInstalled = true;
  const canary = ${tokenJson};

  const recordSink = (sink, raw) => {
    try {
      const text = typeof raw === 'string' ? raw : JSON.stringify(raw ?? '');
      const preview = String(text).slice(0, ${DOM_SINK_TRACE_PREVIEW_CHARS});
      const containsCanary = Boolean(canary && preview.includes(canary)) || Boolean(canary && String(text).includes(canary));
      const evictAt = containsCanary && probe.sinkTraces.length >= 80 ? probe.sinkTraces.findIndex(t => !t.containsCanary) : -1; // canary-first: noise never starves a canary trace
      if (evictAt >= 0) probe.sinkTraces.splice(evictAt, 1);
      if (probe.sinkTraces.length < 80) probe.sinkTraces.push({ sink, preview, containsCanary, timestamp: Date.now() });
      if (containsCanary) {
        probe.domCanaryTriggered = true;
      }
    } catch {}
  };

  const wrapSetter = (proto, prop, sinkName) => {
    try {
      const d = Object.getOwnPropertyDescriptor(proto, prop);
      if (d && d.set && d.configurable) {
        Object.defineProperty(proto, prop, {
          configurable: true,
          enumerable: d.enumerable,
          get() { return d.get ? d.get.call(this) : ''; },
          set(val) {
            recordSink(sinkName, val);
            return d.set.call(this, val);
          },
        });
      }
    } catch {}
  };

  wrapSetter(Element.prototype, 'innerHTML', 'innerHTML');
  wrapSetter(Element.prototype, 'outerHTML', 'outerHTML');

  try {
    const origWrite = document.write;
    document.write = function(...args) {
      recordSink('document.write', args.join(''));
      return origWrite.apply(this, args);
    };
    const origWriteln = document.writeln;
    document.writeln = function(...args) {
      recordSink('document.write', args.join(''));
      return origWriteln.apply(this, args);
    };
  } catch {}

  try {
    const origEval = window.eval;
    window.eval = function(code) {
      recordSink('eval', code);
      return origEval.call(window, code);
    };
  } catch {}

  try {
    const OrigFunction = window.Function;
    const WrappedFunction = function(...args) {
      recordSink('Function', args.join(','));
      return OrigFunction.apply(this, args);
    };
    WrappedFunction.prototype = OrigFunction.prototype;
    window.Function = WrappedFunction;
  } catch {}

  try {
    const origAssign = Location.prototype.assign;
    if (typeof origAssign === 'function') {
      Location.prototype.assign = function(url) {
        recordSink('location.href', url);
        return origAssign.call(this, url);
      };
    }
    const origReplace = Location.prototype.replace;
    if (typeof origReplace === 'function') {
      Location.prototype.replace = function(url) {
        recordSink('location.href', url);
        return origReplace.call(this, url);
      };
    }
    const hrefDesc = Object.getOwnPropertyDescriptor(Location.prototype, 'href');
    if (hrefDesc && hrefDesc.set && hrefDesc.configurable) {
      Object.defineProperty(Location.prototype, 'href', {
        configurable: true,
        get() { return hrefDesc.get ? hrefDesc.get.call(this) : ''; },
        set(val) {
          recordSink('location.href', val);
          return hrefDesc.set.call(this, val);
        },
      });
    }
  } catch {}

  try {
    const origPostMessage = window.postMessage;
    window.postMessage = function(message, targetOrigin, transfer) {
      recordSink('postMessage', { message, targetOrigin });
      return origPostMessage.apply(this, arguments);
    };
  } catch {}
})();
`
}
