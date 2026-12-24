/**
 * Seals the page side of a routed WebSocket (`boundary/browser`). Playwright's `routeWebSocket` replaces the page's
 * `WebSocket` with an object that keeps the native socket in a public field (`socket._ws`) beside public methods that
 * write to it (`_apiSendToServer`): one `socket._ws.send(...)` in a page script puts a message on a `wss:` wire no host
 * judged. The page gets this standard-shaped `WebSocket` instead, which holds the routed one in a private field and hands
 * its events on as its own.
 *
 * The routing's entry point is locked too, so no page script can stand in for it and read the socket ids the host calls it
 * with. Not covered: a script that rewrites the language's own built-ins (`Map.prototype.get`, `Array.prototype.join`)
 * before it opens a socket can still observe the routing's internals. A plaintext socket is judged by the proxy whatever
 * the page does.
 *
 * Install it after the routing itself: it wraps what it finds. A document runs it once, ahead of any script that could
 * reach its window (an opener's included), so an entry point that is missing or already locked is no routing of ours: that
 * document gets no `WebSocket` at all, never the native one.
 */
export const ROUTED_SOCKET_SEAL_SCRIPT = `(() => {
  const ENTRY = '__pwWebSocketDispatch';
  const routing = Object.getOwnPropertyDescriptor(globalThis, ENTRY);
  if (!routing?.configurable || typeof routing.value !== 'function') {
    const deny = function WebSocket() {
      throw new DOMException('WebSocket is disabled: this document has no host routing.', 'SecurityError');
    };
    Object.defineProperty(globalThis, 'WebSocket', { value: deny, writable: false, configurable: false });
    return;
  }
  Object.defineProperty(globalThis, ENTRY, { writable: false, configurable: false });
  const { apply } = Reflect;
  const { dispatchEvent } = EventTarget.prototype;
  class Routed extends globalThis.WebSocket {
    #page;
    constructor(page, url, protocols) { super(url, protocols); this.#page = page; }
    dispatchEvent(event) { return apply(dispatchEvent, this.#page, [event]); }
  }
  class WebSocket extends EventTarget {
    #routed;
    #handlers = { __proto__: null };
    constructor(url, protocols) {
      super();
      const offered = typeof protocols === 'object' && protocols !== null ? Array.from(protocols, String) : protocols;
      this.#routed = new Routed(this, String(url), offered);
    }
    #setHandler(type, handler) {
      if (this.#handlers[type]) this.removeEventListener(type, this.#handlers[type]);
      this.#handlers[type] = typeof handler === 'function' ? handler : null;
      if (this.#handlers[type]) this.addEventListener(type, this.#handlers[type]);
    }
    get url() { return this.#routed.url; }
    get readyState() { return this.#routed.readyState; }
    get bufferedAmount() { return this.#routed.bufferedAmount; }
    get extensions() { return this.#routed.extensions; }
    get protocol() { return this.#routed.protocol; }
    get binaryType() { return this.#routed.binaryType; }
    set binaryType(type) { this.#routed.binaryType = type; }
    get onopen() { return this.#handlers.open ?? null; }
    set onopen(handler) { this.#setHandler('open', handler); }
    get onmessage() { return this.#handlers.message ?? null; }
    set onmessage(handler) { this.#setHandler('message', handler); }
    get onerror() { return this.#handlers.error ?? null; }
    set onerror(handler) { this.#setHandler('error', handler); }
    get onclose() { return this.#handlers.close ?? null; }
    set onclose(handler) { this.#setHandler('close', handler); }
    send(message) { this.#routed.send(message); }
    close(code, reason) { this.#routed.close(code, reason); }
    get [Symbol.toStringTag]() { return 'WebSocket'; }
  }
  for (const [value, name] of ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].entries())
    for (const holder of [WebSocket, WebSocket.prototype]) Object.defineProperty(holder, name, { value, enumerable: true });
  Object.defineProperty(globalThis, 'WebSocket', { value: WebSocket, writable: true, configurable: true, enumerable: false });
})();`
