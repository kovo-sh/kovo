/**
 * Canonical C-8 attestor port fake: a page whose host CDP session behaves like Chromium's for the attestor's needs.
 *
 * Each frame is its own `node:vm` realm, so the attestor's REAL main-world shim source runs there and page code calls
 * the page-visible bindings exactly as a payload would. `Runtime.addBinding` installs the raw binding in every realm
 * (and in later ones); a raw call emits `Runtime.bindingCalled` carrying that realm's `executionContextId`.
 * `Runtime.enable` reports every live context (`auxData.frameId`, `isDefault`); detaching / navigating a frame emits
 * `Runtime.executionContextDestroyed` for its context first, and a new document emits `Page.frameNavigated` under a fresh
 * `loaderId` (`pushState` moves the URL alone). `Page.getFrameTree` answers from the live frames and can
 * be held open (`holdFrameTree`) to stage a frame detach between a callback and its ancestry read (TOCTOU).
 */
import vm from 'node:vm'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../../src/server/boundary/browser/scoped-browser-attestor.ts'
import type { PlaywrightPage } from '../../src/server/boundary/browser/scoped-browser-types.ts'

type Listener = (params: unknown) => void

/** A frame to add: `parentId: null` = the main frame. */
export interface FakeFrameSpec {
  readonly id: string
  readonly parentId: string | null
  readonly url: string
  /** Chromium's raw security origin (`"://"` for an opaque / sandboxed document). */
  readonly securityOrigin: string
}

interface LiveFrame {
  readonly id: string
  readonly parentId: string | null
  url: string
  loaderId: string
  securityOrigin: string
  contextId: number
  realm: vm.Context
}

/** How the fake answers `context().newCDPSession(page)`. */
export type FakeCdpMode = 'available' | 'absent' | 'throws'

export class FakeCdpBrowserPage {
  private readonly listeners = new Map<string, Listener[]>()
  private readonly frames = new Map<string, LiveFrame>()
  private readonly rawBindings: string[] = []
  private readonly scripts: string[] = []
  private nextContextId = 1
  private nextLoaderId = 1
  private runtimeEnabled = false
  private treeHold: Promise<void> | null = null
  /** CDP methods the attestor sent, in order. */
  readonly sent: string[] = []
  /** How `Page.getFrameTree` answers: the live tree, a thrown read (session closed), or a malformed node. */
  treeFault: 'none' | 'throws' | 'malformed' = 'none'

  private readonly mode: FakeCdpMode

  constructor(main: Omit<FakeFrameSpec, 'parentId' | 'id'>, mode: FakeCdpMode = 'available') {
    this.mode = mode
    this.addFrame({ id: 'main', parentId: null, ...main })
  }

  /** The `PlaywrightPage` the attestor attaches to (`evaluate` runs in the main realm). */
  page(): PlaywrightPage {
    const fake = this
    const page = {
      on: () => undefined,
      goto: async () => null,
      waitForTimeout: async () => undefined,
      setInputFiles: async () => undefined,
      url: () => this.frame('main').url,
      title: async () => '',
      close: async () => undefined,
      evaluate: async <T, A>(fn: (arg: A) => T | Promise<T>, arg?: A): Promise<T> =>
        vm.runInContext(
          `(${fn.toString()})(${JSON.stringify(arg)})`,
          this.frame('main').realm,
        ) as T,
      context: () => fake.cdpContext(),
    }
    return page as PlaywrightPage
  }

  /** What `page.context()` returns: a Playwright context's `newCDPSession(page)` (none when `absent`). */
  cdpContext(): { newCDPSession?(): Promise<unknown> } {
    if (this.mode === 'absent') return {}
    return {
      newCDPSession: async () => {
        if (this.mode === 'throws') throw new Error('Target closed')
        return this.session()
      },
    }
  }

  /** Add a frame (a fresh realm with the installed bindings and new-document scripts). */
  addFrame(spec: FakeFrameSpec): void {
    const realm = vm.createContext({})
    const frame: LiveFrame = {
      ...spec,
      ...{ contextId: this.nextContextId++, loaderId: `L${this.nextLoaderId++}`, realm },
    }
    this.frames.set(spec.id, frame)
    this.announceCommit(frame)
    this.prepareRealm(frame)
  }

  /** Detach a frame (and its subtree): its contexts are destroyed before it leaves the tree. */
  detach(frameId: string): void {
    for (const child of [...this.frames.values()].filter(f => f.parentId === frameId))
      this.detach(child.id)
    const frame = this.frame(frameId)
    this.emit('Runtime.executionContextDestroyed', { executionContextId: frame.contextId })
    this.frames.delete(frameId)
  }

  /** Navigate a frame to a new document: old context destroyed, a new one (new realm, same frameId) created. */
  navigate(frameId: string, url: string, securityOrigin: string): void {
    const frame = this.frame(frameId)
    this.emit('Runtime.executionContextDestroyed', { executionContextId: frame.contextId })
    frame.url = url
    frame.securityOrigin = securityOrigin
    frame.loaderId = `L${this.nextLoaderId++}`
    this.announceCommit(frame)
    frame.contextId = this.nextContextId++
    frame.realm = vm.createContext({})
    this.prepareRealm(frame)
  }

  /** `history.pushState` in a frame: its URL moves, its document stays. */
  pushState(frameId: string, url: string): void {
    this.frame(frameId).url = url
    this.emit('Page.navigatedWithinDocument', { frameId, url })
  }

  /** Run page script in a frame's realm (e.g. a payload calling the binding). */
  run(frameId: string, code: string): unknown {
    return vm.runInContext(code, this.frame(frameId).realm)
  }

  /** Hold every `Page.getFrameTree` answer until the returned release runs. */
  holdFrameTree(): () => void {
    let release = (): void => undefined
    this.treeHold = new Promise<void>(resolve => {
      release = () => {
        this.treeHold = null
        resolve()
      }
    })
    return release
  }

  private frame(id: string): LiveFrame {
    const frame = this.frames.get(id)
    if (frame === undefined) throw new Error(`no frame ${id}`)
    return frame
  }

  private prepareRealm(frame: LiveFrame): void {
    if (this.runtimeEnabled) this.announce(frame)
    for (const name of this.rawBindings) this.installRaw(frame, name)
    for (const source of this.scripts) vm.runInContext(source, frame.realm)
  }

  private announce(frame: LiveFrame): void {
    this.emit('Runtime.executionContextCreated', {
      context: {
        id: frame.contextId,
        auxData: { frameId: frame.id, isDefault: true, type: 'default' },
      },
    })
  }

  private installRaw(frame: LiveFrame, name: string): void {
    const contextId = frame.contextId
    Reflect.set(frame.realm, name, (payload: unknown) => {
      if (typeof payload !== 'string')
        throw new TypeError('Invalid arguments: should be exactly one string.')
      this.emit('Runtime.bindingCalled', { name, payload, executionContextId: contextId })
    })
  }

  private emit(event: string, params: unknown): void {
    for (const listener of this.listeners.get(event) ?? []) listener(params)
  }

  private announceCommit(frame: LiveFrame): void {
    this.emit('Page.frameNavigated', { frame: this.frameFacts(frame) })
  }

  private frameFacts(frame: LiveFrame): Record<string, unknown> {
    // Chromium reports the fragment apart from the document URL.
    const hash = frame.url.indexOf('#')
    const url = hash < 0 ? frame.url : frame.url.slice(0, hash)
    const urlFragment = hash < 0 ? undefined : frame.url.slice(hash)
    return {
      id: frame.id,
      ...(frame.parentId === null ? {} : { parentId: frame.parentId }),
      ...{ loaderId: frame.loaderId, url },
      ...(urlFragment === undefined ? {} : { urlFragment }),
      securityOrigin: frame.securityOrigin,
    }
  }

  private frameTree(id: string): unknown {
    return {
      frame: this.frameFacts(this.frame(id)),
      childFrames: [...this.frames.values()]
        .filter(f => f.parentId === id)
        .map(f => this.frameTree(f.id)),
    }
  }

  private session(): {
    send(method: string, params?: Record<string, unknown>): Promise<unknown>
    on: unknown
  } {
    return {
      on: (event: string, listener: Listener) => {
        this.listeners.set(event, [...(this.listeners.get(event) ?? []), listener])
      },
      send: async (method: string, params?: Record<string, unknown>) => {
        this.sent.push(method)
        if (method === 'Runtime.enable') {
          this.runtimeEnabled = true
          for (const frame of this.frames.values()) this.announce(frame)
        } else if (method === 'Runtime.addBinding') {
          const name = String(params?.['name'])
          this.rawBindings.push(name)
          for (const frame of this.frames.values()) this.installRaw(frame, name)
        } else if (method === 'Page.addScriptToEvaluateOnNewDocument') {
          const source = String(params?.['source'])
          this.scripts.push(source)
          if (params?.['runImmediately'] === true) {
            for (const frame of this.frames.values()) vm.runInContext(source, frame.realm)
          }
        } else if (method === 'Page.getFrameTree') {
          if (this.treeHold !== null) await this.treeHold
          if (this.treeFault === 'throws') throw new Error('Session closed')
          if (this.treeFault === 'malformed')
            return { frameTree: { frame: { url: this.frame('main').url } } }
          return { frameTree: this.frameTree('main') }
        }
        return {}
      },
    }
  }
}

/** Run the long binding `name(nonce, sink)` from `frameId`'s realm, then let the ancestry read settle. */
export async function callLongBinding(
  fake: FakeCdpBrowserPage,
  frameId: string,
  nonce: string,
  sink = 'binding:attested',
): Promise<void> {
  fake.run(
    frameId,
    `${KOVO_EXECUTION_ATTESTATION_BINDING}(${JSON.stringify(nonce)}, ${JSON.stringify(sink)})`,
  )
  await new Promise(resolve => setImmediate(resolve))
}
