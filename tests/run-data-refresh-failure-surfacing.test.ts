// @isolated — installs module loader hooks and DOM/EventSource globals for this process.
/**
 * Run data provider: a failed snapshot refresh while the event stream stays open must not leave the
 * run page silently stale. The provider is rendered for real (react-dom client + a minimal fake element tree),
 * `actions.ts` is replaced by an in-memory RPC stub, and `EventSource` is a controllable fake.
 *
 * Scenario: the last live event of a run (run.completed) schedules the debounced `runData` refresh,
 * that refresh rejects once (e.g. SQLITE_BUSY during finalization), no further frames arrive and the
 * stream never re-opens. Correct behavior: the provider either retries `runData` on its own or surfaces
 * an error, so `detail.run.status` does not stay 'running' with `connection === 'live'` and no error.
 */
import assert from 'node:assert/strict'
import { registerHooks } from 'node:module'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const STUB_URL = 'kovo-test:run-actions-stub'
const DATA_TSX = new URL('../src/components/run/data.tsx', import.meta.url).href

interface RpcState {
  runDataCalls: number
  runDataFailuresLeft: number
  latest: unknown
}
const rpc: RpcState = { runDataCalls: 0, runDataFailuresLeft: 0, latest: undefined }
;(globalThis as Record<string, unknown>).__kovoRunActionsStub = rpc

registerHooks({
  resolve(specifier, context, next) {
    if (
      specifier === '../../actions.ts' &&
      context.parentURL?.startsWith(new URL('../src/components/', import.meta.url).href)
    ) {
      return { url: STUB_URL, shortCircuit: true }
    }
    return next(specifier, context)
  },
  load(url, context, next) {
    if (url === STUB_URL) {
      const source = `
const rpc = globalThis.__kovoRunActionsStub
export async function runData() {
  rpc.runDataCalls += 1
  if (rpc.runDataFailuresLeft > 0) { rpc.runDataFailuresLeft -= 1; throw new Error('SQLITE_BUSY: database is locked') }
  return rpc.latest
}
export async function runShellData() { return { runs: [], counts: { exchanges: 0, events: 0 } } }
export async function readRunEventsPage() { return { events: [], hasMore: false } }
export async function readExchange() { return null }
export async function commandRun() { return { ok: true } }
`
      return { format: 'module', source, shortCircuit: true }
    }
    if (url.startsWith('file:') && url.endsWith('.tsx')) {
      const loaded = next(url, { ...context, format: 'module' })
      const out = ts.transpileModule(String(loaded.source), {
        fileName: fileURLToPath(url),
        compilerOptions: {
          jsx: ts.JsxEmit.ReactJSX,
          module: ts.ModuleKind.ESNext,
          target: ts.ScriptTarget.ES2022,
          verbatimModuleSyntax: true,
        },
      })
      return { format: 'module', source: out.outputText, shortCircuit: true }
    }
    return next(url, context)
  },
})

class FakeEventSource {
  static readonly CONNECTING = 0
  static readonly OPEN = 1
  static readonly CLOSED = 2
  static instances: FakeEventSource[] = []
  readyState = FakeEventSource.CONNECTING
  onopen: (() => void) | null = null
  onerror: (() => void) | null = null
  onmessage: ((message: { lastEventId: string; data: string }) => void) | null = null
  readonly url: string
  constructor(url: string) {
    this.url = url
    FakeEventSource.instances.push(this)
    notifyWaiters()
  }
  open(): void {
    this.readyState = FakeEventSource.OPEN
    this.onopen?.()
  }
  emit(id: number, kind: string): void {
    this.onmessage?.({
      lastEventId: String(id),
      data: JSON.stringify({ id, runId: 'run-1', kind, payload: {}, createdAt: 1_700_000_100_000 }),
    })
  }
  close(): void {
    this.readyState = FakeEventSource.CLOSED
  }
}

/** Minimal element tree: enough for react-dom to mount the provider's banners. */
class FakeNode {
  readonly childNodes: FakeNode[] = []
  readonly attributes = new Map<string, string>()
  readonly style: Record<string, string> & { setProperty: (name: string, value: string) => void }
  parentNode: FakeNode | null = null
  nodeValue: string | null = null
  readonly nodeType: number
  readonly nodeName: string
  readonly ownerDocument: unknown
  readonly namespaceURI: string
  constructor(
    nodeType: number,
    nodeName: string,
    ownerDocument: unknown,
    namespaceURI = 'http://www.w3.org/1999/xhtml',
  ) {
    this.nodeType = nodeType
    this.nodeName = nodeName
    this.ownerDocument = ownerDocument
    this.namespaceURI = namespaceURI
    const style: Record<string, string> = {}
    this.style = Object.assign(style, {
      setProperty: (name: string, value: string) => {
        style[name] = value
      },
    })
  }
  get tagName(): string {
    return this.nodeName
  }
  get firstChild(): FakeNode | null {
    return this.childNodes[0] ?? null
  }
  get lastChild(): FakeNode | null {
    return this.childNodes.at(-1) ?? null
  }
  get nextSibling(): FakeNode | null {
    const siblings = this.parentNode?.childNodes ?? []
    return siblings[siblings.indexOf(this) + 1] ?? null
  }
  get textContent(): string {
    return this.nodeType === 3
      ? (this.nodeValue ?? '')
      : this.childNodes.map(c => c.textContent).join('')
  }
  set textContent(text: string) {
    for (const child of this.childNodes) child.parentNode = null
    this.childNodes.length = 0
    if (text) this.appendChild(textNode(this.ownerDocument, text))
  }
  appendChild(child: FakeNode): FakeNode {
    child.parentNode?.removeChild(child)
    child.parentNode = this
    this.childNodes.push(child)
    return child
  }
  insertBefore(child: FakeNode, before: FakeNode | null): FakeNode {
    if (!before) return this.appendChild(child)
    child.parentNode?.removeChild(child)
    child.parentNode = this
    this.childNodes.splice(this.childNodes.indexOf(before), 0, child)
    return child
  }
  removeChild(child: FakeNode): FakeNode {
    const index = this.childNodes.indexOf(child)
    if (index >= 0) this.childNodes.splice(index, 1)
    child.parentNode = null
    return child
  }
  setAttribute(name: string, value: unknown): void {
    this.attributes.set(name, String(value))
  }
  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null
  }
  removeAttribute(name: string): void {
    this.attributes.delete(name)
  }
  hasAttribute(name: string): boolean {
    return this.attributes.has(name)
  }
  addEventListener(): void {}
  removeEventListener(): void {}
}

function textNode(doc: unknown, text: string): FakeNode {
  const node = new FakeNode(3, '#text', doc)
  node.nodeValue = text
  return node
}

function findByTestId(node: FakeNode, id: string): FakeNode | undefined {
  if (node.getAttribute('data-testid') === id) return node
  for (const child of node.childNodes) {
    const hit = findByTestId(child, id)
    if (hit) return hit
  }
  return undefined
}

function fakeDocument(): Record<string, unknown> {
  const doc: Record<string, unknown> = {
    nodeType: 9,
    addEventListener() {},
    removeEventListener() {},
    activeElement: null,
    body: null,
    createElement: (tag: string) => new FakeNode(1, tag.toUpperCase(), doc),
    createElementNS: (ns: string, tag: string) => new FakeNode(1, tag, doc, ns),
    createTextNode: (text: string) => textNode(doc, text),
  }
  // Commit-phase focus/selection bookkeeping reads ownerDocument.defaultView.{document,HTMLIFrameElement}.
  doc.defaultView = { document: doc, HTMLIFrameElement: class HTMLIFrameElement {} }
  return doc
}

function installDomGlobals(): { container: FakeNode } {
  const g = globalThis as Record<string, unknown>
  const doc = fakeDocument()
  g.window = g
  g.EventSource = FakeEventSource
  g.IS_REACT_ACT_ENVIRONMENT = false
  return { container: new FakeNode(1, 'DIV', doc) }
}

function fakeDetail(status: string, cursor: number): Record<string, unknown> {
  const createdAt = 1_700_000_000_000
  const A = 'https://app.example.test'
  const candidates = [{ id: 'asset-1', origin: A, source: 'seed', thirdParty: false }]
  return {
    run: {
      id: 'run-1',
      projectId: 'proj-1',
      workspaceId: 'ws-1',
      tenantId: 'default',
      originalGoal: 'Verify auth',
      goal: 'Verify auth',
      goalRevision: 1,
      scopeRevision: 1,
      coordinatorId: 'coord-1',
      phase: 'investigation',
      status,
      sourceMode: 'public',
      capabilityTier: 2,
      approvalPolicy: 'auto_review',
      approvedEndpointPatterns: [],
      approvedPersonaIds: [],
      roundNo: 1,
      budgetUsd: 25,
      budgetRequests: 0,
      spentUsd: 1,
      spentTokens: 1000,
      spentRequests: 10,
      turnsUsed: 2,
      maxRpsPerOrigin: 5,
      workerConcurrency: 6,
      workerMaxTurns: 150,
      dynamicStepBudget: null,
      multiTrialEnabled: true,
      phase0CompletedAt: null,
      reviewPlan: null,
      candidates,
      approved: ['asset-1'],
      authOrigins: [],
      assetOrigins: [],
      environmentMode: 'prod_readonly',
      routeDenylist: [],
      createdAt,
    },
    project: {
      id: 'proj-1',
      workspaceId: 'ws-1',
      tenantId: 'default',
      name: 'Demo',
      environment: 'public',
      seeds: [A],
      defaultScope: [A],
      labConfig: null,
      sandboxWriteAllowlist: [],
      createdAt,
    },
    personas: [],
    specs: [],
    threatModel: null,
    chainSteps: [],
    facts: [],
    graphEdges: [],
    assignments: [],
    approvals: [],
    exchangesSummary: [],
    coverageEntries: [],
    endpoints: [],
    endpointParams: [],
    apiDependencies: [],
    openProofGaps: [],
    patchProposals: [],
    replaySpecs: [],
    retestRuns: [],
    findings: [],
    provenanceCounts: {
      deterministic_floor: 0,
      agent_confirmed: 0,
      static_advisory: 0,
      open_proof_gap: 0,
    },
    messages: [],
    boardMembers: [],
    boardMessages: [],
    evidence: [],
    reports: [],
    cursor,
    hasModel: true,
    labTarget: null,
    localLabEnvEnabled: false,
  }
}

interface Observed {
  status: string
  connection: string
  error: string
}

/**
 * Event-driven synchronization: React commits (Probe's layout effect) and EventSource construction notify the
 * waiters, so each step awaits the commit it asserts on instead of guessing a wall-clock delay that loses the race
 * against React's scheduler and the 350ms refresh debounce under gate CPU contention.
 */
interface Waiter {
  ready: () => boolean
  resolve: () => void
}
const waiters = new Set<Waiter>()
function notifyWaiters(): void {
  for (const waiter of waiters) {
    if (!waiter.ready()) continue
    waiters.delete(waiter)
    waiter.resolve()
  }
}
/** A regression that never commits the awaited state fails with a diagnostic instead of hanging the file. */
const UNTIL_TIMEOUT_MS = 30_000
function until(ready: () => boolean): Promise<void> {
  if (ready()) return Promise.resolve()
  const awaited = ready.toString()
  return new Promise((resolve, reject) => {
    const waiter: Waiter = {
      ready,
      resolve: () => {
        clearTimeout(timer)
        resolve()
      },
    }
    const timer = setTimeout(() => {
      waiters.delete(waiter)
      reject(new Error(`timed out awaiting ${awaited}; runDataCalls=${rpc.runDataCalls}`))
    }, UNTIL_TIMEOUT_MS)
    waiters.add(waiter)
  })
}

interface Mounted {
  source: FakeEventSource
  observed: Observed
  toasts: string[]
  send: (command: never) => Promise<unknown>
  /** Text of the persistent run error banner, or '' when it is not mounted. */
  banner: () => string
  unmount: () => void
}

async function mountOpenProvider(failuresBeforeSuccess: number): Promise<Mounted> {
  const { container } = installDomGlobals()
  const React = await import('react')
  const { createRoot } = await import('react-dom/client')
  const data = (await import(DATA_TSX)) as typeof import('../src/components/run/data.tsx')
  FakeEventSource.instances = []
  rpc.runDataCalls = 0
  rpc.runDataFailuresLeft = failuresBeforeSuccess
  rpc.latest = fakeDetail('completed', 6)
  const observed: Observed = { status: '', connection: '', error: '' }
  const toasts: string[] = []
  let send: Mounted['send'] = async () => undefined
  let renderFailure: unknown
  function Probe() {
    const run = data.useRun()
    // Record committed (not merely rendered) state: layout effects run after the banner DOM mutations commit.
    React.useLayoutEffect(() => {
      observed.status = String(run.detail.run.status)
      observed.connection = run.connection
      observed.error = run.error
      send = run.send as Mounted['send']
      notifyWaiters()
    })
    return null
  }
  const root = createRoot(container as unknown as Element, {
    onUncaughtError: (failure: unknown) => {
      renderFailure = failure
      notifyWaiters()
    },
  })
  root.render(
    React.createElement(data.RunDataProvider, {
      initial: fakeDetail('running', 5) as never,
      // Only stale-state refresh toasts; the history backfill has its own notice path.
      onError: (message: string) => {
        if (/refresh/i.test(message)) toasts.push(message)
      },
      children: React.createElement(Probe),
    }),
  )
  try {
    // The stream opens in a passive effect after the first commit.
    await until(() => FakeEventSource.instances.length > 0 || renderFailure !== undefined)
    if (renderFailure !== undefined) throw renderFailure
    const source = FakeEventSource.instances[0]
    assert.ok(source, 'provider opened an EventSource')
    source.open()
    await until(() => observed.connection === 'live')
  } catch (failure) {
    // Never leak a mounted root into the next test (its late EventSource would pollute `instances`).
    root.unmount()
    throw failure
  }
  const source = FakeEventSource.instances[0]!
  return {
    source,
    observed,
    toasts,
    send: command => send(command),
    banner: () => findByTestId(container, 'run-error-banner')?.textContent ?? '',
    unmount: () => root.unmount(),
  }
}

function assertRecoveredOrSurfaced(observed: Observed): void {
  assert.equal(
    FakeEventSource.instances.length,
    1,
    'stream never re-opened (onopen recovery path not exercised)',
  )
  assert.equal(observed.connection, 'live')
  assert.ok(
    observed.status === 'completed' || observed.error !== '',
    `run page stale: status=${observed.status} connection=${observed.connection} error=${JSON.stringify(observed.error)} runDataCalls=${rpc.runDataCalls}`,
  )
}

test('live-event refresh failure while the stream stays open is surfaced, not silently stale', async () => {
  const mounted = await mountOpenProvider(1)
  try {
    mounted.source.emit(6, 'run.completed')
    // Debounced refresh rejects → the stale-state error commits.
    await until(() => mounted.observed.error !== '')
    assert.equal(rpc.runDataCalls, 1, 'the live event scheduled exactly one runData refresh')
    assertRecoveredOrSurfaced(mounted.observed)
    assert.match(mounted.observed.error, /refresh/i)
    assert.equal(
      mounted.toasts.length,
      1,
      'the stale-state error is also raised to the shell toast once',
    )
    assert.match(
      mounted.banner(),
      /could not refresh this run/,
      'the stale state stays on screen as a banner',
    )

    // Recovery: the next successful refresh applies server truth and clears the stale-state error.
    mounted.source.emit(7, 'run.completed')
    await until(() => mounted.observed.error === '')
    assert.equal(mounted.observed.status, 'completed')
    assert.equal(mounted.observed.error, '')
    assert.equal(mounted.banner(), '', 'a successful refresh clears the banner')
    assert.equal(mounted.toasts.length, 1)
  } finally {
    mounted.unmount()
  }
})

test('send(): command succeeds but the follow-up refresh fails → stale state is surfaced', async () => {
  const mounted = await mountOpenProvider(1)
  try {
    await mounted.send({ action: 'stop' } as never)
    await until(() => mounted.observed.error !== '')
    assert.equal(rpc.runDataCalls, 1)
    assertRecoveredOrSurfaced(mounted.observed)
    assert.match(mounted.observed.error, /refresh/i)
    assert.match(mounted.banner(), /could not refresh this run/)
  } finally {
    mounted.unmount()
  }
})

test('clean twin: a successful refresh applies server truth with no error', async () => {
  const mounted = await mountOpenProvider(0)
  try {
    mounted.source.emit(6, 'run.completed')
    await until(() => mounted.observed.status === 'completed')
    assert.equal(rpc.runDataCalls, 1)
    assertRecoveredOrSurfaced(mounted.observed)
    assert.equal(mounted.observed.status, 'completed')
    assert.equal(mounted.observed.error, '')
    assert.deepEqual(mounted.toasts, [])
    assert.equal(mounted.banner(), '')
  } finally {
    mounted.unmount()
  }
})
