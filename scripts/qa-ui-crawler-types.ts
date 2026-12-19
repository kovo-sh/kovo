// ============================================================================
// Types & Constants (pure, exported for unit tests)
// ============================================================================

export type CrawlScope = 'all' | 'project' | 'run' | 'modals' | 'settings'
export type ThemeMode = 'light' | 'dark'
export type ViolationSeverity = 'error' | 'warn'

export interface ViewportSpec {
  width: number
  height: number
  label: string
}

export interface CrawlerCliOptions {
  only: CrawlScope[]
  viewports: ViewportSpec[]
  themes: ThemeMode[]
  outDir: string
  failOnWarn: boolean
  screenshots: boolean
  help: boolean
}

export interface RectBox {
  left: number
  top: number
  right: number
  bottom: number
  width: number
  height: number
}

export interface LandmarkSnapshot {
  kind: 'tablist' | 'header' | 'dialog' | 'button'
  label: string
  selector: string
  rect: RectBox
  visible: boolean
  disabled?: boolean
  isPrimaryCta?: boolean
  scrollWidth: number
  clientWidth: number
  scrollHeight: number
  clientHeight: number
  overflowX: string
  overflowY: string
  textOverflow?: string
  insideDialog?: boolean
}

export interface CardSnapshot {
  label: string
  selector: string
  rect: RectBox
  scrollWidth: number
  clientWidth: number
  scrollHeight: number
  clientHeight: number
  overflowX: string
  overflowY: string
  textOverflow?: string
}

export interface SiblingControlItem {
  label: string
  tag: string
  rect: RectBox
}

export interface SiblingControlGroup {
  containerLabel: string
  items: SiblingControlItem[]
}

export interface TextNodeSample {
  text: string
  tag: string
  isCodeElement?: boolean
}

export interface BrokenCopyHit {
  token: string
  context: string
  tag: string
}

export interface OverflowContainerSample {
  label: string
  selector: string
  scrollWidth: number
  clientWidth: number
  overflowX: string
}

export interface DomGeometrySnapshot {
  viewport: { width: number; height: number }
  scrollTop: number
  docScrollWidth: number
  docClientWidth: number
  overflowContainers: OverflowContainerSample[]
  landmarks: LandmarkSnapshot[]
  cards: CardSnapshot[]
  siblingGroups: SiblingControlGroup[]
  textNodes: TextNodeSample[]
}

export interface FailedRequestRecord {
  url: string
  method: string
  status?: number
  errorText?: string
  resourceType?: string
}

export interface RuntimeEventSample {
  consoleErrors: string[]
  pageErrors: string[]
  failedRequests: FailedRequestRecord[]
}

export interface CheckContext {
  stateId: string
  route: string
  viewport: string
  theme: ThemeMode
  scrollTop: number
}

export interface QaViolation {
  severity: ViolationSeverity
  rule:
    | 'collapsed-control'
    | 'horizontal-overflow'
    | 'clipped-text'
    | 'sibling-overlap'
    | 'cta-outside-viewport'
    | 'dialog-outside-viewport'
    | 'broken-copy'
    | 'console-error'
    | 'page-error'
    | 'http-5xx'
    | 'failed-fetch'
    | 'input-clobbered'
    | 'smoke-navigation'
  message: string
  stateId: string
  route: string
  viewport: string
  theme: ThemeMode
  scrollTop: number
  detail?: Record<string, unknown>
}

export interface StateAuditResult {
  stateId: string
  route: string
  viewport: string
  theme: ThemeMode
  scrollPositionsChecked: number[]
  violations: QaViolation[]
  screenshotPaths: string[]
  durationMs: number
}

export interface InputStabilityResult {
  stateId: string
  inputLabel: string
  viewport: string
  theme: ThemeMode
  typedValue: string
  observedAfterMs: number
  observedValue: string
  stable: boolean
}

export interface CrawlerReport {
  generatedAt: string
  options: {
    only: CrawlScope[]
    viewports: string[]
    themes: ThemeMode[]
    outDir: string
    failOnWarn: boolean
    screenshots: boolean
  }
  fixture: {
    projectId: string
    subdomainsTotal: number
    subdomainsApproved: number
    subdomainsUnapproved: number
    reposCount: number
    personasCount: number
    runs: Record<string, string>
  }
  summary: {
    statesVisited: number
    checksExecuted: number
    errorCount: number
    warnCount: number
    inputChecksPassed: number
    inputChecksFailed: number
    passed: boolean
    byRule: Record<string, number>
  }
  inputStability: InputStabilityResult[]
  violations: QaViolation[]
  states: StateAuditResult[]
}
