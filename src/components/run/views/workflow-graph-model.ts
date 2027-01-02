// Pure workflow-graph model (split from workflow-graph.tsx): camera / collapse stores, semantic-zoom and
// minimap thresholds, phase folding, follow-live targeting, per-node info and the initial camera.
import { isTerminalRunStatus } from '../../../shared/run-status.ts'
import {
  clamp,
  deriveRound0PipelineState,
  host,
  isRound0ThreatModelWorker,
  plural,
} from '../format.ts'
import { PHASE_LABEL } from '../meta.ts'
import { aggStatus, planStepOf } from '../model.ts'
import type { FindingRow, RunEvent, RunModel } from '../model.ts'
import { bounds, isLive, WF } from './workflow-layout.ts'
import type { WfHead, WfLayout, WfNode } from './workflow-layout.ts'
import { lastRequestAt } from './workflow.tsx'

export interface Cam {
  x: number
  y: number
  k: number
}
/** Camera per run, kept across view switches. */
export const camStore = new Map<string, Cam>()
/** User-toggled phase collapse overrides per run (phase → collapsed), kept across view switches. */
export const phaseOverrideStore = new Map<string, Map<string, boolean>>()

/** Below this zoom the cards switch to semantic-zoom compact cards (glyph + large title). */
export const SEMANTIC_LOD_K = 0.8
/** The initial and follow-live cameras never frame work below this zoom. */
export const LEGIBILITY_FLOOR_K = 0.85
/** Width of a collapsed completed-phase summary lane, and the gap after it. */
export const COLLAPSED_PHASE_W = 196
export const COLLAPSED_PHASE_GAP = 48
/** The minimap appears only when the scaled graph exceeds this multiple of the viewport. */
export const MINIMAP_OVERFLOW_RATIO = 2

/** A finished worker phase that is neither live nor the run's current phase. */
export function isCompletedPhaseHead(head: WfHead, runPhase: string): boolean {
  return (
    head.phase !== 'report' &&
    !head.live &&
    head.phase !== runPhase &&
    head.n > 0 &&
    head.done >= head.n
  )
}

/**
 * Phases folded to summary lanes by default: every completed phase while work is still active;
 * on a finished run, every completed phase but the last so the final work column stays open.
 */
export function defaultCollapsedPhases(heads: readonly WfHead[], runPhase: string): Set<string> {
  const done = heads.filter(h => isCompletedPhaseHead(h, runPhase))
  const active = heads.some(
    h =>
      h.phase !== 'report' &&
      !isCompletedPhaseHead(h, runPhase) &&
      (h.live || h.phase === runPhase || (h.n > 0 && h.done < h.n)),
  )
  if (active) return new Set(done.map(h => h.phase))
  if (done.length < 2) return new Set()
  return new Set(done.slice(0, -1).map(h => h.phase))
}

export interface CollapsedHead {
  head: WfHead
  x: number
  w: number
  workerCount: number
  findingsCount?: number
}

/**
 * Re-pack the phase columns with collapsed phases folded into narrow summary lanes (their nodes and
 * edges hidden). Visible cards are lifted together when the rows above them belonged to folded phases.
 */
export function projectWorkflowLayout(
  L: WfLayout,
  collapsedPhases: ReadonlySet<string>,
): { layout: WfLayout; collapsedHeads: CollapsedHead[] } {
  if (!collapsedPhases.size) return { layout: L, collapsedHeads: [] }
  const heads: WfHead[] = []
  const collapsedHeads: CollapsedHead[] = []
  const dxByPhase = new Map<string, number>()
  let x = 0
  for (const h of L.heads) {
    if (h.phase !== 'report' && collapsedPhases.has(h.phase)) {
      heads.push({ ...h, x, w: COLLAPSED_PHASE_W })
      collapsedHeads.push({ head: h, x, w: COLLAPSED_PHASE_W, workerCount: h.n + h.earlier })
      x += COLLAPSED_PHASE_W + COLLAPSED_PHASE_GAP
      continue
    }
    dxByPhase.set(h.phase, x - h.x)
    heads.push(x === h.x ? h : { ...h, x })
    x += h.w + WF.PG
  }
  const kept = L.nodes.filter(n => dxByPhase.has(n.phase))
  const dy = Math.max(0, Math.min(...kept.map(n => n.y), L.report?.y ?? Infinity) - WF.HH)
  const shift = (n: WfNode): WfNode => {
    const dx = dxByPhase.get(n.phase) ?? 0
    return dx || dy ? { ...n, x: n.x + dx, y: n.y - dy } : n
  }
  const nodes = kept.map(shift)
  const report = L.report ? shift(L.report) : null
  const byId = new Map<string, WfNode>(nodes.map(n => [n.id, n]))
  if (report) byId.set(report.id, report)
  const edges = L.edges.filter(e => byId.has(e.from) && byId.has(e.to))
  const inc = new Map<string, string[]>()
  const out = new Map<string, string[]>()
  for (const e of edges) {
    inc.set(e.to, [...(inc.get(e.to) ?? []), e.from])
    out.set(e.from, [...(out.get(e.from) ?? []), e.to])
  }
  const W = Math.max(WF.NW, ...heads.map(h => h.x + h.w))
  const H = Math.max(WF.HH + WF.NH, ...nodes.map(n => n.y + WF.NH), report ? report.y + WF.NH : 0)
  return { layout: { ...L, nodes, byId, edges, inc, out, heads, W, H, report }, collapsedHeads }
}

/** Semantic zoom tier for a camera zoom. */
export function semanticZoomTier(k: number): 'compact' | 'full' {
  return k < SEMANTIC_LOD_K ? 'compact' : 'full'
}

/** The minimap only earns its corner when the scaled graph is far larger than the viewport. */
export function shouldShowMinimap(
  contentW: number,
  contentH: number,
  viewportW: number,
  viewportH: number,
  k: number,
): boolean {
  return (
    viewportW > 0 &&
    viewportH > 0 &&
    (contentW * k > viewportW * MINIMAP_OVERFLOW_RATIO ||
      contentH * k > viewportH * MINIMAP_OVERFLOW_RATIO)
  )
}

const liveRank = (status: string) =>
  status === 'running' ? 2 : status === 'paused' || status === 'waiting_approval' ? 1 : 0

/** Where the follow-live camera looks: the newest running (else paused) worker or stack, else the live phase. */
export function selectFollowLiveTarget(L: WfLayout): { node: WfNode | null; head: WfHead | null } {
  let node: WfNode | null = null,
    rank = 0,
    at = -Infinity
  for (const n of L.nodes) {
    const ms = n.kind === 'worker' ? [n.a!] : n.kind === 'stack' ? (n.members ?? []) : []
    for (const a of ms) {
      const r = liveRank(a.status)
      if (r && (r > rank || (r === rank && a.createdAt > at))) {
        node = n
        rank = r
        at = a.createdAt
      }
    }
  }
  const head =
    (node ? L.heads.find(h => h.phase === node.phase) : undefined) ??
    L.heads.find(h => h.live) ??
    null
  return { node, head }
}

export interface NodeInfo {
  facts: number
  findings: FindingRow[]
  idLabel: string
  host: string
  status: string
  reqs: number
  hosts: number
  hist?: string
  /** Running worker (live run): newest request time, or its start when it has made none yet. */
  activity?: { at: number | null; since: number }
  round0?: {
    stageShort: string
    mappedHosts: number
    totalHosts: number
    reqs: number
    live: boolean
  }
}

export function nodeInfo(
  m: RunModel,
  L: WfLayout,
  events: readonly RunEvent[],
): Map<string, NodeInfo> {
  const out = new Map<string, NodeInfo>()
  const runDone =
    isTerminalRunStatus(m.detail.activity?.lifecycle ?? m.detail.run.status) ||
    m.detail.run.phase === 'complete'
  for (const n of L.nodes) {
    if (n.kind === 'worker') {
      const a = n.a!
      const step = planStepOf(m, a)
      const hist = L.history.get(a.id)
      const round0State = isRound0ThreatModelWorker(a)
        ? deriveRound0PipelineState({ assignment: a, detail: m.detail, events })
        : null
      out.set(n.id, {
        facts: (m.factsByWorker.get(a.id) ?? []).filter(f => !f.tainted).length,
        findings: m.workerFindings.get(a.id) ?? [],
        idLabel: step ? '#' + step.seq + ' · P' + step.priority : (PHASE_LABEL[a.phase] ?? a.phase),
        host:
          round0State && round0State.counts.totalHosts > 1
            ? plural(round0State.counts.totalHosts, 'host')
            : host(a.sourceOrigins[0] ?? ''),
        status: a.status,
        reqs: round0State ? round0State.counts.requests : a.requestsUsed,
        hosts: round0State ? round0State.counts.totalHosts : 1,
        ...(hist !== undefined ? { hist } : {}),
        ...(a.status === 'running' && !runDone
          ? { activity: { at: lastRequestAt(m, a.id), since: a.createdAt } }
          : {}),
        ...(round0State
          ? {
              round0: {
                stageShort: round0State.stageShort,
                mappedHosts: round0State.counts.mappedHosts,
                totalHosts: round0State.counts.totalHosts,
                reqs: round0State.counts.requests,
                live: isLive(a),
              },
            }
          : {}),
      })
    } else if (n.kind === 'stack') {
      const ms = n.members!
      const seen = new Set<string>()
      const findings = ms
        .flatMap(a => m.workerFindings.get(a.id) ?? [])
        .filter(f => !seen.has(f.id) && !!seen.add(f.id))
      out.set(n.id, {
        facts: ms.reduce(
          (s, a) => s + (m.factsByWorker.get(a.id) ?? []).filter(f => !f.tainted).length,
          0,
        ),
        findings,
        idLabel: ms.length + ' workers',
        host: '',
        status: aggStatus(ms),
        reqs: ms.reduce((s, a) => s + a.requestsUsed, 0),
        hosts: new Set(ms.flatMap(a => a.sourceOrigins.slice(0, 1))).size,
      })
    } else if (n.kind === 'queue') {
      const st = n.steps!
      out.set(n.id, {
        facts: 0,
        findings: [],
        idLabel: plural(st.length, 'step'),
        host: '',
        status: 'queued',
        reqs: 0,
        hosts: 0,
      })
    }
  }
  return out
}

/** Initial-fit insets: phase bar (top) and the minimap footprint (right / bottom) when it shows. */
export const CAM_INSET = { top: 44, right: 224, bottom: 148 }

/**
 * Initial camera (A-136): show the whole graph when it fits at a legible zoom (≥ 0.85);
 * otherwise frame the live phase (or the largest open column, with the collapsed lanes just
 * before it when they fit) at 0.85–1×. The minimap inset applies only when the minimap shows.
 */
export function initialCamera(
  Lc: WfLayout,
  W: number,
  H: number,
  collapsed: ReadonlySet<string> = new Set(),
): Cam {
  const b = bounds(Lc)
  const top = CAM_INSET.top
  const frame = (right: number, bottom: number): Cam => {
    const availW = Math.max(160, W - right)
    const availH = Math.max(120, H - top - bottom)
    const kAll = Math.min(availW / b.w, availH / b.h)
    if (kAll >= LEGIBILITY_FLOOR_K) {
      const k = Math.min(1, kAll)
      return { k, x: (availW - b.w * k) / 2 - b.x * k, y: top - b.y * k }
    }
    let head: WfHead | undefined = Lc.heads.find(h => h.live && !collapsed.has(h.phase))
    if (!head)
      for (const h of Lc.heads) if (!collapsed.has(h.phase) && (!head || h.n > head.n)) head = h
    const fitK = Math.min(availW / ((head?.w ?? b.w) + WF.PAD * 2), availH / b.h)
    let k = clamp(fitK, LEGIBILITY_FLOOR_K, 1)
    let fx = head ? head.x - WF.PAD : b.x
    if (head) {
      // pull the folded lanes just before the live column into frame while the zoom stays legible
      let j = Lc.heads.indexOf(head)
      let first = head
      let before = Lc.heads[j - 1]
      while (before && collapsed.has(before.phase)) {
        const kk = Math.min(k, availW / (head.x + head.w - before.x + WF.PAD * 2))
        if (kk < LEGIBILITY_FLOOR_K) break
        k = kk
        first = before
        before = Lc.heads[--j - 1]
      }
      // a folded lane left out of frame must not peek in as a sliver at the left edge
      fx = first.x - (before && collapsed.has(before.phase) ? 24 : WF.PAD)
    }
    return {
      k,
      x: -fx * k + 16,
      y: Math.max(top - b.y * k, top + (availH - b.h * k) / 2 - b.y * k),
    }
  }
  const bare = frame(16, 56)
  return shouldShowMinimap(b.w, b.h, W, H, bare.k) ? frame(CAM_INSET.right, CAM_INSET.bottom) : bare
}

/** Width (px) of the floating inspector overlay covering the right of the canvas (0 when docked). */
export function paneInset(el: Element | null): number {
  return el ? parseFloat(getComputedStyle(el).getPropertyValue('--pane-inset')) || 0 : 0
}

/** Session flag: the graph entrance plays once per session (A-137). */
const GRAPH_SEEN_KEY = 'wf.graph.seen'
export function graphSeen(): boolean {
  try {
    return sessionStorage.getItem(GRAPH_SEEN_KEY) === '1'
  } catch {
    return false
  }
}
export function markGraphSeen() {
  try {
    sessionStorage.setItem(GRAPH_SEEN_KEY, '1')
  } catch {
    /* storage disabled: entrance simply replays */
  }
}

export const NO_OVERRIDES: ReadonlyMap<string, boolean> = new Map()
