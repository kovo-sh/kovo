// Workflow graph canvas (Agent W): HTML cards + one SVG edge layer inside a
// transform-panned canvas. The camera, minimap, tooltip and replay frames are
// driven imperatively (refs + rAF) so panning, zooming and replay never
// re-render React; React renders only when the layout, focus or filter change.
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import type { CSSProperties, PointerEvent as RPointerEvent } from 'react'
import { useRun } from '../data.tsx'
import { clamp, firstSentence, fmtN, fmtRel, plural } from '../format.ts'
import { useShortcuts } from '../keyboard.tsx'
import { DUR, EASE_CSS, ease, reducedMotion, T } from '../motion.tsx'
import { useTheme } from '../theme.ts'
import { allNodes, bounds, edgePath, hotEdges, nodeLineage, onCameraRequest, replaySpans, WF } from './workflow-layout.ts'
import type { WfLayout, WfNode } from './workflow-layout.ts'
import { DevGraphOverlayBar, useWorkflowOverlay } from './dev-workflow-overlay.tsx'
import { PhaseHeads, PhaseNavBar, ReplayBar, ZoomLegend } from './workflow-graph-chrome.tsx'
import {
  camStore, CAM_INSET, defaultCollapsedPhases, initialCamera, isCompletedPhaseHead, LEGIBILITY_FLOOR_K, nodeInfo, NO_OVERRIDES,
  paneInset, phaseOverrideStore, projectWorkflowLayout, selectFollowLiveTarget, semanticZoomTier, shouldShowMinimap,
} from './workflow-graph-model.ts'
import type { Cam } from './workflow-graph-model.ts'
import { Edge, NodeCard } from './workflow-graph-node.tsx'
import { paintMinimap, playLayoutTransition } from './workflow-graph-paint.ts'

export interface GraphProps {
  L: WfLayout
  /** Selected node id (a worker, stack or the queued-steps card), already resolved to the layout. */
  selId: string | null
  nomatch: Set<string>
  onSelect: (id: string | null) => void
  onExpand: (gid: string, on: boolean) => void
  onReport: () => void
  replay: boolean
  onReplayClose: () => void
  /** Opened from the keyboard (L / palette): render settled, no entrance (A-137). */
  skipEntrance?: boolean
}

export function WorkflowGraph({ L: fullL, selId, nomatch, onSelect, onExpand, onReport, replay, onReplayClose, skipEntrance }: GraphProps) {
  const { model, events, detail } = useRun()
  const runId = detail.run.id
  const runPhase = detail.run.phase
  const { theme } = useTheme()
  const devOverlay = useWorkflowOverlay(runId)

  // ---- collapsed completed phases: defaults + per-run user overrides; the selection's phase always opens
  const [ov, setOv] = useState(() => ({ runId, map: phaseOverrideStore.get(runId) ?? NO_OVERRIDES }))
  const overrides = ov.runId === runId ? ov.map : phaseOverrideStore.get(runId) ?? NO_OVERRIDES
  const setPhaseCollapsed = useCallback((phase: string, on: boolean) => {
    const next = new Map(phaseOverrideStore.get(runId) ?? NO_OVERRIDES)
    next.set(phase, on)
    phaseOverrideStore.set(runId, next)
    setOv({ runId, map: next })
  }, [runId])
  const baseCollapsed = useMemo(() => {
    const s = defaultCollapsedPhases(fullL.heads, runPhase)
    for (const h of fullL.heads) {
      const on = overrides.get(h.phase)
      if (on === false) s.delete(h.phase)
      else if (on && isCompletedPhaseHead(h, runPhase)) s.add(h.phase)
    }
    return s
  }, [fullL.heads, runPhase, overrides])
  const selPhase = selId ? fullL.byId.get(selId)?.phase : undefined
  const collapsed = useMemo(() => {
    if (!selPhase || !baseCollapsed.has(selPhase)) return baseCollapsed
    const s = new Set(baseCollapsed)
    s.delete(selPhase)
    return s
  }, [baseCollapsed, selPhase])
  const collapsedRef = useRef(collapsed)
  collapsedRef.current = collapsed
  const baseCollapsedRef = useRef(baseCollapsed)
  baseCollapsedRef.current = baseCollapsed
  // Selecting into a folded phase opens it for good (it stays open after the selection moves on).
  useEffect(() => {
    if (selPhase && baseCollapsedRef.current.has(selPhase)) setPhaseCollapsed(selPhase, false)
  }, [selId, selPhase, setPhaseCollapsed])
  const projected = useMemo(() => projectWorkflowLayout(fullL, collapsed), [fullL, collapsed])
  const L = projected.layout
  const collapsedLanes = useMemo(() => new Map(projected.collapsedHeads.map(c => {
    const seen = new Set<string>()
    for (const a of model.detail.assignments) if (a.phase === c.head.phase) for (const f of model.workerFindings.get(a.id) ?? []) seen.add(f.id)
    return [c.head.phase, { ...c, findingsCount: seen.size }] as const
  })), [projected, model])

  const vpRef = useRef<HTMLDivElement>(null)
  const cvRef = useRef<HTMLDivElement>(null)
  const miniRef = useRef<HTMLCanvasElement>(null)
  const zlRef = useRef<HTMLSpanElement>(null)
  const tipRef = useRef<HTMLDivElement>(null)
  const cam = useRef<Cam | null>(camStore.get(runId) ?? null)
  const camAnim = useRef<() => void>(() => {})
  const [zoomTier, setZoomTier] = useState<'compact' | 'full'>('full')
  const [showMinimap, setShowMinimap] = useState(false)
  const showMiniRef = useRef(showMinimap)
  showMiniRef.current = showMinimap
  const [phaseCur, setPhaseCur] = useState(0)
  const [hover, setHover] = useState<string | null>(null)
  const hoverRef = useRef<string | null>(null)
  hoverRef.current = hover
  const Lref = useRef(L)
  Lref.current = L
  const selRef = useRef(selId)
  selRef.current = selId

  // ---- follow-live camera: on by default while work is live; any manual camera move disengages it
  const liveTarget = useMemo(() => selectFollowLiveTarget(L), [L])
  const hasLiveTarget = liveTarget.node !== null || L.heads.some(h => h.live)
  const [followLive, setFollowLiveState] = useState(() => hasLiveTarget && !selId)
  const followRef = useRef(followLive)
  const setFollow = useCallback((on: boolean) => {
    if (followRef.current === on) return
    followRef.current = on
    setFollowLiveState(on)
  }, [])
  const followRun = useRef(runId)
  useEffect(() => {
    if (followRun.current === runId) return
    followRun.current = runId
    setFollow(hasLiveTarget)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runId, setFollow])
  const restoredCam = useRef(cam.current !== null)

  const info = useMemo(() => nodeInfo(model, L, events), [model, L, events])

  // ---- focus: hover is transient, selection persists
  const focusId = hover ?? selId
  const focus = useMemo(() => {
    if (!focusId || !L.byId.has(focusId)) return null
    const { up, down } = nodeLineage(L, focusId)
    const nodes = new Set([focusId, ...up, ...down])
    // An isolated node has no lineage to highlight: dimming everything else would only hide context (A-139).
    if (nodes.size <= 1) return null
    return { nodes, edges: hotEdges(L, focusId, up, down) }
  }, [L, focusId])
  const hotRef = useRef(focus)
  hotRef.current = focus

  // ---- replay state (frames are imperative)
  const rspan = useMemo(() => replaySpans(L, model, events), [L, model, events])
  const rspanRef = useRef(rspan)
  rspanRef.current = rspan
  const timeline = useMemo(() => ({
    facts: model.detail.facts.map(f => f.createdAt).sort((a, b) => a - b),
    verified: events.filter(e => e.kind === 'finding.verified').map(e => e.createdAt).sort((a, b) => a - b),
  }), [model, events])
  const rp = useRef({ on: false, t: 0, playing: false, speed: 2, follow: true, shown: new Set<string>() })
  const [rpUi, setRpUi] = useState({ playing: false, speed: 2 })
  const rpTimeRef = useRef<HTMLSpanElement>(null)
  const scrubRef = useRef<HTMLDivElement>(null)
  const rpStatsRef = useRef<HTMLSpanElement>(null)
  const rpRaf = useRef(0)

  // ------------------------------------------------------------ minimap
  const miniGeo = useRef({ s: 1, ox: 0, oy: 0 })
  const drawMini = useCallback(() => {
    const cvs = miniRef.current, vp = vpRef.current, c = cam.current
    if (!cvs || !vp || !c) return
    const rpT = rp.current.on ? rp.current.t : null
    const geo = paintMinimap(cvs, vp, c, Lref.current, hotRef.current, rpT, rspanRef.current.spans, selRef.current, model.workerFindings)
    if (geo) miniGeo.current = geo
  }, [model])

  // ------------------------------------------------------------ camera
  const applyCam = useCallback(() => {
    const c = cam.current, vp = vpRef.current, cv = cvRef.current
    if (!c || !vp || !cv) return
    cv.style.transform = `translate(${c.x}px,${c.y}px) scale(${c.k})`
    vp.style.setProperty('--k', String(c.k))
    vp.style.setProperty('--bx', c.x + 'px')
    vp.style.setProperty('--by', c.y + 'px')
    if (zlRef.current) zlRef.current.textContent = Math.round(c.k * 100) + '%'
    setZoomTier(semanticZoomTier(c.k))
    const b = bounds(Lref.current)
    setShowMinimap(shouldShowMinimap(b.w, b.h, vp.clientWidth, vp.clientHeight, c.k))
    const cx = (vp.clientWidth * 0.4 - c.x) / c.k
    let cur = 0
    Lref.current.heads.forEach((h, i) => { if (h.x <= cx) cur = i })
    setPhaseCur(cur)
    camStore.set(runId, c)
    drawMini()
  }, [drawMini, runId])

  const camTo = useCallback((t: Cam, dur: number = DUR.camera) => {
    const c = cam.current
    if (!c) return
    camAnim.current()
    const from = { ...c }
    const ms = T(dur)
    if (!ms) { Object.assign(c, t); applyCam(); return }
    const t0 = performance.now()
    let raf = 0
    const step = (now: number) => {
      const p = Math.min(1, (now - t0) / ms), e = ease(p)
      c.x = from.x + (t.x - from.x) * e
      c.y = from.y + (t.y - from.y) * e
      c.k = from.k + (t.k - from.k) * e
      applyCam()
      if (p < 1) raf = requestAnimationFrame(step)
    }
    raf = requestAnimationFrame(step)
    camAnim.current = () => cancelAnimationFrame(raf)
  }, [applyCam])

  const zoomAt = useCallback((f: number, px: number, py: number, animate: boolean) => {
    const c = cam.current
    if (!c) return
    const k = clamp(c.k * f, 0.12, 1.6)
    const wx = (px - c.x) / c.k, wy = (py - c.y) / c.k
    const t = { k, x: px - wx * k, y: py - wy * k }
    if (animate) camTo(t, 200)
    else { camAnim.current(); Object.assign(c, t); applyCam() }
  }, [applyCam, camTo])

  const fit = useCallback(() => {
    const vp = vpRef.current
    if (!vp) return
    setFollow(false)
    const b = bounds(Lref.current)
    const W = vp.clientWidth - paneInset(vp), H = vp.clientHeight - 100
    const k = clamp(Math.min(W / b.w, H / b.h), 0.12, 1)
    camTo({ k, x: (W - b.w * k) / 2 - b.x * k, y: 44 + (H - b.h * k) / 2 - b.y * k })
  }, [camTo, setFollow])

  const initialCam = useCallback((): Cam => {
    const vp = vpRef.current!
    return initialCamera(Lref.current, vp.clientWidth - paneInset(vp), vp.clientHeight, collapsedRef.current)
  }, [])

  /** Frame the live worker (or the live / largest open phase) at a legible zoom. */
  const panToLive = useCallback((dur: number = 240) => {
    const vp = vpRef.current, c = cam.current
    if (!vp || !c) return
    const Lc = Lref.current
    const { node, head: liveHead } = selectFollowLiveTarget(Lc)
    let head = liveHead
    if (!head) for (const h of Lc.heads) if (h.phase !== 'report' && !collapsedRef.current.has(h.phase) && (!head || h.n >= head.n)) head = h
    const k = Math.min(1.6, Math.max(c.k, LEGIBILITY_FLOOR_K))
    const W = vp.clientWidth - paneInset(vp), H = vp.clientHeight
    const b = bounds(Lc)
    const top = CAM_INSET.top
    const cx = node ? node.x + WF.NW / 2 : head ? head.x + head.w / 2 : b.x + b.w / 2
    const cy = node ? node.y + WF.NH / 2 : b.y + b.h / 2
    const x = b.w * k <= W - 32
      ? (W - b.w * k) / 2 - b.x * k
      : clamp(W * 0.5 - cx * k, W - 16 - (b.x + b.w) * k, 16 - b.x * k)
    const y = b.h * k <= H - top - 56
      ? top - b.y * k
      : clamp(H * 0.45 - cy * k, H - 56 - (b.y + b.h) * k, top - b.y * k)
    if (Math.abs(x - c.x) < 1 && Math.abs(y - c.y) < 1 && Math.abs(k - c.k) < 0.001) return
    camTo({ k, x, y }, dur)
  }, [camTo])

  const reveal = useCallback((id: string, center: boolean) => {
    const Lc = Lref.current, n = Lc.byId.get(id), vp = vpRef.current, c = cam.current
    if (!n || !vp || !c) return
    const W = vp.clientWidth - paneInset(vp), H = vp.clientHeight
    let k = c.k
    if (k < 0.62 && center) k = 0.8
    const sx = n.x * k + c.x, sy = n.y * k + c.y, sw = WF.NW * k, sh = WF.NH * k
    const inView = sx > 40 && sy > 50 && sx + sw < W - (showMiniRef.current ? 220 : 20) && sy + sh < H - 60
    if (inView && k === c.k && !center) return
    const b = bounds(Lc)
    const fitsV = b.h * k <= H - 60
    camTo({
      k, x: W * 0.42 - (n.x + WF.NW / 2) * k,
      y: fitsV ? (k === c.k ? c.y : Math.max(46 - b.y * k, (H - 30 - b.h * k) / 2 - b.y * k)) : H * 0.45 - (n.y + WF.NH / 2) * k,
    })
  }, [camTo])
  const revealRef = useRef(reveal)
  revealRef.current = reveal

  // mount: restore or compute the camera
  useLayoutEffect(() => {
    if (!cam.current) cam.current = initialCam()
    applyCam()
    const vp = vpRef.current!
    const ro = new ResizeObserver(() => applyCam())
    ro.observe(vp)
    return () => { ro.disconnect(); camAnim.current() }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  useEffect(() => { applyCam() }, [applyCam, focus, selId, theme, L])
  useEffect(() => { if (showMinimap) drawMini() }, [showMinimap, drawMini])

  // follow-live: keep the newest live worker framed as workers arrive (the first frame is the initial camera)
  const followKey = liveTarget.node ? liveTarget.node.id : liveTarget.head?.phase ?? ''
  const followMounted = useRef(false)
  useEffect(() => {
    const first = !followMounted.current
    followMounted.current = true
    if (first && !restoredCam.current) return
    if (followRef.current && !rp.current.on) panToLive()
  }, [followKey, L.W, panToLive])

  // phase nav into a folded phase: expand it, then land on its cards once the layout re-packs
  const pendingJump = useRef<string | null>(null)
  const jumpToPhase = (phase: string) => {
    setFollow(false)
    rp.current.follow = false
    if (collapsedRef.current.has(phase)) { pendingJump.current = phase; setPhaseCollapsed(phase, false); return }
    const h = Lref.current.heads.find(x => x.phase === phase), c = cam.current
    if (h && c) camTo({ k: c.k, x: 24 - h.x * c.k, y: c.y }, 240)
  }
  useEffect(() => {
    const phase = pendingJump.current
    if (!phase || collapsed.has(phase)) return
    pendingJump.current = null
    const h = L.heads.find(x => x.phase === phase), c = cam.current
    if (h && c) camTo({ k: c.k, x: 24 - h.x * c.k, y: c.y }, 240)
  }, [L, collapsed, camTo])
  const toggleFollow = () => {
    if (followRef.current) { setFollow(false); return }
    setFollow(true)
    panToLive()
  }

  // the camera eases to the selection (first mount: centre it)
  const firstReveal = useRef(true)
  useEffect(() => {
    if (!selId) return
    const center = firstReveal.current
    firstReveal.current = false
    const t = setTimeout(() => revealRef.current(selId, center), center ? 60 : 0)
    return () => clearTimeout(t)
  }, [selId])
  useEffect(() => onCameraRequest(r => { if (r.type === 'center') revealRef.current(r.id, true) }), [])

  // ------------------------------------------------------------ enter / FLIP / live updates
  const prevPos = useRef<Map<string, { x: number; y: number }> | null>(null)
  const prevEdges = useRef<Set<string>>(new Set())
  useLayoutEffect(() => {
    const cv = cvRef.current
    if (!cv) return
    playLayoutTransition(cv, L, prevPos.current, prevEdges.current, skipEntrance, (id, center) => revealRef.current(id, center))
    const nodes = allNodes(L)
    prevPos.current = new Map(nodes.map(n => [n.id, { x: n.x, y: n.y }]))
    prevEdges.current = new Set(L.edges.map(e => e.key))
    if (rp.current.on) applyReplay(true)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [L])

  // ------------------------------------------------------------ replay
  const applyReplay = useCallback((force: boolean) => {
    const cv = cvRef.current
    if (!cv || !rp.current.on) return
    const Lc = Lref.current
    const { spans, t0, t1 } = rspanRef.current
    const t = rp.current.t
    let started = 0
    for (const n of allNodes(Lc)) {
      const el = cv.querySelector<HTMLElement>(`[data-n="${CSS.escape(n.id)}"]`)
      const s = spans.get(n.id)
      if (!el || !s) continue
      const vis = s.t0 <= t
      let state = !vis ? 'hidden' : n.kind === 'report' || n.kind === 'queue' ? 'now' : t < s.t1 ? 'live' : 'now'
      if (state === 'live' && !Number.isFinite(s.t1) && t >= t1 - 1) state = 'now'
      if (el.dataset.rp !== state) el.dataset.rp = state
      if (n.kind === 'worker' && vis) started++
      if (n.kind === 'stack' && s.spans) {
        const k = s.spans.filter(x => x[0] <= t).length
        started += k
        const idEl = el.querySelector<HTMLElement>('[data-wf-id]')
        const txt = (k < s.spans.length ? k + ' of ' : '') + s.spans.length + ' workers'
        if (idEl && idEl.textContent !== txt) idEl.textContent = txt
        el.querySelectorAll<HTMLElement>('[data-wf-ticks] i').forEach((ti, j) => { ti.style.opacity = s.spans![j] && s.spans![j][0] <= t ? '' : '0.2' })
      }
    }
    const shown = rp.current.shown
    for (const e of Lc.edges) {
      const el = cv.querySelector<SVGPathElement>(`path[data-e="${CSS.escape(e.key)}"]`)
      if (!el) continue
      const a = spans.get(e.from), b = spans.get(e.to)
      const vis = !!a && !!b && a.t0 <= t && b.t0 <= t
      if (vis && !shown.has(e.key)) {
        shown.add(e.key)
        el.removeAttribute('data-rp')
        if (!force && !reducedMotion() && e.kind !== 'causal') {
          el.animate([{ strokeDasharray: '1', strokeDashoffset: '1' }, { strokeDasharray: '1', strokeDashoffset: '0' }], { duration: 600, easing: EASE_CSS })
        }
      } else if (!vis) { shown.delete(e.key); el.dataset.rp = 'hidden' }
    }
    const count = (arr: number[]) => { let lo = 0, hi = arr.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (arr[mid] <= t) lo = mid + 1; else hi = mid } return lo }
    const p = (t - t0) / (t1 - t0 || 1)
    if (rpTimeRef.current) rpTimeRef.current.textContent = fmtRel(t, t0)
    scrubRef.current?.style.setProperty('--p', clamp(p, 0, 1).toFixed(4))
    if (rpStatsRef.current) {
      rpStatsRef.current.innerHTML = `<span><b>${started}</b> / ${model.detail.assignments.length} workers</span><span><b>${fmtN(count(timeline.facts))}</b> facts</span><span><b>${count(timeline.verified)}</b> verified</span>`
    }
    // follow the frontier until the user pans
    if (!force && rp.current.follow) {
      const c = cam.current, vp = vpRef.current
      if (c && vp) {
        let fx = -1e9
        for (const n of allNodes(Lc)) { const s = spans.get(n.id); if (s && s.t0 <= t) fx = Math.max(fx, n.x + WF.NW) }
        if (fx > 0) {
          const b = bounds(Lc)
          const want = Math.min(16 - b.x * c.k, vp.clientWidth * 0.7 - fx * c.k)
          if (Math.abs(want - c.x) > 0.5) { c.x += (want - c.x) * (reducedMotion() ? 1 : 0.1); applyCam() }
        }
      }
    }
    drawMini()
  }, [applyCam, drawMini, model, timeline])
  const applyReplayRef = useRef(applyReplay)
  applyReplayRef.current = applyReplay

  const loop = useCallback(() => {
    cancelAnimationFrame(rpRaf.current)
    let last = performance.now()
    const step = (now: number) => {
      const r = rp.current
      if (!r.on || !r.playing) return
      const { t0, t1 } = rspanRef.current
      const dt = now - last
      last = now
      r.t = Math.min(t1, r.t + dt * (t1 - t0) / 16000 * r.speed)
      applyReplayRef.current(false)
      if (r.t >= t1) { r.playing = false; setRpUi(u => ({ ...u, playing: false })); return }
      rpRaf.current = requestAnimationFrame(step)
    }
    rpRaf.current = requestAnimationFrame(step)
  }, [])

  const clearReplay = useCallback(() => {
    const cv = cvRef.current
    if (!cv) return
    cv.querySelectorAll<HTMLElement>('[data-rp]').forEach(el => el.removeAttribute('data-rp'))
    cv.querySelectorAll<HTMLElement>('[data-wf-id][data-def]').forEach(el => { el.textContent = el.dataset.def ?? el.textContent })
    cv.querySelectorAll<HTMLElement>('[data-wf-ticks] i').forEach(el => { el.style.opacity = '' })
  }, [])

  useEffect(() => {
    if (!replay) return
    const { t0 } = rspanRef.current
    rp.current = { on: true, t: t0, playing: true, speed: 2, follow: true, shown: new Set() }
    setFollow(false)
    setRpUi({ playing: true, speed: 2 })
    applyReplayRef.current(true)
    // camera: whole height, start at the left edge
    const vp = vpRef.current, c = cam.current
    if (vp && c) {
      const b = bounds(Lref.current)
      const H = vp.clientHeight
      const k = clamp((H - 150) / b.h, 0.45, 0.86)
      camTo({ k, x: 16 - b.x * k, y: Math.max(46 - b.y * k, (H - 80 - b.h * k) / 2 - b.y * k) }, 420)
    }
    const start = setTimeout(loop, T(420))
    return () => {
      clearTimeout(start)
      cancelAnimationFrame(rpRaf.current)
      rp.current.on = false
      clearReplay()
      drawMini()
    }
  }, [replay, loop, camTo, clearReplay, drawMini, setFollow])

  const togglePlay = useCallback(() => {
    const r = rp.current
    if (!r.on) return
    if (r.playing) { r.playing = false; cancelAnimationFrame(rpRaf.current) }
    else {
      const { t0, t1 } = rspanRef.current
      if (r.t >= t1) { r.t = t0; r.shown = new Set(); r.follow = true; applyReplayRef.current(true) }
      r.playing = true
      loop()
    }
    setRpUi(u => ({ ...u, playing: r.playing }))
  }, [loop])
  const setSpeed = (s: number) => { rp.current.speed = s; setRpUi(u => ({ ...u, speed: s })) }
  const scrubTo = (clientX: number) => {
    const el = scrubRef.current
    if (!el) return
    const r = el.getBoundingClientRect()
    const { t0, t1 } = rspanRef.current
    rp.current.t = t0 + clamp((clientX - r.left) / r.width, 0, 1) * (t1 - t0)
    rp.current.follow = true
    applyReplayRef.current(true)
    // keep the camera on the frontier while scrubbing
    applyReplayRef.current(false)
  }

  // ------------------------------------------------------------ pointer: pan, hover, click
  const drag = useRef<{ x: number; y: number; cx: number; cy: number; moved: boolean; id: number; node: string | null; expand: string | null } | null>(null)
  const hideTip = () => tipRef.current?.removeAttribute('data-open')
  const showTip = (n: WfNode, x: number, y: number) => {
    const tip = tipRef.current
    if (!tip) return
    const [b, o] = tip.children as unknown as HTMLElement[]
    if (n.kind === 'worker') { b.textContent = n.a!.title; o.textContent = firstSentence(n.a!.objective) }
    else if (n.kind === 'stack') { b.textContent = n.g!.title + ' × ' + n.members!.length; o.textContent = 'Stacked because the workers share one objective template. Click to inspect, Expand to lay them out.' }
    else if (n.kind === 'queue') { b.textContent = plural(n.steps!.length, 'chain step') + ' queued'; o.textContent = 'Planned by the coordinator, not yet dispatched to a worker. Click to review or cancel them.' }
    else { b.textContent = 'Report'; o.textContent = 'Open the report' }
    const vw = window.innerWidth
    tip.style.left = Math.min(x + 14, vw - 316) + 'px'
    tip.style.top = (y + 16) + 'px'
    tip.dataset.open = ''
  }
  const onPointerDown = (e: RPointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return
    const c = cam.current
    if (!c) return
    const t = e.target as Element
    if (t.closest('[data-wf-float]')) return
    hideTip()
    drag.current = {
      x: e.clientX, y: e.clientY, cx: c.x, cy: c.y, moved: false, id: e.pointerId,
      node: (t.closest('[data-n]') as HTMLElement | null)?.dataset.n ?? null,
      expand: (t.closest('[data-wfexpand]') as HTMLElement | null)?.dataset.wfexpand ?? null,
    }
    camAnim.current()
  }
  const onPointerMove = (e: RPointerEvent<HTMLDivElement>) => {
    const d = drag.current
    const c = cam.current
    if (d && c) {
      const dx = e.clientX - d.x, dy = e.clientY - d.y
      if (!d.moved && Math.hypot(dx, dy) > 4) {
        d.moved = true
        vpRef.current?.setPointerCapture(d.id)
        vpRef.current?.setAttribute('data-panning', '')
        hideTip()
        if (hoverRef.current) setHover(null)
      }
      if (d.moved) { c.x = d.cx + dx; c.y = d.cy + dy; rp.current.follow = false; setFollow(false); applyCam() }
      return
    }
    const t = e.target as Element
    const el = t.closest('[data-n]') as HTMLElement | null
    const id = el && !t.closest('[data-wf-float]') ? el.dataset.n! : null
    if (id !== hoverRef.current) setHover(id)
    const n = id ? Lref.current.byId.get(id) : null
    if (n) showTip(n, e.clientX, e.clientY)
    else hideTip()
  }
  const onPointerUp = () => {
    const d = drag.current
    drag.current = null
    vpRef.current?.removeAttribute('data-panning')
    if (!d || d.moved) return
    if (d.expand) { onExpand(d.expand, true); return }
    if (d.node === 'report') { onReport(); return }
    if (d.node) { setFollow(false); onSelect(d.node === selRef.current ? null : d.node); return }
    if (selRef.current) onSelect(null)
  }

  // wheel: zoom around the cursor; shift+wheel or trackpad pans (non-passive)
  useEffect(() => {
    const vp = vpRef.current
    if (!vp) return
    const onWheel = (e: WheelEvent) => {
      if ((e.target as Element).closest('[data-wf-float]')) return
      e.preventDefault()
      hideTip()
      camAnim.current()
      rp.current.follow = false
      setFollow(false)
      const c = cam.current
      if (!c) return
      const r = vp.getBoundingClientRect()
      if (!e.ctrlKey && (e.shiftKey || Math.abs(e.deltaX) > Math.abs(e.deltaY) || (e.deltaMode === 0 && Math.abs(e.deltaY) < 40 && e.deltaX !== 0))) {
        c.x -= e.shiftKey ? e.deltaY : e.deltaX
        if (!e.shiftKey) c.y -= 0
        applyCam()
        return
      }
      const f = Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0018))
      zoomAt(f, e.clientX - r.left, e.clientY - r.top, false)
    }
    vp.addEventListener('wheel', onWheel, { passive: false })
    return () => vp.removeEventListener('wheel', onWheel)
  }, [applyCam, zoomAt, setFollow])

  // minimap: click or drag to move
  const miniDown = useRef(false)
  const miniGo = (e: RPointerEvent<HTMLDivElement>, animate: boolean) => {
    const c = cam.current, vp = vpRef.current
    if (!c || !vp) return
    const r = e.currentTarget.getBoundingClientRect()
    const { s, ox, oy } = miniGeo.current
    const wx = (e.clientX - r.left - ox) / s, wy = (e.clientY - r.top - oy) / s
    const t = { k: c.k, x: (vp.clientWidth - paneInset(vp)) / 2 - wx * c.k, y: vp.clientHeight / 2 - wy * c.k }
    rp.current.follow = false
    setFollow(false)
    if (animate) camTo(t, 240)
    else { camAnim.current(); Object.assign(c, t); applyCam() }
  }

  // ------------------------------------------------------------ keyboard
  const readingOrder = useMemo(() => L.nodes.slice().sort((a, b) => a.x - b.x || a.y - b.y), [L])
  const move = (dir: 'left' | 'right' | 'up' | 'down') => {
    const cur = selId ? L.byId.get(selId) : undefined
    if (!cur) { if (readingOrder[0]) onSelect(readingOrder[0].id); return }
    let best: WfNode | null = null, bs = 1e12
    for (const n of L.nodes) {
      if (n === cur) continue
      const dx = n.x - cur.x, dy = n.y - cur.y
      let s: number
      if (dir === 'right') { if (dx <= 0) continue; s = dx + Math.abs(dy) * 2.2 }
      else if (dir === 'left') { if (dx >= 0) continue; s = -dx + Math.abs(dy) * 2.2 }
      else if (dir === 'down') { if (dy <= 0 || Math.abs(dx) > WF.NW / 2) continue; s = dy + Math.abs(dx) }
      else { if (dy >= 0 || Math.abs(dx) > WF.NW / 2) continue; s = -dy + Math.abs(dx) }
      if (s < bs) { bs = s; best = n }
    }
    if (best) onSelect(best.id)
  }
  const step = (d: number) => {
    const i = selId ? readingOrder.findIndex(n => n.id === selId) : -1
    const next = readingOrder[i < 0 ? (d > 0 ? 0 : readingOrder.length - 1) : clamp(i + d, 0, readingOrder.length - 1)]
    if (next) onSelect(next.id)
  }
  const centerZoom = (f: number) => { const vp = vpRef.current; if (vp) zoomAt(f, vp.clientWidth / 2, vp.clientHeight / 2, true) }
  useShortcuts([
    { key: 'ArrowRight', run: () => move('right') },
    { key: 'ArrowLeft', run: () => move('left') },
    { key: 'ArrowDown', run: () => move('down') },
    { key: 'ArrowUp', run: () => move('up') },
    { key: 'j', run: () => step(1) },
    { key: 'k', run: () => step(-1) },
    { key: ['+', '='], run: () => centerZoom(1.2) },
    { key: ['-', '_'], run: () => centerZoom(1 / 1.2) },
    { key: ['0', '!'], run: fit },
    { key: ['Enter', 'o'], run: () => { if (selId) reveal(selId, true); else if (readingOrder[0]) onSelect(readingOrder[0].id) } },
    { key: ' ', run: () => { if (!replay) return false; togglePlay() } },
  ])

  // ------------------------------------------------------------ render
  const reportSub = L.report && model.report ? (model.report.partial ? 'Partial report' : 'Final report') + ' · ' + plural(model.findings.length, 'finding') : ''
  const svgW = L.W + 200, svgH = L.H + 200
  return <><DevGraphOverlayBar overlay={devOverlay} L={fullL} onSelect={onSelect} /><div
    className="group/wf @container/wf relative flex min-h-0 flex-1 flex-col [contain:paint]"
    data-focus={focus ? '' : undefined}
    data-lod={zoomTier === 'compact' ? '' : undefined}
    data-zoom-tier={zoomTier}
    data-follow-live={followLive ? '' : undefined}
    data-replaying={replay ? '' : undefined}
  >
    <div
      ref={vpRef}
      className="relative min-h-0 flex-1 cursor-grab touch-none overflow-hidden bg-canvas outline-none focus-visible:shadow-[inset_0_0_0_2px_var(--accent-line)] data-[panning]:cursor-grabbing"
      style={{
        backgroundImage: 'radial-gradient(var(--dot) 1px, transparent 1.2px)',
        backgroundSize: 'calc(20px * var(--k, 1)) calc(20px * var(--k, 1))',
        backgroundPosition: 'var(--bx, 0) var(--by, 0)',
      }}
      tabIndex={0}
      aria-label="Workflow graph. Arrow keys move between workers."
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onScroll={e => { e.currentTarget.scrollLeft = 0; e.currentTarget.scrollTop = 0 }}
      onPointerCancel={() => { drag.current = null; vpRef.current?.removeAttribute('data-panning') }}
      onPointerLeave={() => { if (!drag.current && hoverRef.current) setHover(null); hideTip() }}
      onDoubleClick={e => { const el = (e.target as Element).closest('[data-wf-kind="stack"]') as HTMLElement | null; if (el?.dataset.n) onExpand(el.dataset.n, true) }}
    >
      <div ref={cvRef} className="absolute left-0 top-0 origin-top-left will-change-transform" style={{ '--nw': WF.NW + 'px', '--nh': WF.NH + 'px' } as CSSProperties}>
        <svg className="pointer-events-none absolute left-0 top-0 overflow-visible" width={svgW} height={svgH} aria-hidden="true">
          <defs>
            {(['rw-wf-ah', 'rw-wf-ahh'] as const).map(id => <marker key={id} id={id} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1 7 4 0 7Z" className={id === 'rw-wf-ah' ? 'fill-[var(--edge)]' : 'fill-accent'} /></marker>)}
          </defs>
          {L.edges.map(e => <Edge key={e.key} e={e} d={edgePath(L, e)} hot={!!focus?.edges.has(e.key)} />)}
        </svg>
        <PhaseHeads
          L={L}
          collapsedLanes={collapsedLanes}
          runPhase={runPhase}
          report={model.report}
          selPhase={selPhase}
          onSelect={onSelect}
          onExpand={onExpand}
          setFollow={setFollow}
          setPhaseCollapsed={setPhaseCollapsed}
        />
        {allNodes(L).map(n => <NodeCard
          key={n.id}
          n={n}
          info={info.get(n.id)}
          flags={{
            sel: n.id === selId,
            hot: !!focus?.nodes.has(n.id),
            nomatch: nomatch.has(n.id),
            member: n.kind === 'worker' && L.stacks.of.has(n.id),
            hist: n.kind === 'worker' && L.history.has(n.id),
          }}
          reportSub={reportSub}
          devOverlay={devOverlay}
        />)}
      </div>
      {!L.nodes.length && <div className="pointer-events-none absolute inset-0 flex items-center justify-center"><span className="text-[12.5px] text-fg-subtle">No workers match.</span></div>}
    </div>

    <PhaseNavBar
      heads={L.heads}
      phaseCur={phaseCur}
      collapsed={collapsed}
      onJump={jumpToPhase}
      followLive={followLive}
      onToggleFollow={toggleFollow}
    />

    <ZoomLegend zlRef={zlRef} onZoom={centerZoom} onFit={fit} edges={L.edges} steps={model.detail.chainSteps} />


    {showMinimap && <div
      data-wf-float=""
      data-testid="wf-minimap"
      className="absolute bottom-3 right-[calc(var(--pane-inset,0px)+12px)] z-[3] h-[124px] w-[200px] cursor-pointer overflow-hidden rounded-lg bg-raise shadow-popover @max-[720px]/wf:h-24 @max-[720px]/wf:w-[150px]"
      title="Minimap: click or drag to move"
      onPointerDown={e => { miniDown.current = true; e.currentTarget.setPointerCapture(e.pointerId); miniGo(e, true) }}
      onPointerMove={e => { if (miniDown.current) miniGo(e, false) }}
      onPointerUp={() => { miniDown.current = false }}
    >
      <canvas ref={miniRef} className="block size-full" />
    </div>}

    {replay && <ReplayBar
      showMinimap={showMinimap}
      playing={rpUi.playing}
      speed={rpUi.speed}
      onTogglePlay={togglePlay}
      onSpeed={setSpeed}
      onScrub={scrubTo}
      onClose={onReplayClose}
      timeRef={rpTimeRef}
      scrubRef={scrubRef}
      statsRef={rpStatsRef}
      rspan={rspan}
      verified={timeline.verified}
    />}

    <div
      className="pointer-events-none fixed z-[80] max-w-[300px] translate-y-0.5 rounded-[7px] bg-raise px-[9px] py-[7px] text-[12px] leading-[17px] text-fg-muted opacity-0 shadow-popover transition-[opacity,translate] duration-[var(--d1)] data-[open]:translate-y-0 data-[open]:opacity-100 [&_b]:font-medium [&_b]:text-fg"
      ref={tipRef}
      role="tooltip"
    >
      <b />
      <div className="mt-[3px] text-fg-subtle" />
    </div>
  </div></>
}

/** Small exported helpers for the inspector. */