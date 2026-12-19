// Imperative workflow-graph painting (split from workflow-graph.tsx): the minimap canvas frame and the
// enter / FLIP / live-update animations, run outside React renders so panning and zooming never re-render.
import type { RunModel } from '../model.ts'
import { EASE_CSS, reducedMotion, T } from '../motion.tsx'
import { allNodes, bounds, WF } from './workflow-layout.ts'
import type { replaySpans, WfLayout } from './workflow-layout.ts'
import { graphSeen, markGraphSeen } from './workflow-graph-model.ts'
import type { Cam } from './workflow-graph-model.ts'

/** Minimap scale and offset of the last painted frame (maps minimap pixels back to world coordinates). */
export interface MiniGeo {
  s: number
  ox: number
  oy: number
}

/** Paint one minimap frame; `null` when the canvas has no size or 2D context. `rpT` is the replay time. */
export function paintMinimap(
  cvs: HTMLCanvasElement,
  vp: HTMLDivElement,
  c: Cam,
  Lc: WfLayout,
  hot: { nodes: Set<string>; edges: Set<string> } | null,
  rpT: number | null,
  sp: ReturnType<typeof replaySpans>['spans'],
  sel: string | null,
  workerFindings: RunModel['workerFindings'],
): MiniGeo | null {
  const box = cvs.parentElement!
  const W = box.clientWidth,
    H = box.clientHeight,
    dpr = window.devicePixelRatio || 1
  if (!W || !H) return null
  if (cvs.width !== W * dpr || cvs.height !== H * dpr) {
    cvs.width = W * dpr
    cvs.height = H * dpr
  }
  const g = cvs.getContext('2d')
  if (!g) return null
  g.setTransform(dpr, 0, 0, dpr, 0, 0)
  g.clearRect(0, 0, W, H)
  const cs = getComputedStyle(vp)
  const col = (v: string) => cs.getPropertyValue(v).trim() || '#888'
  const b = bounds(Lc)
  const s = Math.min((W - 16) / b.w, (H - 16) / b.h)
  const ox = (W - b.w * s) / 2 - b.x * s,
    oy = (H - b.h * s) / 2 - b.y * s
  const geo = { s, ox, oy }
  const shown = (id: string) => rpT == null || (sp.get(id)?.t0 ?? 0) <= rpT
  g.strokeStyle = col('--edge')
  g.lineWidth = 0.6
  g.globalAlpha = 0.7
  for (const e of Lc.edges) {
    const a = Lc.byId.get(e.from),
      c2 = Lc.byId.get(e.to)
    if (!a || !c2 || !shown(a.id) || !shown(c2.id)) continue
    if (hot && !hot.edges.has(e.key)) continue
    g.beginPath()
    g.moveTo(ox + (a.x + WF.NW) * s, oy + (a.y + WF.NH / 2) * s)
    g.lineTo(ox + c2.x * s, oy + (c2.y + WF.NH / 2) * s)
    g.stroke()
  }
  g.globalAlpha = 1
  for (const n of allNodes(Lc)) {
    if (!shown(n.id)) continue
    const ms = n.kind === 'stack' ? n.members! : n.a ? [n.a] : []
    let f = col('--fg-4')
    if (n.kind === 'report') f = col('--fg')
    else if (ms.some(a => a.status === 'paused' || a.status === 'waiting_approval'))
      f = col('--warn')
    else if (ms.some(a => a.status === 'running')) f = col('--accent')
    else if (ms.some(a => a.status === 'failed')) f = col('--bad')
    else if (ms.some(a => (workerFindings.get(a.id) ?? []).length)) f = col('--fg-3')
    if (hot && !hot.nodes.has(n.id)) g.globalAlpha = 0.25
    if (n.id === sel) {
      f = col('--accent')
      g.globalAlpha = 1
    } else if (hot && hot.nodes.has(n.id)) f = col('--accent')
    g.fillStyle = f
    const x = ox + n.x * s,
      y = oy + n.y * s,
      w = Math.max(2, WF.NW * s),
      h = Math.max(1.5, WF.NH * s)
    g.beginPath()
    if (g.roundRect) g.roundRect(x, y, w, h, Math.min(2, w / 4))
    else g.rect(x, y, w, h)
    g.fill()
    g.globalAlpha = 1
  }
  const vx = -c.x / c.k,
    vy = -c.y / c.k,
    vw = vp.clientWidth / c.k,
    vh = vp.clientHeight / c.k
  g.strokeStyle = col('--fg-2')
  g.lineWidth = 1.25
  g.fillStyle = col('--hover')
  const rx = ox + vx * s,
    ry = oy + vy * s,
    rw = vw * s,
    rh = vh * s
  g.fillRect(rx, ry, rw, rh)
  g.strokeRect(rx + 0.5, ry + 0.5, rw - 1, rh - 1)
  return geo
}

/** Animate the canvas from the previous layout (`prev` null: first paint) to `L`. */
export function playLayoutTransition(
  cv: HTMLDivElement,
  L: WfLayout,
  prev: Map<string, { x: number; y: number }> | null,
  prevEdges: Set<string>,
  skipEntrance: boolean | undefined,
  reveal: (id: string, center: boolean) => void,
): void {
  const nodes = allNodes(L)
  const els = new Map<string, HTMLElement>()
  cv.querySelectorAll<HTMLElement>('[data-n]').forEach(el => els.set(el.dataset.n!, el))
  const edgeEls = new Map<string, SVGPathElement>()
  cv.querySelectorAll<SVGPathElement>('path[data-e]').forEach(el => edgeEls.set(el.dataset.e!, el))
  const W = L.W || 1
  const rm = reducedMotion()
  // Edges fade in (opacity only); the stroke draw is reserved for Replay (A-137).
  const draw = (el: SVGPathElement, _causal: boolean, delay: number) => {
    el.animate([{ opacity: 0 }, { opacity: 1 }], {
      duration: 150,
      delay,
      easing: EASE_CSS,
      fill: 'backwards',
    })
  }
  if (!prev) {
    // Entrance settles within 300ms and plays once per session, never on the L shortcut.
    const skip = rm || skipEntrance || graphSeen()
    markGraphSeen()
    if (!skip) {
      for (const n of nodes) {
        els.get(n.id)?.animate(
          [
            { opacity: 0, transform: 'translateY(6px)' },
            { opacity: 1, transform: 'none' },
          ],
          {
            duration: 180,
            delay: Math.min(90, Math.round((n.x / W) * 90)),
            easing: EASE_CSS,
            fill: 'backwards',
          },
        )
      }
      for (const e of L.edges) {
        const a = L.byId.get(e.from)
        const el = edgeEls.get(e.key)
        if (a && el) draw(el, e.kind === 'causal', Math.min(90, Math.round((a.x / W) * 90)))
      }
    }
  } else if (!rm) {
    const moved = new Set<string>()
    let firstNew: string | null = null
    const grpIndex = new Map<string, number>()
    for (const n of nodes) {
      const el = els.get(n.id)
      if (!el) continue
      const p = prev.get(n.id)
      if (p) {
        const dx = p.x - n.x,
          dy = p.y - n.y
        if (dx || dy) {
          moved.add(n.id)
          el.animate([{ transform: `translate(${dx}px,${dy}px)` }, { transform: 'none' }], {
            duration: 340,
            easing: EASE_CSS,
          })
        }
        continue
      }
      moved.add(n.id)
      // members fly out of their stack; a re-collapsed stack gathers from its first member
      const gid = n.kind === 'worker' ? L.stacks.of.get(n.id) : undefined
      const origin =
        gid && prev.get(gid)
          ? prev.get(gid)!
          : n.kind === 'stack'
            ? prev.get(n.g!.members[0])
            : undefined
      if (origin) {
        const i = gid ? (grpIndex.set(gid, (grpIndex.get(gid) ?? -1) + 1), grpIndex.get(gid)!) : 0
        if (gid && i === 0) firstNew = n.id
        el.animate(
          [
            {
              transform: `translate(${origin.x - n.x}px,${origin.y - n.y}px) scale(.92)`,
              opacity: 0,
            },
            { transform: 'none', opacity: 1 },
          ],
          { duration: 360, delay: i * 14, easing: EASE_CSS, fill: 'backwards' },
        )
      } else {
        // a new worker arrived over SSE
        el.animate(
          [
            { opacity: 0, transform: 'scale(.94) translateY(6px)' },
            { opacity: 1, transform: 'none' },
          ],
          { duration: 320, easing: EASE_CSS, fill: 'backwards' },
        )
      }
    }
    for (const e of L.edges) {
      const el = edgeEls.get(e.key)
      if (!el) continue
      if (!prevEdges.has(e.key))
        draw(el, e.kind === 'causal', moved.has(e.from) || moved.has(e.to) ? 220 : 0)
      else if (moved.has(e.from) || moved.has(e.to))
        el.animate([{ opacity: 0 }, { opacity: 1 }], {
          duration: 260,
          delay: 200,
          fill: 'backwards',
        })
    }
    if (firstNew) {
      const id = firstNew
      setTimeout(() => reveal(id, false), T(40))
    }
  }
}
