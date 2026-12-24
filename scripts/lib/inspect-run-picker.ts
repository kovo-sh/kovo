/**
 * The run picker `kovo inspect serve` answers at `GET /`: one static, script-free HTML page listing every run of the data
 * dir (newest first) with a one-click link into its autopsy (`?sel=session:<primary worker>`) and its plain run view.
 */
import type { RunSummary } from '../../src/server/session-query/index.ts'
import { primaryWorkerOf } from '../../src/shared/inspect-view.ts'
import type { InspectOverlay } from './inspect-overlay.ts'
import { escapeHtml } from './serve-http-guards.ts'

const STYLE = `
:root { color-scheme: light dark; --line: light-dark(#e4e4e7, #2e2e33); --muted: light-dark(#5f5f68, #a0a0aa);
  --accent: light-dark(#2f5bd0, #8fb0ff); }
body { margin: 0 auto; max-width: 1200px; padding: 24px; font: 13px/1.5 system-ui, sans-serif;
  color: light-dark(#18181b, #ececef); background: light-dark(#fff, #17171a); }
h1 { margin: 0; font-size: 18px; }
p { margin: 4px 0 20px; color: var(--muted); overflow-wrap: anywhere; }
table { width: 100%; border-collapse: collapse; }
th { color: var(--muted); font-weight: 500; text-align: left; }
th, td { padding: 9px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
.num { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
.goal { overflow-wrap: anywhere; }
.when { display: block; color: var(--muted); font-size: 12px; }
a { color: var(--accent); }
.open { display: inline-block; padding: 3px 10px; border: 1px solid var(--accent); border-radius: 6px;
  text-decoration: none; white-space: nowrap; }`

function overlayText(overlay: InspectOverlay): string {
  if (overlay.kind === 'none') return 'No overlay loaded'
  return `Overlay: ${overlay.annotation.label ?? overlay.path}`
}

function runRow(run: RunSummary): string {
  const runUrl = `/runs/${encodeURIComponent(run.runId)}`
  const primary = primaryWorkerOf(run.workers)
  const autopsy =
    primary === null
      ? 'No worker session'
      : `<a class="open" data-testid="inspect-open-autopsy" href="${escapeHtml(
          `${runUrl}?sel=session:${encodeURIComponent(primary.workerId)}`,
        )}">Open Autopsy View</a>`
  const findings = Object.values(run.counts.findingsByStatus).reduce((n, c) => n + c, 0)
  const cells = [
    `<td class="goal"><a href="${escapeHtml(runUrl)}">${escapeHtml(run.goal || run.runId)}</a>` +
      `<span class="when">${escapeHtml(run.runId)} · ${new Date(run.createdAt).toISOString()}</span></td>`,
    `<td>${escapeHtml(run.status)}</td>`,
    `<td class="num">$${run.spentUsd.toFixed(4)}</td>`,
    `<td class="num">${run.turnsUsed}</td>`,
    `<td class="num">${findings} / ${run.counts.kisByOutcome.rejected ?? 0}</td>`,
    `<td>${autopsy}</td>`,
  ]
  return `<tr data-testid="inspect-run" data-run-id="${escapeHtml(run.runId)}">${cells.join('')}</tr>`
}

export function renderRunPicker(runs: readonly RunSummary[], overlay: InspectOverlay): string {
  const body =
    runs.length === 0
      ? '<p>This data dir has no runs.</p>'
      : '<table><thead><tr><th>Run</th><th>Status</th><th class="num">Cost</th><th class="num">Turns</th>' +
        '<th class="num">Findings / rejections</th><th>Autopsy</th></tr></thead>' +
        `<tbody>${runs.map(runRow).join('')}</tbody></table>`
  return (
    '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width, initial-scale=1"><title>Kovo inspect</title>' +
    `<style>${STYLE}</style></head><body><main data-testid="inspect-run-picker"><h1>Inspect runs</h1>` +
    `<p>Read-only · <span data-testid="inspect-picker-overlay">${escapeHtml(overlayText(overlay))}</span></p>` +
    `${body}</main></body></html>`
  )
}
