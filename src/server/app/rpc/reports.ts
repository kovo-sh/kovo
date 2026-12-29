/** RPC handlers for report exports and remediation patch generation (`src/actions.ts`). */
import { exportReportMarkdown, exportReportText } from '../../report-export.ts'
import { exportReportSarif } from '../../sarif-export.ts'
import { isZdrModeEnabled } from '../../redact.ts'
import { loadExportRedactionPolicy } from '../export/export-redaction-policy.ts'
import { findingReproductionsOf } from '../export/reproduction/finding-reproduction.ts'
import type { ActionContext } from '../action-context.ts'

// Every report download surface (Markdown, plain text, SARIF) redacts under the same explicit ZDR mode
// (`KOVO_ZDR_MODE`); the persona/model keyring is loaded fail-closed inside each exporter (`loadExportRedactionPolicy`).
function downloadReportMarkdown({ store }: ActionContext, data: { runId: string; reportId: string }) {
  return exportReportMarkdown(store(), data.runId, data.reportId, { zdr: isZdrModeEnabled() })
}

function exportReportTextDownload({ store }: ActionContext, data: { runId: string; reportId: string }) {
  return exportReportText(store(), data.runId, data.reportId, { zdr: isZdrModeEnabled() })
}

function exportSarif({ store }: ActionContext, data: { runId: string; reportId?: string }) {
  const res = exportReportSarif(store(), data.runId, data.reportId, [], { zdr: isZdrModeEnabled() })
  return { filename: res.filename, content: res.content }
}

/** How to repeat each finding (or the one named) by hand; the CLI's report and fix brief and the dashboard show these steps. */
function findingReproductions({ store }: ActionContext, data: { runId: string; findingId?: string }) {
  const storage = store()
  const { secrets } = loadExportRedactionPolicy(storage, storage.run(data.runId), {
    zdr: isZdrModeEnabled(),
    extraSecrets: [],
    context: 'finding steps',
  })
  return findingReproductionsOf(storage, data.runId, { ...data, secrets })
}

async function generatePatch({ execution }: ActionContext, data: { runId: string; findingId: string; repo?: string }) {
  return execution().runPatchWorkflow(data.runId, data.findingId, data.repo)
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const reportsRpc = Object.freeze({
  downloadReportMarkdown,
  exportReportText: exportReportTextDownload,
  exportSarif,
  findingReproductions,
  generatePatch,
})
