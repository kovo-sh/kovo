/**
 * SARIF export redaction: structured deep scrub of every string leaf and key in a SARIF fragment (ZDR-aware) BEFORE
 * serialization, plus approved patch diffs -> SARIF `fixes[].artifactChanges`. Redaction never runs over serialized
 * JSON text, so verified patch code and JSON escaping survive byte-identically and the log always re-parses.
 */
import { isSensitiveExportKey, redactExportText, scrubSensitiveSubtree } from '../../redact.ts'
import {
  exactRedactPatchCode,
  exportablePatchDiff,
} from '../../remediation/patch-code-redaction.ts'
import type { NamedSecret } from '../../redact.ts'
import { parseUnifiedDiff } from '../../unified-diff.ts'
import type { SarifArtifactChange, SarifFix, SarifPatchInput } from './sarif-export-types.ts'

/**
 * Patch code is exact-value redacted ONLY (pattern redaction rewrites ordinary code). A patch whose code that would
 * alter is not the verified patch, so it yields no `artifactChanges` at all rather than a corrupted fix.
 */
export function parseArtifactChangesFromPatch(
  patch: SarifPatchInput,
  secrets: readonly NamedSecret[],
): SarifArtifactChange[] {
  if (
    exportablePatchDiff(patch, secrets) === null ||
    exactRedactPatchCode(patch.fixAfter ?? '', secrets).altered
  )
    return []
  const changes: SarifArtifactChange[] = []

  // M-24: Parse unified diff hunks strictly by declared line counts via shared parser,
  // emitting zero-width deletedRegion for insertion-only hunks (`oldCount === 0`).
  try {
    const filePatches = parseUnifiedDiff(patch.diff, { allowEmpty: true })
    for (const filePatch of filePatches) {
      if (filePatch.isDelete) continue
      const replacements: SarifArtifactChange['replacements'] = []
      for (const hunk of filePatch.hunks) {
        const inserted = hunk.entries
          .filter(entry => entry.kind === 'context' || entry.kind === 'add')
          .map(entry => entry.text)
        const deletedRegion =
          hunk.oldCount === 0
            ? (() => {
                const insertLine = Math.max(1, hunk.oldStart === 0 ? 1 : hunk.oldStart + 1)
                return { startLine: insertLine, startColumn: 1, endLine: insertLine, endColumn: 1 }
              })()
            : {
                startLine: Math.max(1, hunk.oldStart),
                endLine: Math.max(1, hunk.oldStart + hunk.oldCount - 1),
              }
        replacements.push({
          deletedRegion,
          insertedContent: {
            text: inserted.join('\n') + (inserted.length ? '\n' : ''),
          },
        })
      }
      if (replacements.length > 0) {
        changes.push({
          artifactLocation: { uri: filePatch.normalizedPath },
          replacements,
        })
      }
    }
  } catch {
    // Fall through to explicit codeLocations + fixAfter fallback when diff is unparseable.
  }

  // Fallback to explicit codeLocations + fixAfter if diff had no parseable hunks.
  if (changes.length === 0 && patch.codeLocations?.length && patch.fixAfter !== undefined) {
    const loc = patch.codeLocations[0]
    changes.push({
      artifactLocation: { uri: loc.file },
      replacements: [
        {
          deletedRegion: {
            startLine: Math.max(1, loc.startLine),
            endLine: Math.max(loc.startLine, loc.endLine ?? loc.startLine),
          },
          insertedContent: { text: patch.fixAfter },
        },
      ],
    })
  }

  return changes
}

function scrubSarifText(value: string, secrets: readonly NamedSecret[], zdr: boolean): string {
  return redactExportText(value, { zdr, secrets })
}

/**
 * `fixes[]` carry verified patch code: prose (`description`) is scrubbed, but `insertedContent.text` is kept
 * byte-identical (already exact-value clean). Under ZDR a fix whose code the scrub would alter is dropped whole.
 */
function scrubSarifFixes(
  fixes: readonly SarifFix[],
  secrets: readonly NamedSecret[],
  zdr: boolean,
): SarifFix[] {
  const kept: SarifFix[] = []
  for (const fix of fixes) {
    const code = fix.artifactChanges.flatMap(change =>
      change.replacements.map(r => r.insertedContent.text),
    )
    if (zdr && code.some(text => scrubSarifText(text, secrets, zdr) !== text)) continue
    kept.push({
      description: { text: scrubSarifText(fix.description.text, secrets, zdr) },
      artifactChanges: fix.artifactChanges.map(change => ({
        artifactLocation: redactDeep(change.artifactLocation, secrets, zdr),
        replacements: change.replacements.map(r => ({
          deletedRegion: r.deletedRegion,
          insertedContent: r.insertedContent,
        })),
      })),
    })
  }
  return kept
}

export function redactDeep<T>(value: T, secrets: readonly NamedSecret[], zdr = false): T {
  if (typeof value === 'string') {
    return scrubSarifText(value, secrets, zdr) as unknown as T
  }
  if (Array.isArray(value)) {
    return value.map(item => redactDeep(item, secrets, zdr)) as unknown as T
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v === undefined) continue
      const scrubbed =
        k === 'fixes' && Array.isArray(v)
          ? scrubSarifFixes(v as SarifFix[], secrets, zdr)
          : isSensitiveExportKey(k)
            ? scrubSensitiveSubtree(v)
            : redactDeep(v, secrets, zdr)
      Object.defineProperty(out, scrubSarifText(k, secrets, zdr), {
        value: scrubbed,
        enumerable: true,
        writable: true,
        configurable: true,
      })
    }
    return out as T
  }
  return value
}
