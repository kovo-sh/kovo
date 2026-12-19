// Render-safe text coercion shared by `report.tsx` and `report-sections.tsx`; a leaf module so the two never import each other.
/** Safely coerce potentially null/object/malformed report fields into text so React never throws. */
export function safeReportText(value: unknown, fallback = ''): string {
  if (value == null) return fallback
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  try {
    return JSON.stringify(value)
  } catch {
    return fallback || String(value)
  }
}
