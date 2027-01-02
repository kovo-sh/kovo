// Why a pinned download did not arrive, in words the user can act on. `fetch` itself only says "fetch failed": the reason
// is in its `cause`, and the host that was asked for is often in neither.

/** The network reason behind a `fetch` rejection. @param {unknown} error */
function networkReason(error) {
  if (!(error instanceof Error)) return String(error)
  const cause = /** @type {{ code?: unknown, message?: unknown } | undefined} */ (error.cause)
  const detail = cause?.code ?? cause?.message
  return detail ? `${error.message}: ${detail}` : error.message
}

/** @param {string} url @param {unknown} error what the request, or reading its body, threw */
export function downloadErrorText(url, error) {
  return `Kovo could not download ${url} (${networkReason(error)}). Check that this computer can reach ${new URL(url).host}: ` +
    'the internet connection, or a proxy or firewall that blocks it.'
}
