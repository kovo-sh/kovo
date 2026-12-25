/** Compatibility re-exports of the document-load custody in `browser-session-hydration.ts` (no logic here). */
export {
  bindRootDocumentPage,
  tappedNavigationOf,
  isTopLevelDocumentExchange,
  bindDocumentNavigation,
  bindRecordedExchangeId,
  documentHopOf,
  documentLoadOf,
  scrubDocumentLoad,
} from './browser-session-hydration.ts'
export type {
  NavigationRequestFacts,
  TappedNavigation,
  DeclaredDocumentRequest,
} from './browser-session-hydration.ts'
