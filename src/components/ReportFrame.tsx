/**
 * The one place the app shows a Metrics Report: the agent's `standalone_html(report)` document (built
 * server-side by agent/src/metrics_report.py, its own stylesheet and CSP meta inside) in a locked-down
 * iframe. Used by the Report tab (ReportView) and the light Code Health report page. `src` is a route that
 * serves it as a sealed page (src/lib/sealed-page.ts): a srcdoc frame would take the app's policy, under
 * which the report's own stylesheet does not apply.
 *
 * SECURITY (spec 2026-10-08 §4.2, audit D8): the report carries repo- and model-controlled text, so it is
 * NEVER inserted into the app's own DOM (no raw-HTML React prop anywhere) and never given `allow-same-origin`,
 * `allow-scripts`, `allow-forms` or `allow-top-navigation`. The only flags are the two that let its
 * `target="_blank"` Details links open a normal, unsandboxed new tab. Fixed height, scrolling inside:
 * without same-origin the parent cannot measure the document, by design.
 */
export function ReportFrame({ src }: { src: string }) {
  return (
    <iframe
      title="Metrics report"
      src={src}
      sandbox="allow-popups allow-popups-to-escape-sandbox"
      referrerPolicy="no-referrer"
      className="h-[75vh] w-full ui-panel"
    />
  );
}
