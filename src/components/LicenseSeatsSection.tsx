import { typo } from "@/lib/typography";

/** The agent's "License and seats" view model (agent/src/seats.py's license_view): every label,
 * value, tone and the export formats come from the server; this only paints them. */
export interface LicenseSeatsView {
  title: string;
  rows: { label: string; value: string; tone: string }[];
  notice: { tone: string; text: string } | null;
  export: { label: string; formats: { format: string; label: string }[] };
}

// The server's tone vocabulary -> design roles.
const ROW_TONE: Record<string, string> = { neutral: "", warning: "ui-notice-warning px-2 py-1" };
const NOTICE_TONE: Record<string, string> = { warning: "ui-notice-warning", info: "ui-notice-info" };

export function LicenseSeatsSection({ view }: { view: LicenseSeatsView }) {
  return (
    <section data-testid="license-seats" className="flex flex-col gap-4 ui-panel p-4">
      <h2 className={typo.cardTitle}>{view.title}</h2>
      <dl className={`grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 ${typo.body}`}>
        {view.rows.map((row) => (
          <div key={row.label} className="contents">
            <dt className="text-muted-foreground">{row.label}</dt>
            <dd className={ROW_TONE[row.tone] ?? ""}>{row.value}</dd>
          </div>
        ))}
      </dl>
      {view.notice && <p className={`${NOTICE_TONE[view.notice.tone] ?? "ui-inset"} p-3 ${typo.body}`}>{view.notice.text}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <span className={`${typo.meta} text-muted-foreground`}>{view.export.label}</span>
        {view.export.formats.map((f) => (
          <a
            key={f.format}
            className="ui-button px-3 py-1 text-xs"
            href={`/api/settings/organization/seat-export?format=${encodeURIComponent(f.format)}`}
            download
          >
            {f.label}
          </a>
        ))}
      </div>
    </section>
  );
}
