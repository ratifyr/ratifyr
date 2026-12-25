"use client";

import { typo } from "@/lib/typography";
import { styleRef } from "@/lib/style-ref";

/** Server-built view model (agent design_preview) -- rendered as given, nothing derived here. */
export type DesignPreviewModel = {
  status: "ok" | "warnings" | "errors";
  errors: string[];
  warnings: string[];
  colors: { name: string; value: string }[];
  fonts: { token: string; family: string }[];
  assets: { role: string; label: string; url: string }[];
};

/** Fills the textarea from a local file; never saves -- the user still clicks Save. */
export function DesignMdUpload({ onText }: { onText: (text: string) => void }) {
  return (
    <label className={`flex flex-col gap-1 ${typo.meta} text-muted-foreground`}>
      <span className={typo.label}>Upload DESIGN.md</span>
      <input
        type="file"
        accept=".md,text/markdown,text/plain"
        onChange={(event) => {
          const input = event.currentTarget;
          const file = input.files?.[0];
          if (!file) return;
          const reader = new FileReader();
          reader.onload = () => onText(typeof reader.result === "string" ? reader.result : "");
          reader.readAsText(file);
          input.value = "";
        }}
      />
    </label>
  );
}

const LIST_TONE = {
  errors: "ui-notice-danger",
  warnings: "ui-notice-warning",
} as const;

function Messages({ kind, items }: { kind: keyof typeof LIST_TONE; items: string[] }) {
  if (!items.length) return null;
  return (
    <ul className={`list-disc p-3 pl-7 ${typo.body} ${LIST_TONE[kind]}`}>
      {items.map((m, i) => (
        <li key={i} className="break-words">
          {m}
        </li>
      ))}
    </ul>
  );
}

/** Errors/warnings plus (when given a preview) swatches, fonts and assets. Assets are text only. */
export function DesignPreview({
  preview,
  errors,
  warnings,
}: {
  preview?: DesignPreviewModel | null;
  errors?: string[];
  warnings?: string[];
}) {
  const errs = errors ?? preview?.errors ?? [];
  const warns = warnings ?? preview?.warnings ?? [];
  if (!preview && !errs.length && !warns.length) return null;
  return (
    <div className="flex flex-col gap-3" data-testid="design-md-preview">
      <Messages kind="errors" items={errs} />
      <Messages kind="warnings" items={warns} />
      {preview && preview.colors.length > 0 && (
        <div>
          <h3 className={`${typo.cardSubtitle} mb-1 text-foreground`}>Colors</h3>
          <div className="flex flex-wrap gap-3">
            {preview.colors.map((c) => (
              <div key={c.name} className={`flex items-center gap-2 ${typo.meta}`}>
                <span
                  className="inline-block h-5 w-5 rounded border border-border"
                  ref={styleRef({ background: c.value })}
                  aria-hidden
                />
                <span className="font-mono">
                  {c.name} {c.value}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
      {preview && preview.fonts.length > 0 && (
        <div>
          <h3 className={`${typo.cardSubtitle} mb-1 text-foreground`}>Fonts</h3>
          <ul className={`${typo.meta} font-mono`}>
            {preview.fonts.map((f) => (
              <li key={f.token}>
                {f.token}: {f.family}
              </li>
            ))}
          </ul>
        </div>
      )}
      {preview && preview.assets.length > 0 && (
        <div>
          <h3 className={`${typo.cardSubtitle} mb-1 text-foreground`}>Brand assets</h3>
          <ul className={`${typo.meta} font-mono`}>
            {preview.assets.map((a) => (
              <li key={`${a.role}-${a.url}`} className="break-all">
                {a.role} ({a.label}): {a.url}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

/** Pull a 422 lint body ({detail:{errors,warnings}}) out of a failed save, else null. */
export function lintDetail(detail: unknown): { errors: string[]; warnings: string[] } | null {
  if (!detail || typeof detail !== "object") return null;
  const d = detail as { errors?: string[]; warnings?: string[] };
  return Array.isArray(d.errors) ? { errors: d.errors, warnings: d.warnings ?? [] } : null;
}

/** The line a failed DESIGN.md save shows: lint errors first, the server's own text second. */
export function designMdSaveError(lint: ReturnType<typeof lintDetail>, detail: unknown, status: number): string {
  if (lint) return "DESIGN.md has errors; fix them and save again.";
  return typeof detail === "string" ? detail : `save failed (${status})`;
}
