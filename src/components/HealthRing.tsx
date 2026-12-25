import type { ScanSummary } from "@/lib/workflow-types";
import { typo } from "@/lib/typography";
import { styleRef } from "@/lib/style-ref";

/** Human labels for repo_scan.py's health subscore keys, in weight order. */
const HEALTH_SUBSCORE_LABELS: ReadonlyArray<[key: string, label: string]> = [
  ["security", "Security"],
  ["coverage", "Coverage"],
  ["dependencies", "Dependencies"],
  ["ac_verification", "AC verification"],
  ["accessibility", "Accessibility"],
  ["complexity", "Complexity"],
  ["performance", "Performance"],
  ["duplication", "Duplication"],
  ["maintainability", "Maintainability"],
];

/** Continuous red(0) -> yellow(~50) -> green(100) hue sweep. Lightness 45%: no single lightness
 * clears WCAG 1.4.11's 3:1 on BOTH the light strip and a dark page (green@55% is 1.9:1 on
 * neutral-50), so the hue is deliberately redundant encoding -- the score is always also
 * rendered as text -- and 45% favors the light surfaces this app actually styles for. */
function healthColor(score: number): string {
  const clamped = Math.max(0, Math.min(100, score));
  return `color-mix(in oklch, var(--status-success) ${clamped}%, var(--status-danger))`;
}

function ringTitle(score: number, baseline: number | null | undefined, comparable: boolean | undefined): string {
  const caveat = comparable === false ? ", not directly comparable" : "";
  const base = baseline != null && baseline !== score ? ` (baseline ${baseline}${caveat})` : "";
  return `Application health score ${score}/100 — weighted blend of security, coverage, dependencies, AC verification, accessibility, complexity, performance, duplication and maintainability. See the Quality tab for the full breakdown.${base}`;
}

/** Annular health-score ring: sweep = score% of the circle, color = red->green gradient.
 * The r=15.915 circle has circumference ~100, so strokeDasharray works in score units directly.
 * The accessible subscore BREAKDOWN lives in QualityView as a real list -- this ring carries only
 * the headline number (visible text + aria-label), with `title` as supplementary hover text. */
export function HealthRing({
  score,
  baseline,
  comparable,
  size = 28,
  ariaLabel,
  title,
}: {
  /** null = not measured yet: renders an empty track with a dash (MetricsBar's 3-way split shows
   * every ring from the start of a run, before metrics-exit has scored App Health/Effectiveness). */
  score: number | null;
  baseline?: number | null;
  comparable?: boolean;
  size?: number;
  /** Overrides the generic "Health score N out of 100" -- used by MetricsBar's 3-way split
   * (Code Health / App Health / Framework Effectiveness), each of which is NOT the legacy
   * 9-subscore composite this default text describes. */
  ariaLabel?: string;
  title?: string;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 36 36"
      role="img"
      aria-label={ariaLabel ?? (score == null ? "Health score not measured" : `Health score ${score} out of 100`)}
      className="shrink-0"
    >
      <title>{title ?? (score == null ? "Not measured." : ringTitle(score, baseline, comparable))}</title>
      {/* currentColor at low opacity: inherits the surrounding text color, so the track and
          numeral stay legible on dark surfaces too (a hardcoded light grey was invisible there). */}
      <circle cx="18" cy="18" r="15.915" fill="none" stroke="currentColor" opacity="0.15" strokeWidth="3.5" />
      {score != null && score > 0 && (
        <circle
          cx="18"
          cy="18"
          r="15.915"
          fill="none"
          stroke={healthColor(score)}
          strokeWidth="3.5"
          strokeLinecap="round"
          strokeDasharray={`${score} ${100 - score}`}
          transform="rotate(-90 18 18)"
        />
      )}
      <text
        x="18"
        y="18"
        textAnchor="middle"
        dominantBaseline="central"
        fill="currentColor"
        fontSize="12"
        fontWeight="600"
      >
        {score ?? "—"}
      </text>
    </svg>
  );
}

/** Rounds a set of shares that already sum to ~1.0 into whole percentages that themselves sum to
 * exactly 100 -- the "largest remainder" apportionment method (same technique parliamentary seat
 * allocation uses). Rounding each row independently (plain Math.round(weight*100) per row) can
 * under- or overshoot 100 by a point or two purely from rounding even though the underlying
 * weights are mathematically exact -- e.g. 0.7407/0.1111/0.0741/0.0741 (which DO sum to 1.0)
 * independently round to 74/11/7/7, summing to 99, not 100. That reads as broken arithmetic to
 * anyone eyeballing the list, even though nothing is actually wrong with the weights themselves. */
function roundPercentagesTo100(entries: [string, number][]): Map<string, number> {
  // No weights (health_weights_used is optional): nothing to apportion, and the loop below would
  // index an empty list.
  if (entries.length === 0) return new Map();
  const scaled = entries.map(([key, w]): [string, number, number] => {
    const exact = w * 100;
    return [key, Math.floor(exact), exact - Math.floor(exact)];
  });
  const shortfall = 100 - scaled.reduce((sum, [, floor]) => sum + floor, 0);
  const byRemainderDesc = [...scaled].sort((a, b) => b[2] - a[2]);
  const result = new Map(scaled.map(([key, floor]) => [key, floor]));
  for (let i = 0; i < shortfall; i++) {
    const key = byRemainderDesc[i % byRemainderDesc.length][0];
    result.set(key, (result.get(key) ?? 0) + 1);
  }
  return result;
}

/** The accessible breakdown list the ring links to -- one row per subscore, weight alongside,
 * unmeasured subscores named rather than hidden (their weight was redistributed). */
export function HealthBreakdown({
  summary,
  baseline,
  label = "Health",
}: {
  summary: ScanSummary;
  baseline?: ScanSummary | null;
  /** "Baseline health" when the latest scan hasn't landed yet -- presenting the pre-build
   * baseline as the current score sends a reader chasing a number no code has earned. */
  label?: string;
}) {
  const subscores = summary.health_subscores;
  if (!subscores || summary.health_score == null) return null;
  const weights = summary.health_weights_used ?? {};
  const unmeasured = HEALTH_SUBSCORE_LABELS.filter(([key]) => subscores[key] == null).map(([, label]) => label);
  const displayWeights = roundPercentagesTo100(Object.entries(weights));
  return (
    <div className="flex items-start gap-4">
      <HealthRing
        score={summary.health_score}
        baseline={baseline?.health_score}
        comparable={summary.health_score_comparable}
        size={56}
      />
      <div className={`${typo.body} text-foreground`}>
        <p>
          {label} {summary.health_score} / 100
          {baseline?.health_score != null && baseline.health_score !== summary.health_score && (
            <span className="text-muted-foreground">
              {" "}(baseline {baseline.health_score}
              {summary.health_score_comparable === false ? ", scored under a different measured set" : ""})
            </span>
          )}
        </p>
        {summary.health_coverage_multiplier != null && summary.health_coverage_multiplier < 1 && (
          // v3: subscores x weights no longer sum to the ring when security tools failed --
          // name the haircut or the breakdown reads as broken arithmetic.
          <p className={`${typo.meta} text-warning`}>
            coverage ×{summary.health_coverage_multiplier}
            {summary.health_coverage_fraction != null &&
              ` (${Math.round(summary.health_coverage_fraction * 100)}% of security tools completed)`}
            {summary.health_raw != null && ` — raw ${summary.health_raw}`}
          </p>
        )}
        <ul className="mt-1 grid grid-cols-1 gap-x-6 sm:grid-cols-3">
          {HEALTH_SUBSCORE_LABELS.map(([key, label]) => {
            const value = subscores[key];
            if (value == null) return null;
            const weight = weights[key];
            return (
              <li key={key} id={`subscore-${key}`} className={`${typo.meta} flex justify-between gap-2 text-muted-foreground`}>
                <span>{label}</span>
                <span>
                  <span ref={styleRef({ color: healthColor(value) })} className="font-medium">{Math.round(value)}</span>
                  {weight != null && <span className="text-muted-foreground/70"> ×{displayWeights.get(key)}%</span>}
                </span>
              </li>
            );
          })}
        </ul>
        {unmeasured.length > 0 && (
          <p className={`${typo.meta} mt-1 text-muted-foreground/70`}>
            Not measured this scan (weight redistributed): {unmeasured.join(", ")}
          </p>
        )}
      </div>
    </div>
  );
}
