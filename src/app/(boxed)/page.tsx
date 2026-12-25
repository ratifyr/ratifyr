import { redirect } from "next/navigation";
import { auth, signIn } from "@/auth";
import { COMPANY, COMPANY_URL, PRODUCT_NAME } from "@/lib/brand";

// Static marketing copy is presentation (AGENTS.md): no pipeline facts live here. Styling follows
// DESIGN.md §5 (hero, cards, buttons) and §8 (short, plain sentences).

const AUDIENCES = [
  { title: "Indie developers", body: "Ship side projects you'd trust in production." },
  { title: "Teams", body: "One pipeline, every repo, the same bar." },
  { title: "Enterprise", body: "Traceability, SARIF/SBOM, health-score floors, GitHub sign-in." },
];

const APPROVAL_STEPS = [
  {
    step: "01",
    title: "Describe what you need",
    body: "Write your requirements in plain language. The Specification Agent turns them into user stories and acceptance criteria you can actually review.",
  },
  {
    step: "02",
    title: "Approve the Specification",
    body: "Nothing moves forward until you sign off. Ask for revisions, or approve it and let the Planning Agent draft the Implementation Plan — wireframes included, so you see the UI before a line of code is written.",
  },
  {
    step: "03",
    title: "Approve the Plan, then build",
    body: "Review the ordered build steps and wireframes, approve them, and the workflow generates the code against a plan you've already signed off on. No surprises at the end.",
  },
];

const FEATURES = [
  {
    title: "95% automated test coverage",
    body: "Generated code ships with a test suite that covers it — not a demo with untested edges.",
  },
  {
    title: "Hundreds of enforced code quality rules",
    body: "Every change is held to a rule set that goes well beyond a typical linter, exceeding common industry bars for production code.",
  },
  {
    title: "Automated security scanning",
    body: "Code is scanned for security issues as part of the workflow, not bolted on after the fact.",
  },
  {
    title: "Architecture & entity-relationship diagrams",
    body: "The system's structure and data model are documented and kept alongside the code, not left to go stale.",
  },
  {
    title: "Living Specification & Plan documents",
    body: "The documents you approved stay attached to the code they produced — a durable record of what was built and why.",
  },
  {
    title: "Wireframes before code",
    body: "During planning, wireframes are generated for your approval, so the UI is agreed on before implementation starts.",
  },
];

/** Full-bleed section with a fluid gutter (8-pt grid at both ends of the clamp). */
const SECTION = "w-full px-[clamp(1.5rem,6vw,6rem)]";
/** §5 card: white, Mist/50 hairline, ~20px radius, warm shadow. */
const CARD = "rounded-2xl border border-border bg-card p-6 shadow-card"; // design-ok: marketing card (DESIGN.md §16: 1.25rem radius + card shadow), not an app panel
/** §5 buttons: 12px radius (--radius), 14–16px padding; one style everywhere. */
const BUTTON = "inline-flex items-center justify-center rounded-lg px-6 py-3 text-base font-medium transition";
const HEADING = "font-heading tracking-tight text-foreground";

export default async function Home() {
  // Signed-in users never see the marketing/sign-in page -- proxy.ts only bounces the
  // unauthenticated direction, so this is the one place that sends them to the workspace.
  if ((await auth())?.user) redirect("/select");
  return (
    <main className="w-full">
      {/* Hero (§5): Fog, 96–128px vertical air, eyebrow / headline with ONE ember phrase / subcopy,
          one primary CTA + one secondary. The badge mark sits right as a faint watermark. */}
      <section className={`relative isolate overflow-hidden ${SECTION} py-24 lg:py-32`}>
        <img
          src="/brand/mark.svg"
          alt=""
          aria-hidden
          width={512}
          height={512}
          loading="lazy"
          decoding="async"
          className="pointer-events-none absolute top-1/2 -right-[4vw] -z-10 hidden w-[min(40vw,32rem)] -translate-y-1/2 opacity-[0.07] lg:block"
        />
        <p className="font-mono text-xs uppercase tracking-[0.18em] text-ember-deep">
          {PRODUCT_NAME} · by {COMPANY}
        </p>
        <h1 className={`mt-4 max-w-[22ch] ${HEADING} text-[clamp(2.5rem,5vw,3.0625rem)] leading-[1.1] font-bold`}>
          Ship AI-generated code you don&apos;t have to <span className="text-ember">double-check</span>.
        </h1>
        <p className="mt-6 max-w-[60ch] text-lg leading-relaxed text-foreground/70">
          {PRODUCT_NAME} turns a rough idea into a reviewed Specification, an approved Implementation
          Plan, and production-ready code. A human ratifies every gate. Nothing merges unaudited or
          unscored.
        </p>
        <div className="mt-10 flex flex-wrap items-center gap-4">
          <form
            action={async () => {
              "use server";
              await signIn("github", { redirectTo: "/select" });
            }}
          >
            <button
              type="submit"
              data-testid="landing-sign-in"
              className={`${BUTTON} ui-button-primary hover:-translate-y-px hover:shadow-raised`}
            >
              Sign in with GitHub
            </button>
          </form>
          <a
            href={COMPANY_URL}
            target="_blank"
            rel="noreferrer"
            className={`${BUTTON} border border-foreground/30 text-foreground hover:border-foreground`}
          >
            About {COMPANY}
          </a>
        </div>
      </section>

      {/* Who it is for */}
      <section className={`border-t border-border ${SECTION} py-20`}>
        <div className="grid gap-6 md:grid-cols-3">
          {AUDIENCES.map((a) => (
            <div key={a.title} className={CARD}>
              <h2 className={`${HEADING} text-xl font-semibold`}>{a.title}</h2>
              <p className="mt-2 text-foreground/60">{a.body}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Human-in-the-loop approval gates */}
      <section className={`border-t border-border bg-secondary ${SECTION} py-20`}>
        <h2 className={`${HEADING} text-3xl font-semibold`}>You approve every gate. Nothing ships blind.</h2>
        <p className="mt-3 max-w-[60ch] text-foreground/70">
          The workflow pauses at the moments that matter and waits for you.
        </p>
        <div className="mt-10 grid gap-6 md:grid-cols-3">
          {APPROVAL_STEPS.map((s) => (
            <div key={s.step} className={CARD}>
              <span className="font-mono text-xs tracking-[0.18em] text-ember-deep">{s.step}</span>
              <h3 className={`mt-2 ${HEADING} text-xl font-semibold`}>{s.title}</h3>
              <p className="mt-2 text-foreground/60">{s.body}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Feature highlights */}
      <section className={`border-t border-border ${SECTION} py-20`}>
        <h2 className={`${HEADING} text-3xl font-semibold`}>Built for production, not a demo.</h2>
        <p className="mt-3 max-w-[60ch] text-foreground/70">
          Responsible AI-assisted development means holding generated code to the same bar
          you&apos;d hold your own team to.
        </p>
        <div className="mt-10 grid gap-6 md:grid-cols-2 xl:grid-cols-3">
          {FEATURES.map((f) => (
            <div key={f.title} className={CARD}>
              <h3 className={`${HEADING} text-xl font-semibold`}>{f.title}</h3>
              <p className="mt-2 text-foreground/60">{f.body}</p>
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}
