import type { ClarifyingQuestion } from "@/lib/workflow-types";
import { typo } from "@/lib/typography";

/** Shared amber clarifying-questions block. Question ids are only stable within the turn that
 * produced them, scoped per stage -- React keys are stage-qualified so two stages independently
 * minting "CQ-1" never collide (same rule RequirementsView documented before extraction). */
export function ClarifyingQuestions({
  stageKey,
  questions,
  hint,
}: {
  stageKey: string;
  questions: ClarifyingQuestion[];
  hint: string;
}) {
  if (questions.length === 0) return null;
  return (
    <div className="space-y-3 ui-notice-warning p-4">
      <h2 className={`${typo.cardTitle} text-foreground`}>Clarifying Questions</h2>
      <ul className="space-y-2">
        {questions.map((q) => (
          <li key={`${stageKey}-${q.id}`} className={`${typo.body} text-foreground`}>
            <span className="mr-1 font-mono text-xs text-muted-foreground">{q.id}</span>
            {q.question}
            {q.suggested_choices.length > 0 && (
              <div className={`mt-1 ${typo.meta} text-muted-foreground`}>
                Suggestions: {q.suggested_choices.join(", ")}
              </div>
            )}
          </li>
        ))}
      </ul>
      <p className={`${typo.meta} text-muted-foreground`}>{hint}</p>
    </div>
  );
}
