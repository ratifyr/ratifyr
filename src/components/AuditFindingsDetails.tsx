import { typo } from "@/lib/typography";
/** Collapsed "what the adversarial audit changed" block, shared by SpecificationView/PlanView. */
export function AuditFindingsDetails({ findings }: { findings: string[] }) {
  if (findings.length === 0) return null;
  return (
    <details className={`ui-panel px-3 py-2 ${typo.body}`}>
      <summary className="cursor-pointer text-foreground">
        Adversarial audit revised this draft — {findings.length} finding(s) addressed
      </summary>
      <ul className={`mt-1 list-inside list-disc ${typo.meta} text-muted-foreground`}>
        {findings.map((finding, index) => (
          <li key={index}>{finding}</li>
        ))}
      </ul>
    </details>
  );
}
