"use client";

import { useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { useFetchedPipeline, type GatePolicy, type Pipeline, type PipelineMode } from "@/lib/pipeline";

const CARD_TONE: Record<string, string> = { danger: "border-danger/40 bg-danger-tint" };

/** A PipelineMode.id from the backend descriptor ("yolo" | "draft_verify" | "mission_critical"
 * today) -- matches agent/src/graph.py's GraphState.code_gen_mode wire values. Sent as
 * `codeGenMode` in a provision POST body, which route.ts forwards as `code_gen_mode`. */
export type CodeGenMode = PipelineMode["id"];

/** "What's checked" under `mode`, from each stage gate's per-mode policy -- the backend's
 * policy table, not copy that can drift from it. */
function checkedSummary(pipeline: Pipeline, mode: string): string {
  const by: Record<GatePolicy, string[]> = { blocking: [], advisory: [], off: [] };
  for (const tab of pipeline.tabs) {
    for (const stage of tab.stages) {
      const policy = stage.gate?.policy[mode];
      if (policy) by[policy].push(stage.label);
    }
  }
  return [
    by.blocking.length > 0 && `Enforced: ${by.blocking.join(", ")}`,
    by.advisory.length > 0 && `Advisory: ${by.advisory.join(", ")}`,
    by.off.length > 0 && `Not checked: ${by.off.join(", ")}`,
  ]
    .filter(Boolean)
    .join(" · ");
}

/**
 * The New Session dialog: one-time "how carefully should this session work" choice. Shown by each
 * new-session entry point (/select's "Start new session", /tickets/new's Assign) BEFORE anything
 * is created -- no session row, branch or container exists until `onSelect` fires and
 * the caller proceeds. Dismissing it (X, Escape, outside click) calls `onCancel` and nothing is
 * created. Fetches the pipeline descriptor itself, since neither entry page has a PipelineProvider.
 */
export function CodeGenModePicker({
  onSelect,
  onCancel,
}: {
  onSelect: (mode: CodeGenMode) => void;
  onCancel: () => void;
}) {
  const pipeline = useFetchedPipeline();
  const [picked, setPicked] = useState<CodeGenMode | null>(null);
  const defaultMode = (pipeline?.modes.find((m) => m.default) ?? pipeline?.modes[0])?.id ?? "";
  const selected = picked ?? defaultMode;

  return (
    <Dialog open onOpenChange={(open) => !open && onCancel()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-[60vw]">
        <DialogHeader>
          <DialogTitle>Choose a code generation mode</DialogTitle>
          <DialogDescription>
            This sets how carefully the agent works for this session. It can&apos;t be changed
            after the session starts.
          </DialogDescription>
        </DialogHeader>
        {pipeline ? (
          <RadioGroup
            value={selected}
            onValueChange={(value) => setPicked(value as CodeGenMode)}
            className="gap-3"
          >
            {pipeline.modePicker.map((info) => {
              const summary = checkedSummary(pipeline, info.id);
              return (
                <Label
                  key={info.id}
                  className={`block font-normal ${info.disabled ? "cursor-not-allowed" : "cursor-pointer"}`}
                >
                  <Card className={`flex-row items-start gap-3 p-4 ${info.tone ? (CARD_TONE[info.tone] ?? "") : ""}`}>
                    <RadioGroupItem value={info.id} disabled={info.disabled} className="mt-1" />
                    <CardContent className="flex-1 p-0">
                      <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
                        {info.label}
                        {info.badge && <Badge variant={info.badge.variant}>{info.badge.text}</Badge>}
                      </CardTitle>
                      <p className="mt-1 text-xs text-muted-foreground">{info.blurb}</p>
                      <p className="mt-1 text-xs text-muted-foreground">{info.speed_cost}</p>
                      <p className="mt-1 text-xs text-muted-foreground">{info.best_for}</p>
                      {summary && <p className="mt-1 text-xs text-muted-foreground">{summary}</p>}
                    </CardContent>
                  </Card>
                </Label>
              );
            })}
          </RadioGroup>
        ) : (
          <p className="text-xs text-muted-foreground">Loading modes…</p>
        )}
        <Button onClick={() => onSelect(selected)} disabled={!selected} className="w-full">
          Start session
        </Button>
      </DialogContent>
    </Dialog>
  );
}
