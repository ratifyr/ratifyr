"use client";

import { UseAgentUpdate, useAgent } from "@copilotkit/react-core/v2";
import { useWorkflowThread } from "@/lib/workflow-thread-context";
import type { WorkflowState } from "@/lib/workflow-types";

/**
 * The workflow's proxied agent, re-rendering on state and run-status changes, and its state typed
 * as WorkflowState. agentId only -- AppShell already registered the proxied agent, and
 * re-registering the same id throws (see RequirementsView.tsx).
 */
export function useWorkflowAgent() {
  const { localAgentId } = useWorkflowThread();
  const { agent } = useAgent({ agentId: localAgentId, updates: [UseAgentUpdate.OnStateChanged, UseAgentUpdate.OnRunStatusChanged] });
  return { agent, state: (agent.state ?? {}) as WorkflowState };
}
