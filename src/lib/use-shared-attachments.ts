"use client";

import { useAttachments } from "@copilotkit/react-core/v2";
import { useState } from "react";
import { SHARED_ATTACHMENTS_CONFIG } from "@/components/AttachmentEditor";

/**
 * CopilotKit's attachments under the one shared config (AttachmentEditor's SHARED_ATTACHMENTS_CONFIG)
 * that every attachment editor uses -- the New Ticket -> workflow-page handoff re-validates attachments
 * through this same hook on the other end, which only stays correct if both sides agree on what's
 * acceptable -- plus the last upload failure as "<file name>: <message>", for AttachmentEditor's
 * `uploadError`.
 */
export function useSharedAttachments() {
  const [uploadError, setUploadError] = useState<string | null>(null);
  const attachmentsApi = useAttachments({
    config: {
      enabled: true,
      ...SHARED_ATTACHMENTS_CONFIG,
      onUploadFailed: ({ file, message }) => setUploadError(`${file.name}: ${message}`),
    },
  });
  return { attachmentsApi, uploadError };
}
