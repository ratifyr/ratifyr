import { afterEach, describe, expect, it, vi } from "vitest";
import { createRef } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import type { UseAttachmentsReturn } from "@copilotkit/react-core/v2";
import { AttachmentEditor } from "./AttachmentEditor";

type Attachment = UseAttachmentsReturn["attachments"][number];

function attachmentsApi(attachments: Attachment[] = []): UseAttachmentsReturn {
  return {
    attachments,
    enabled: true,
    dragOver: false,
    fileInputRef: createRef<HTMLInputElement>(),
    containerRef: createRef<HTMLDivElement>(),
    processFiles: vi.fn(async () => {}),
    handleFileUpload: vi.fn(async () => {}),
    handleDragOver: vi.fn(),
    handleDragLeave: vi.fn(),
    handleDrop: vi.fn(async () => {}),
    removeAttachment: vi.fn(),
    consumeAttachments: vi.fn(() => []),
  };
}

const SHOT: Attachment = {
  id: "a1",
  type: "image",
  filename: "login.png",
  status: "ready",
  source: { type: "data", value: "QUJD", mimeType: "image/png" },
};

afterEach(() => {
  vi.useRealTimers();
});

describe("AttachmentEditor", () => {
  it("edits markdown through onChange and wires the caller's id and placeholder", () => {
    const onChange = vi.fn();
    render(<AttachmentEditor value="" onChange={onChange} attachmentsApi={attachmentsApi()} textareaId="desc" placeholder="Describe it" />);
    const box = screen.getByPlaceholderText("Describe it") as HTMLTextAreaElement;
    expect(box.id).toBe("desc");
    fireEvent.change(box, { target: { value: "# Login" } });
    expect(onChange).toHaveBeenCalledWith("# Login");
  });

  it("disables typing and attaching when disabled", () => {
    render(<AttachmentEditor value="x" onChange={vi.fn()} attachmentsApi={attachmentsApi()} disabled />);
    expect((screen.getByRole("textbox") as HTMLTextAreaElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Attach screenshot/document" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("previews the markdown, resolving attachment refs to the queued image", () => {
    const thumb: Attachment = { ...SHOT, id: "a2", filename: "thumb.png", thumbnail: "blob:thumb" };
    const remote: Attachment = { ...SHOT, id: "a3", filename: "remote.png", source: { type: "url", value: "https://cdn.example/r.png" } };
    const value = [
      "# Title",
      "![a](attachment:login.png)",
      "![b](attachment:thumb.png)",
      "![c](attachment:remote.png)",
      "![gone](attachment:missing.png)",
      "![web](https://example.com/x.png)",
    ].join("\n\n");
    render(<AttachmentEditor value={value} onChange={vi.fn()} attachmentsApi={attachmentsApi([SHOT, thumb, remote])} />);
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.getByRole("heading", { name: "Title" })).toBeTruthy();
    expect(screen.getByAltText("a").getAttribute("src")).toBe("data:image/png;base64,QUJD");
    expect(screen.getByAltText("b").getAttribute("src")).toBe("blob:thumb");
    expect(screen.getByAltText("c").getAttribute("src")).toBe("https://cdn.example/r.png");
    expect(screen.getByAltText("web").getAttribute("src")).toBe("https://example.com/x.png");
    // A ref whose attachment left the queue resolves to no image source.
    expect(screen.getByAltText("gone").getAttribute("src") ?? "").toBe("");

    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    expect(screen.getByRole("textbox")).toBeTruthy();
  });

  it("says there is nothing to preview for blank text", () => {
    render(<AttachmentEditor value="   " onChange={vi.fn()} attachmentsApi={attachmentsApi()} />);
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    expect(screen.getByText("Nothing to preview yet.")).toBeTruthy();
  });

  it("lists queued attachments with their status and removes one on request", () => {
    const api = attachmentsApi([SHOT, { ...SHOT, id: "a9", filename: undefined, status: "uploading" }]);
    render(<AttachmentEditor value="" onChange={vi.fn()} attachmentsApi={api} />);
    expect(screen.getByText("login.png").parentElement?.textContent).toContain("(ready)");
    expect(screen.getByText("attachment").parentElement?.textContent).toContain("(uploading)");
    fireEvent.click(screen.getByRole("button", { name: "Remove login.png" }));
    expect(api.removeAttachment).toHaveBeenCalledWith("a1");
    fireEvent.click(screen.getByRole("button", { name: "Remove attachment" }));
    expect(api.removeAttachment).toHaveBeenCalledWith("a9");
  });

  it("opens the file picker and forwards picker and drag-and-drop events to the attachments API", () => {
    const api = attachmentsApi();
    const { container } = render(<AttachmentEditor value="" onChange={vi.fn()} attachmentsApi={api} uploadError="big.pdf: too large" />);
    const input = container.querySelector('input[type="file"]') as HTMLInputElement;
    const click = vi.spyOn(input, "click");
    fireEvent.click(screen.getByRole("button", { name: "Attach screenshot/document" }));
    expect(click).toHaveBeenCalled();
    fireEvent.change(input, { target: { files: [new File(["x"], "a.txt")] } });
    expect(api.handleFileUpload).toHaveBeenCalled();
    const zone = container.firstElementChild as HTMLElement;
    fireEvent.dragOver(zone);
    fireEvent.dragLeave(zone);
    fireEvent.drop(zone);
    expect(api.handleDragOver).toHaveBeenCalled();
    expect(api.handleDragLeave).toHaveBeenCalled();
    expect(api.handleDrop).toHaveBeenCalled();
    expect(screen.getByText("big.pdf: too large")).toBeTruthy();
  });

  it("uploads pasted images under unique names and inserts a ref at the cursor", () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(1_700_000_000_000);
    const api = attachmentsApi();
    const onChange = vi.fn();
    render(<AttachmentEditor value="before after" onChange={onChange} attachmentsApi={api} />);
    const box = screen.getByRole("textbox") as HTMLTextAreaElement;
    box.setSelectionRange(7, 7);
    const png = new File(["p"], "image.png", { type: "image/png" });
    const svg = new File(["s"], "image.svg", { type: "image/svg+xml" });
    const pasted = fireEvent.paste(box, { clipboardData: { files: [png, svg] } });
    expect(pasted).toBe(false); // default paste prevented
    const files = vi.mocked(api.processFiles).mock.calls[0][0];
    expect(files.map((f) => f.name)).toEqual(["pasted-1700000000000-1.png", "pasted-1700000000000-2.svg"]);
    expect(onChange).toHaveBeenCalledWith(
      "before ![screenshot](attachment:pasted-1700000000000-1.png)\n![screenshot](attachment:pasted-1700000000000-2.svg)after",
    );
  });

  it("lets a text paste through untouched", () => {
    const api = attachmentsApi();
    const onChange = vi.fn();
    render(<AttachmentEditor value="" onChange={onChange} attachmentsApi={api} />);
    const pasted = fireEvent.paste(screen.getByRole("textbox"), { clipboardData: { files: [new File(["t"], "notes.txt", { type: "text/plain" })] } });
    expect(pasted).toBe(true);
    expect(api.processFiles).not.toHaveBeenCalled();
    expect(onChange).not.toHaveBeenCalled();
  });
});
