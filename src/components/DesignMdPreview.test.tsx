import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { DesignMdUpload, DesignPreview, designMdSaveError, lintDetail, type DesignPreviewModel } from "./DesignMdPreview";

const PREVIEW: DesignPreviewModel = {
  status: "warnings",
  errors: [],
  warnings: ["Ember used for status"],
  colors: [
    { name: "ink", value: "var(--ink)" },
    { name: "fog", value: "var(--fog)" },
  ],
  fonts: [{ token: "body", family: "Inter" }],
  assets: [{ role: "logo", label: "Light lockup", url: "/brand/lockup-light.svg" }],
};

describe("DesignPreview", () => {
  it("renders nothing with no preview and no messages", () => {
    const { container } = render(<DesignPreview />);
    expect(container.innerHTML).toBe("");
  });

  it("paints the server's swatches, fonts, assets and warnings", () => {
    render(<DesignPreview preview={PREVIEW} />);
    expect(screen.getByTestId("design-md-preview")).toBeTruthy();
    expect(screen.getByText("Ember used for status").closest("ul")?.className).toContain("ui-notice-warning");
    expect(screen.getByText("ink var(--ink)")).toBeTruthy();
    expect(screen.getByText("fog var(--fog)").previousElementSibling?.getAttribute("style")).toBe("background: var(--fog);");
    expect(screen.getByText("body: Inter")).toBeTruthy();
    expect(screen.getByText("logo (Light lockup): /brand/lockup-light.svg")).toBeTruthy();
  });

  it("prefers explicitly passed errors/warnings over the preview's own", () => {
    render(<DesignPreview preview={PREVIEW} errors={["Missing colors.ink"]} warnings={[]} />);
    expect(screen.getByText("Missing colors.ink").closest("ul")?.className).toContain("ui-notice-danger");
    expect(screen.queryByText("Ember used for status")).toBeNull();
  });

  it("shows messages alone without a preview, and hides empty sections", () => {
    render(<DesignPreview errors={["bad front matter"]} />);
    expect(screen.getByText("bad front matter")).toBeTruthy();
    expect(screen.queryByText("Colors")).toBeNull();
    expect(screen.queryByText("Fonts")).toBeNull();
    expect(screen.queryByText("Brand assets")).toBeNull();
  });
});

describe("DesignMdUpload", () => {
  it("reads the picked file as text and hands it over", async () => {
    const onText = vi.fn();
    render(<DesignMdUpload onText={onText} />);
    const input = screen.getByLabelText("Upload DESIGN.md") as HTMLInputElement;
    const file = new File(["# DESIGN\ncolors: {}"], "DESIGN.md", { type: "text/markdown" });
    fireEvent.change(input, { target: { files: [file] } });
    await waitFor(() => expect(onText).toHaveBeenCalledWith("# DESIGN\ncolors: {}"));
  });

  it("does nothing when the picker is cancelled", () => {
    const onText = vi.fn();
    render(<DesignMdUpload onText={onText} />);
    fireEvent.change(screen.getByLabelText("Upload DESIGN.md"), { target: { files: [] } });
    expect(onText).not.toHaveBeenCalled();
  });
});

describe("lintDetail / designMdSaveError", () => {
  it("extracts a 422 lint body, defaulting missing warnings", () => {
    expect(lintDetail({ errors: ["e1"], warnings: ["w1"] })).toEqual({ errors: ["e1"], warnings: ["w1"] });
    expect(lintDetail({ errors: ["e1"] })).toEqual({ errors: ["e1"], warnings: [] });
  });

  it("returns null for anything that is not a lint body", () => {
    expect(lintDetail(null)).toBeNull();
    expect(lintDetail("not allowed")).toBeNull();
    expect(lintDetail({ warnings: ["w"] })).toBeNull();
  });

  it("words the failed save: lint first, then the server's text, then the status", () => {
    expect(designMdSaveError({ errors: ["e"], warnings: [] }, "ignored", 422)).toBe("DESIGN.md has errors; fix them and save again.");
    expect(designMdSaveError(null, "Forbidden for viewers", 403)).toBe("Forbidden for viewers");
    expect(designMdSaveError(null, { odd: true }, 500)).toBe("save failed (500)");
  });
});
