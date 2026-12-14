import { afterEach, describe, expect, it, vi } from "vitest";
import { act, render, screen } from "@testing-library/react";
import { MermaidDiagram } from "./MermaidDiagram";

const mermaid = vi.hoisted(() => ({
  initialize: vi.fn(),
  parse: vi.fn(async () => true),
  render: vi.fn(async (id: string) => ({ svg: `<svg data-testid="diagram-svg" id="${id}"><text>ok</text></svg>` })),
}));
vi.mock("mermaid", () => ({ default: mermaid }));

describe("MermaidDiagram", () => {
  afterEach(() => vi.clearAllMocks());

  it("shows a rendering notice, then the SVG mermaid produced", async () => {
    render(<MermaidDiagram source="graph TD; A-->B" name="flow" />);
    expect(screen.getByText("Rendering flow…")).toBeTruthy();
    const svg = await screen.findByTestId("diagram-svg");
    expect(svg.textContent).toBe("ok");
    expect(mermaid.parse).toHaveBeenCalledWith("graph TD; A-->B");
    expect(mermaid.render).toHaveBeenCalledWith(expect.stringMatching(/^mermaid-[a-zA-Z0-9]+$/), "graph TD; A-->B");
    // securityLevel "strict" is what makes injecting mermaid's SVG safe for LLM-drafted source.
    expect(mermaid.initialize).toHaveBeenCalledWith({ startOnLoad: false, theme: "default", securityLevel: "strict" });
  });

  it("initializes mermaid only once per page", async () => {
    render(<MermaidDiagram source="graph LR; X-->Y" name="second" />);
    await screen.findByTestId("diagram-svg");
    // The first test already initialized the module-level engine.
    expect(mermaid.initialize).not.toHaveBeenCalled();
  });

  it("shows the parse error instead of a diagram for invalid source", async () => {
    mermaid.parse.mockRejectedValueOnce(new Error("Syntax error in text"));
    render(<MermaidDiagram source="architecture" name="arch" />);
    expect(await screen.findByText("Could not render arch: Syntax error in text")).toBeTruthy();
    expect(mermaid.render).not.toHaveBeenCalled();
  });

  it("drops the error once a corrected source renders", async () => {
    mermaid.parse.mockRejectedValueOnce(new Error("Syntax error in text"));
    const { rerender } = render(<MermaidDiagram source="graph TD; A--" name="fixed" />);
    expect(await screen.findByText("Could not render fixed: Syntax error in text")).toBeTruthy();
    rerender(<MermaidDiagram source="graph TD; A-->B" name="fixed" />);
    expect(await screen.findByTestId("diagram-svg")).toBeTruthy();
    expect(screen.queryByText(/Could not render/)).toBeNull();
  });

  it("uses a generic message when the failure is not an Error", async () => {
    mermaid.render.mockRejectedValueOnce("nope");
    render(<MermaidDiagram source="graph TD; A" name="odd" />);
    expect(await screen.findByText("Could not render odd: Diagram failed to render.")).toBeTruthy();
  });

  it("drops a result that lands after unmount", async () => {
    let finish: (v: { svg: string }) => void = () => {};
    mermaid.render.mockImplementationOnce(() => new Promise((r) => (finish = r)));
    const { unmount } = render(<MermaidDiagram source="graph TD; A" name="late" />);
    await act(async () => {});
    unmount();
    await act(async () => finish({ svg: "<svg></svg>" }));
    expect(screen.queryByText(/late/)).toBeNull();
  });
});
