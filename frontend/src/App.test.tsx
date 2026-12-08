import { afterEach, describe, it, expect, vi } from "vitest";
import {
  cleanup,
  render,
  screen,
  fireEvent,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import App from "./App";
import type { Report } from "./api";
const r: Report = {
  scan_id: "id",
  risk_score: 20,
  risk_level: "LOW",
  hostname: "example.com",
  scanned_at: "2026-01-01T00:00:00Z",
  findings: [],
  breakdown: { domain: 20 },
  category_limits: { domain: 25 },
  confirmed_match_adjustment: 0,
  feature_summary: { scheme: "https" },
  intelligence_status: "NOT_CHECKED",
  intelligence: [{ provider: "URLhaus", status: "NOT_CHECKED" }],
  recommendations: ["Verify the sender."],
  disclaimer:
    "An absence of detected threats does not guarantee that a URL is safe.",
  saved: false,
};
const response = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
function mount(path = "/") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}
function submit() {
  fireEvent.change(screen.getByLabelText("URL to analyze"), {
    target: { value: "https://example.com" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));
}
describe("scanner", () => {
  it("renders pending state then real report", async () => {
    let resolve: (x: Response) => void = () => {};
    vi.stubGlobal(
      "fetch",
      vi.fn(
        () =>
          new Promise<Response>((r) => {
            resolve = r;
          }),
      ),
    );
    mount();
    submit();
    expect(screen.getByRole("status").textContent).toContain(
      "Analyzing URL signals",
    );
    resolve(response(r));
    await screen.findByRole("heading", { name: "Security report" });
    expect(screen.getByText("example.com")).toBeTruthy();
    expect(screen.getByText("No indicators detected")).toBeTruthy();
  });
  it("shows backend validation error", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => response({ error: "Invalid URL" }, 422)),
    );
    mount();
    submit();
    expect((await screen.findByRole("alert")).textContent).toContain(
      "Invalid URL",
    );
  });
  it("handles network rejection", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new Error("Network unavailable");
      }),
    );
    mount();
    submit();
    expect((await screen.findByRole("alert")).textContent).toContain(
      "Network unavailable",
    );
  });
  it("renders untrusted fields as text", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        response({ ...r, hostname: "<img src=x onerror=alert(1)>" }),
      ),
    );
    mount();
    submit();
    await screen.findByText("<img src=x onerror=alert(1)>");
    expect(document.querySelector("img[src=x]")).toBeNull();
  });
  it("displays actual findings and resets", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        response({
          ...r,
          findings: [
            {
              id: "X",
              category: "domain",
              title: "Unusual hostname",
              severity: "medium",
              points: 10,
              evidence: "Some digits",
              description: "Example warning",
              action: "Verify",
            },
          ],
        }),
      ),
    );
    mount();
    submit();
    await screen.findByText("Unusual hostname");
    fireEvent.click(screen.getByRole("button", { name: "New scan" }));
    expect(screen.queryByText("Unusual hostname")).toBeNull();
  });
});
it("renders empty private history", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) =>
      response(
        url.includes("stats")
          ? {
              total: 0,
              distribution: { LOW: 0, MODERATE: 0, HIGH: 0, CRITICAL: 0 },
              common: [],
            }
          : { items: [] },
      ),
    ),
  );
  mount("/dashboard");
  await screen.findByText("No saved scans yet");
});
it("handles a malformed successful response", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => response({ hello: "world" })),
  );
  mount();
  submit();
  expect((await screen.findByRole("alert")).textContent).toContain(
    "incomplete report",
  );
});
