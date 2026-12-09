export type Risk = "LOW" | "MODERATE" | "HIGH" | "CRITICAL";
export type Finding = {
  id: string;
  category: string;
  title: string;
  severity: string;
  points: number;
  evidence: string;
  description: string;
  action: string;
  source?: string;
};
export type Report = {
  scan_id: string;
  risk_score: number;
  risk_level: Risk;
  hostname: string;
  scanned_at: string;
  findings: Finding[];
  breakdown: Record<string, number>;
  category_limits: Record<string, number>;
  confirmed_match_adjustment: number;
  feature_summary: Record<string, unknown>;
  intelligence_status: string;
  intelligence: {
    provider: string;
    status: string;
    scope?: string;
    reason?: string;
  }[];
  recommendations: string[];
  disclaimer: string;
  saved: boolean;
};
export type Stats = {
  total: number;
  distribution: Record<Risk, number>;
  common: { title: string; count: number }[];
};
function historyKey() {
  let k = localStorage.getItem("linkshield.history-key");
  if (!k || !/^[a-f0-9]{64}$/.test(k)) {
    k = Array.from(crypto.getRandomValues(new Uint8Array(32)), (x) =>
      x.toString(16).padStart(2, "0"),
    ).join("");
    localStorage.setItem("linkshield.history-key", k);
  }
  return k;
}
export async function api<T>(
  path: string,
  options: RequestInit = {},
  history = false,
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body) headers.set("Content-Type", "application/json");
  if (history) headers.set("X-History-Key", historyKey());
  const res = await fetch("/api/v1" + path, {
    ...options,
    headers,
    credentials: "omit",
    cache: "no-store",
    signal: AbortSignal.timeout(15000),
    redirect: "error",
  });
  const data = await res.json().catch(() => null);
  if (!res.ok)
    throw new Error(data?.error || "Service unavailable. Please try again.");
  if (!data || typeof data !== "object")
    throw new Error("The server returned an invalid response.");
  if (
    path === "/scan" ||
    (/^\/history\/[^/]+$/.test(path) && options.method !== "DELETE")
  ) {
    if (
      typeof data.risk_score !== "number" ||
      !Number.isFinite(data.risk_score) ||
      data.risk_score < 0 ||
      data.risk_score > 100 ||
      !["LOW", "MODERATE", "HIGH", "CRITICAL"].includes(data.risk_level) ||
      !Array.isArray(data.findings) ||
      !Array.isArray(data.recommendations) ||
      !data.breakdown ||
      !data.category_limits ||
      !Array.isArray(data.intelligence) ||
      !data.feature_summary ||
      typeof data.hostname !== "string"
    )
      throw new Error("The server returned an incomplete report.");
  }
  if (path.startsWith("/history?") && !Array.isArray(data.items))
    throw new Error("The server returned invalid history.");
  if (
    path === "/stats" &&
    (typeof data.total !== "number" ||
      !data.distribution ||
      !Array.isArray(data.common))
  )
    throw new Error("The server returned invalid statistics.");
  return data as T;
}
export const scan = (url: string, save: boolean, intel: boolean) =>
  api<Report>(
    "/scan",
    {
      method: "POST",
      body: JSON.stringify({
        url,
        save_history: save,
        use_external_intelligence: intel,
      }),
    },
    save,
  );
