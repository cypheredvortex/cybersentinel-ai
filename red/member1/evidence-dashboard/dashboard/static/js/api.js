const outcomes = ["success", "failed", "timeout", "other"];

export class RequestError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

export async function request(path, signal, download = false, options = {}) {
  let response;
  try {
    response = await fetch(path, { ...options, signal, cache: "no-store" });
  } catch (error) {
    if (error.name === "AbortError") throw error;
    throw new RequestError("Could not connect to the dashboard API.");
  }
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new RequestError(body?.error || `Request failed (HTTP ${response.status}).`, response.status);
  }
  if (download === "attachment") return response;
  if (download) return response.blob();
  try {
    return await response.json();
  } catch {
    throw new RequestError("The API returned an invalid response.");
  }
}

export const runPath = id => `/api/runs/${encodeURIComponent(id)}`;

export function saveDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function schemaError() {
  return new RequestError("The API response does not match the dashboard schema.");
}

function date(value) {
  return typeof value === "string" && Number.isFinite(Date.parse(value)) ? Date.parse(value) : null;
}

function count(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

export async function getRuns() {
  const values = await request("/api/runs");
  if (!Array.isArray(values)) throw schemaError();
  return values.map(run => {
    if (!isRecord(run) || !run.run_id || typeof run.run_id !== "string" ||
        typeof run.status !== "string") throw schemaError();
    const stats = run.outcomes;
    const valid = isRecord(stats) && Object.entries(stats).every(([key, value]) =>
      outcomes.includes(key) && count(value)) && count(run.n_events) &&
      Object.values(stats).reduce((total, value) => total + value, 0) === run.n_events;
    return {
      id: run.run_id,
      scenario: typeof run.scenario === "string" && run.scenario ? run.scenario : "unknown",
      status: run.data_error ? "unreadable" : run.status,
      first: date(run.first_event_at),
      last: date(run.last_event_at),
      count: valid ? run.n_events : null,
      outcomes: valid ? stats : null,
    };
  });
}

export async function getRun(id, signal) {
  const run = await request(runPath(id), signal);
  if (!isRecord(run) || run.run_id !== id || typeof run.status !== "string" ||
      !Array.isArray(run.events) || !run.events.every(isRecord)) throw schemaError();
  return run;
}

export async function getScenarios() {
  const value = await request("/api/scenarios");
  if (!isRecord(value)) throw schemaError();
  return value;
}

export async function launchRun(scenario, n_events, target) {
  let response;
  try {
    response = await fetch("/api/runs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario, n_events, target, confirmed: true }),
    });
  } catch {
    throw new RequestError("Could not connect to the dashboard API.");
  }
  const body = await response.json().catch(() => null);
  if (!response.ok) throw new RequestError(body?.error || `Launch failed (HTTP ${response.status}).`);
  if (!isRecord(body) || typeof body.run_id !== "string") throw schemaError();
  return body;
}

export function streamRun(runId, { onEvent, onDone, onError }) {
  const source = new EventSource(`${runPath(runId)}/events`);
  source.onmessage = (message) => {
    let payload;
    try {
      payload = JSON.parse(message.data);
    } catch {
      return;
    }
    if (payload.type === "event") onEvent?.(payload.payload);
    else if (payload.type === "done") {
      onDone?.(payload);
      source.close();
    }
  };
  source.onerror = () => {
    onError?.();
    source.close();
  };
  return () => source.close();
}

export async function getDataset() {
  return request("/api/dataset");
}

export async function rebuildDataset() {
  return request("/api/dataset/rebuild", undefined, false, {
    method: "POST", headers: { Accept: "application/json" },
  });
}

export const datasetExportPath = fmt => `/api/dataset/export/${fmt}`;
