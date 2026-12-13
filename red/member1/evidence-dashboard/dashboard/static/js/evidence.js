import { datasetExportPath, getDataset, rebuildDataset, request, saveDownload } from "./api.js";

const $ = id => document.getElementById(id);
const number = new Intl.NumberFormat();
const stamp = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium", timeZone: "UTC" });
const experiments = [...document.querySelectorAll("[data-experiment]")];
const search = $("experiment-search");

if (experiments.length > 1) {
  $("evidence-filter").hidden = false;
  search.addEventListener("input", () => {
    const query = search.value.trim().toLocaleLowerCase();
    let matching = 0;
    for (const experiment of experiments) {
      const { experiment: id, scenario } = experiment.dataset;
      experiment.hidden = !`${id} ${scenario}`.toLocaleLowerCase().includes(query);
      matching += Number(!experiment.hidden);
    }
    $("experiment-count").textContent = matching ? `${matching} of ${experiments.length} experiments`
      : "No experiments match your search.";
  });
}

if (location.hash === "#evidence-title") {
  const selected = experiments.find(experiment => experiment.open);
  (selected?.querySelector("summary") ?? $("evidence-title")).focus();
}

async function refreshAudit() {
  const response = await fetch(location.pathname, { cache: "no-store" });
  if (!response.ok) throw new Error("Reload the page to see the updated audit trail.");
  const page = new DOMParser().parseFromString(await response.text(), "text/html");
  const rows = page.querySelector("#audit-section tbody");
  if (!rows) throw new Error("Reload the page to see the updated audit trail.");
  $("audit-section").querySelector("tbody").replaceWith(rows);
}

for (const form of document.querySelectorAll("[data-package]")) {
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const button = form.querySelector("button");
    const status = form.closest(".evidence-detail, .handoff-panel").querySelector("[data-package-status]");
    const data = new FormData(form);
    button.disabled = true;
    status.textContent = "Building and verifying the ZIP…";
    try {
      const response = await request(form.action, undefined, "attachment", {
        method: "POST", body: data, headers: { Accept: "application/json" },
      });
      const filename = response.headers.get("Content-Disposition")?.match(/filename="?([^";]+)"?/i)?.[1];
      saveDownload(await response.blob(), filename || "cybersentinel-evidence.zip");
      status.textContent = "Verified ZIP download started.";
      try {
        await refreshAudit();
      } catch {
        status.textContent += " Reload the page to see the updated audit trail.";
      }
    } catch (error) {
      status.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });
}

const rebuild = $("dataset-rebuild");
const datasetStatus = $("dataset-status");
const datasetDownloads = [...document.querySelectorAll("[data-dataset-format]")];

function showDataset(status) {
  const readable = status.exists && status.readable !== false;
  const builtAt = Date.parse(status.generated_at);
  $("dataset-rows").textContent = readable ? number.format(status.n_rows) : "—";
  $("dataset-updated").textContent = readable && Number.isFinite(builtAt) ? stamp.format(builtAt) : "—";
  $("dataset-breakdown").textContent = Object.entries(status.by_scenario ?? {})
    .map(([scenario, count]) => `${scenario.replaceAll("_", " ")} · ${number.format(count)}`).join("  /  ");
  for (const button of datasetDownloads) {
    button.disabled = !readable || !status.n_rows || status.formats?.[button.dataset.datasetFormat] === false;
  }
  rebuild.textContent = status.exists ? "Rebuild feature dataset" : "Build feature dataset";
  if (!status.exists) return "Build the dataset when you have archived runs to include.";
  if (!readable) return "The saved dataset could not be read. Rebuild it from the archived logs.";
  if (!status.n_rows) return "The snapshot has no eligible rows. Review data quality for exclusion reasons.";
  if (status.formats?.csv === false) return "The CSV is missing. Rebuild the dataset to restore it.";
  return "Feature downloads are ready.";
}

async function loadDataset() {
  datasetStatus.textContent = "Loading dataset status…";
  try {
    datasetStatus.textContent = showDataset(await getDataset());
  } catch (error) {
    datasetStatus.textContent = error.message;
  } finally {
    rebuild.disabled = false;
  }
}

rebuild.addEventListener("click", async () => {
  rebuild.disabled = true;
  for (const button of datasetDownloads) button.disabled = true;
  datasetStatus.textContent = "Building from archived logs…";
  const skipped = $("dataset-skipped");
  skipped.hidden = true;
  skipped.replaceChildren();
  try {
    const result = await rebuildDataset();
    const message = showDataset(await getDataset());
    const rows = `${number.format(result.n_rows)} feature ${result.n_rows === 1 ? "row" : "rows"}`;
    datasetStatus.textContent = `Built ${rows}. ${message}`;
    for (const item of result.skipped) {
      const row = document.createElement("li");
      row.textContent = `${item.run_id} · ${item.reason}`;
      skipped.append(row);
    }
    skipped.hidden = !result.skipped.length;
  } catch (error) {
    const status = await getDataset().catch(() => null);
    if (status) showDataset(status);
    datasetStatus.textContent = error.message;
  } finally {
    rebuild.disabled = false;
  }
});

for (const button of datasetDownloads) {
  button.addEventListener("click", async () => {
    const format = button.dataset.datasetFormat;
    const previous = datasetDownloads.map(control => control.disabled);
    for (const control of datasetDownloads) control.disabled = true;
    rebuild.disabled = true;
    try {
      const blob = await request(datasetExportPath(format), undefined, true);
      saveDownload(blob, `handoff_dataset.${format}`);
      datasetStatus.textContent = `${format.toUpperCase()} download started.`;
    } catch (error) {
      datasetStatus.textContent = error.message;
    } finally {
      datasetDownloads.forEach((control, index) => { control.disabled = previous[index]; });
      rebuild.disabled = false;
    }
  });
}

loadDataset();
