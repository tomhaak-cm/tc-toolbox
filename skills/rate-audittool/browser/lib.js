// Shared helpers. rat.mjs puts this file in front of each browser script.
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function until(check, timeout = 10000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const value = check();
    if (value) return value;
    await wait(150);
  }
  return null;
}

function setValue(element, value) {
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(element), "value").set.call(element, value);
  element.dispatchEvent(new Event("input", { bubbles: true }));
  element.dispatchEvent(new Event("change", { bubbles: true }));
}

const dialog = () => document.querySelector("[role=dialog]");
const button = (root, label) => [...root.querySelectorAll("button")].find((b) => b.textContent.trim() === label);
const field = (name) => document.querySelector(`#analysis-${name}`);
const searchBox = () => document.querySelector('input[placeholder*="Search"]');
const projectRows = () => [...document.querySelectorAll('[data-testid="affected-project-row"]')];
const cveId = (tr) => tr.querySelector("td")?.innerText.trim().split(/\s/)[0] ?? "";
const listRows = () => [...document.querySelectorAll("tr")].filter((tr) => /^[A-Z]+-\d/.test(cveId(tr)));

function parseRow(element) {
  const [project, version = "", state = "Not Set"] = element.innerText.split("\n");
  return {
    project,
    version: version.replace(/ \(SNAPSHOT\)$/, ""),
    snapshot: version.endsWith("(SNAPSHOT)"),
    state,
    ticked: element.querySelector("input").checked,
    element,
  };
}

async function closeCve() {
  const open = dialog();
  if (!open) return;
  button(open, "Cancel")?.click();
  await until(() => !dialog());
}

async function search(text) {
  const box = searchBox();
  if (box.value === text) return;
  setValue(box, text);
  await wait(1500);
}

const filterButton = (label) => [...document.querySelectorAll("main button")].find((b) => b.textContent.trim() === label);
const pressed = (label) => filterButton(label)?.getAttribute("aria-pressed") === "true";

// A saved rating can move the CVE out of the active filters. Each step widens them:
// turn off the New and Aging toggles, then switch between Unaudited and Audited.
const widenSteps = [
  () => ["New", "Aging"].filter(pressed).forEach((label) => filterButton(label).click()),
  () => filterButton(pressed("Unaudited") ? "Audited" : "Unaudited")?.click(),
];

// Opens the rating dialog of one CVE and waits until its project rows are stable.
async function openCve(id) {
  await closeCve();
  const find = () => listRows().find((tr) => cveId(tr) === id);
  let row = find();
  if (!row) {
    await search(id);
    row = await until(find, 5000);
  }
  for (const widen of widenSteps) {
    if (row) break;
    widen();
    row = await until(find, 5000);
  }
  if (!row) return null;
  row.querySelector("td").click();
  if (!(await until(() => dialog()?.innerText.includes(id) && projectRows().length))) return null;
  let count = -1;
  await until(() => {
    const now = projectRows().filter((r) => r.querySelector("button")).length;
    const stable = now === count;
    count = now;
    return stable;
  }, 3000);
  return row;
}

async function loadRating(row) {
  const badge = row.element.querySelector("button");
  if (!badge) return null;
  badge.click();
  await wait(350);
  return {
    state: field("state").value,
    justification: field("justification").value,
    response: field("response").value,
    details: field("details").value,
  };
}

// Groups the saved ratings of the open CVE by state, justification, response, and Details.
async function savedRatings() {
  const groups = new Map();
  for (const row of projectRows().map(parseRow)) {
    const rating = await loadRating(row);
    if (!rating) continue;
    const key = JSON.stringify(rating);
    if (!groups.has(key)) groups.set(key, { ...rating, rows: [] });
    groups.get(key).rows.push(`${row.project}@${row.version}`);
  }
  return [...groups.values()];
}
