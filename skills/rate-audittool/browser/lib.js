// Shared helpers. rat.mjs puts this file in front of each browser script.
/**
 * @typedef {HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement} FormField
 * @typedef {{ project: string, version: string, snapshot: boolean, state: string, ticked: boolean, element: HTMLElement }} ProjectRow
 * @typedef {{ state: string, justification: string, response: string, details: string }} SavedRating
 */

/** @param {number} ms */
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** @template T @param {() => T} check @returns {Promise<T | null>} */
async function until(check, timeout = 10000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const value = check();
    if (value) return value;
    await wait(150);
  }
  return null;
}

/** Sets the value through the native setter, so the page framework sees the change. @param {FormField} element @param {string} value */
function setValue(element, value) {
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(element), "value").set.call(element, value);
  element.dispatchEvent(new Event("input", { bubbles: true }));
  element.dispatchEvent(new Event("change", { bubbles: true }));
}

/** @returns {HTMLElement | null} */
const dialog = () => document.querySelector("[role=dialog]");
/** @param {ParentNode} root @param {string} label @returns {HTMLButtonElement | undefined} */
const button = (root, label) => [...root.querySelectorAll("button")].find((b) => b.textContent.trim() === label);
/** @param {string} name @returns {FormField} */
const field = (name) => document.querySelector(`#analysis-${name}`);
/** @returns {HTMLInputElement} */
const searchBox = () => document.querySelector('input[placeholder*="Search"]');
/** @returns {HTMLElement[]} */
const projectRows = () => [.../** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll('[data-testid="affected-project-row"]'))];
/** @param {HTMLElement} tr */
const cveId = (tr) => tr.querySelector("td")?.innerText.trim().split(/\s/)[0] ?? "";
const listRows = () => [...document.querySelectorAll("tr")].filter((tr) => /^[A-Z]+-\d/.test(cveId(tr)));

// A row without a state line counts as "Not Set" only when it has no rating badge.
/** @param {HTMLElement} element @returns {ProjectRow} */
function parseRow(element) {
  const [project, version = "", state = element.querySelector("button") ? "" : "Not Set"] = element.innerText.split("\n");
  return {
    project,
    version: version.replace(/ \(SNAPSHOT\)$/, ""),
    snapshot: version.endsWith("(SNAPSHOT)"),
    state,
    ticked: element.querySelector("input")?.checked === true,
    element,
  };
}

async function closeCve() {
  const open = dialog();
  if (!open) return;
  button(open, "Cancel")?.click();
  await until(() => !dialog());
}

/** @param {string} text */
async function search(text) {
  const box = searchBox();
  if (box.value === text) return;
  setValue(box, text);
  await wait(1500);
}

/** @param {string} label @returns {HTMLButtonElement | undefined} */
const filterButton = (label) => [.../** @type {NodeListOf<HTMLButtonElement>} */ (document.querySelectorAll("main button"))].find((b) => b.textContent.trim() === label);
/** @param {string} label */
const pressed = (label) => filterButton(label)?.getAttribute("aria-pressed") === "true";

// A saved rating can move the CVE out of the active filters. Each step widens them:
// turn off the New and Aging toggles, then switch between Unaudited and Audited.
// `undo` holds the button to click for each change, so restoreFilters can reverse it.
/** @type {string[]} */
const undo = [];
const widenSteps = [
  () => ["New", "Aging"].filter(pressed).forEach((label) => {
    filterButton(label).click();
    undo.push(label);
  }),
  () => {
    const from = pressed("Unaudited") ? "Unaudited" : "Audited";
    const to = filterButton(from === "Unaudited" ? "Audited" : "Unaudited");
    if (!to) return;
    to.click();
    undo.push(from);
  },
];

// Sets the filters back to how they were before openCve widened them.
async function restoreFilters() {
  if (!undo.length) return;
  await closeCve();
  for (const label of undo.splice(0).reverse()) filterButton(label)?.click();
  await wait(500);
}

// Opens the rating dialog of one CVE and waits until its project rows are stable.
/** @param {string} id @returns {Promise<HTMLElement | null>} */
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

/** @param {ProjectRow} row @returns {Promise<SavedRating | null>} */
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
/** @param {(row: ProjectRow) => boolean} [include] @returns {Promise<(SavedRating & { rows: string[] })[]>} */
async function savedRatings(include = () => true) {
  /** @type {Map<string, SavedRating & { rows: string[] }>} */
  const groups = new Map();
  for (const row of projectRows().map(parseRow)) {
    if (!include(row)) continue;
    const rating = await loadRating(row);
    if (!rating) continue;
    const key = JSON.stringify(rating);
    if (!groups.has(key)) groups.set(key, { ...rating, rows: [] });
    groups.get(key).rows.push(`${row.project}@${row.version}`);
  }
  return [...groups.values()];
}
