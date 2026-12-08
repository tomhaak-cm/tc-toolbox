#!/usr/bin/env node
// Prints how a package enters a pnpm 9 lockfile: the direct dependencies of each
// workspace package that lead to it, their scope, and one shortest path.
// Usage: node lock-paths.mjs <pnpm-lock.yaml | -> <package>[@version]
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** @param {string} value */
const unquote = (value) => value.trim().replace(/^'(.*)'$/, "$1");
/** @param {string} key */
const base = (key) => key.replace(/\(.*$/, "");
/** @param {string} name @param {string} ref @returns {string} */
const dependencyKey = (name, ref) => {
  const resolved = ref.replace(/^npm:/, "");
  return /^(?:@[^/@\s]+\/)?[^/@:\s]+@/.test(base(resolved)) ? resolved : `${name}@${ref}`;
};
// Splits "name@version" at the last "@". A leading "@" belongs to the scope of the name.
/** @param {string} text @returns {{ name: string, version: string }} */
export const splitAt = (text) => {
  const at = text.lastIndexOf("@");
  return at > 0 ? { name: text.slice(0, at), version: text.slice(at + 1) } : { name: text, version: "" };
};
/** @param {string} key */
const splitKey = (key) => splitAt(base(key));

/**
 * @typedef {{ importer: string, group: string, key: string, alias?: string }} Importer
 * @typedef {{ group: string, key: string, alias?: string, importers: string[], path: string }} Root
 * @typedef {{ target: string, roots: Root[] }} PathResult
 */

/** @param {string} text @returns {{ importers: Importer[], parents: Map<string, Set<string>> }} */
export function parseLock(text) {
  /** @type {Importer[]} */
  const importers = [];
  /** @type {Map<string, Set<string>>} */
  const parents = new Map();
  let section = null;
  let owner = null;
  let group = null;
  let dep = null;
  for (const line of text.split("\n")) {
    if (/^\S/.test(line)) {
      section = line.replace(/:.*$/, "");
      continue;
    }
    const indent = line.search(/\S/);
    if (indent < 0) continue;
    const content = line.trim();
    if (section === "importers") {
      if (indent === 2) owner = unquote(content.replace(/:$/, ""));
      else if (indent === 4) group = content.replace(/:$/, "");
      else if (indent === 6) dep = unquote(content.replace(/:$/, ""));
      else if (indent === 8 && content.startsWith("version:")) {
        const version = unquote(content.slice("version:".length));
        if (!version.startsWith("link:")) {
          const key = dependencyKey(dep, version);
          const alias = splitKey(key).name === dep ? undefined : dep;
          importers.push({ importer: owner, group, key, alias });
        }
      }
    } else if (section === "snapshots") {
      if (indent === 2) owner = unquote(content.replace(/:( \{\})?$/, ""));
      else if (indent === 4) group = content.replace(/:$/, "");
      else if (indent === 6 && /^(dependencies|optionalDependencies)$/.test(group)) {
        const colon = content.lastIndexOf(": ");
        const child = dependencyKey(unquote(content.slice(0, colon)), unquote(content.slice(colon + 2)));
        if (!parents.has(child)) parents.set(child, new Set());
        parents.get(child).add(owner);
      }
    }
  }
  return { importers, parents };
}

/** @param {string} text @param {string} query @returns {PathResult[]} */
export function findPaths(text, query) {
  const { importers, parents } = parseLock(text);
  const { name, version } = splitAt(query);
  /** @param {string} key */
  const matches = (key) => {
    const parsed = splitKey(key);
    return parsed.name === name && (!version || parsed.version === version);
  };
  const keys = new Set([...parents.keys(), ...importers.map((entry) => entry.key)]);
  /** @type {PathResult[]} */
  const results = [];
  for (const target of [...keys].filter(matches)) {
    // Breadth-first search upward, so `next` holds the shortest path back to the target.
    /** @type {Map<string, string | null>} */
    const next = new Map([[target, null]]);
    const queue = [target];
    while (queue.length) {
      const key = queue.shift();
      for (const parent of parents.get(key) ?? []) {
        if (!next.has(parent)) {
          next.set(parent, key);
          queue.push(parent);
        }
      }
    }
    const roots = new Map();
    for (const entry of importers.filter((item) => next.has(item.key))) {
      const id = `${entry.group}\t${entry.key}\t${entry.alias ?? ""}`;
      if (!roots.has(id)) roots.set(id, { group: entry.group, key: entry.key, alias: entry.alias, importers: [] });
      roots.get(id).importers.push(entry.importer);
    }
    /** @param {string} key */
    const chain = (key) => {
      const steps = [];
      for (let step = key; step; step = next.get(step)) steps.push(base(step));
      return steps.join(" > ");
    };
    results.push({
      target: base(target),
      roots: [...roots.values()].map((root) => ({ ...root, path: chain(root.key) })),
    });
  }
  return results;
}

/** @type {Record<string, string>} */
export const SCOPES = { dependencies: "prod", devDependencies: "dev", optionalDependencies: "optional" };

/** @param {PathResult[]} results @returns {string} */
export function format(results) {
  if (!results.length) return "not in lockfile\n";
  const lines = [];
  for (const { target, roots } of results) {
    lines.push(target);
    const ordered = [...roots].sort((a, b) => Number(a.group === "devDependencies") - Number(b.group === "devDependencies"));
    for (const root of ordered) {
      const where = root.importers.length === 1 ? root.importers[0] : `${root.importers.length} importers`;
      lines.push(`  ${SCOPES[root.group] ?? root.group} (${where}): ${root.path}${root.alias ? ` (via alias ${root.alias})` : ""}`);
    }
  }
  return `${lines.join("\n")}\n`;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [file, query] = process.argv.slice(2);
  if (!file || !query) {
    console.error("Usage: node lock-paths.mjs <pnpm-lock.yaml | -> <package>[@version]");
    process.exit(2);
  }
  process.stdout.write(format(findPaths(readFileSync(file === "-" ? 0 : file, "utf8"), query)));
}
