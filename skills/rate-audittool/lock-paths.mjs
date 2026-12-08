#!/usr/bin/env node
// Prints how a package enters a pnpm 9 lockfile: the direct dependencies of each
// workspace package that lead to it, their scope, and one shortest path.
// Usage: node lock-paths.mjs <pnpm-lock.yaml | -> <package>[@version]
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const unquote = (value) => value.trim().replace(/^'(.*)'$/, "$1");
const base = (key) => key.replace(/\(.*$/, "");
const dependencyKey = (name, ref) => {
  const resolved = ref.replace(/^npm:/, "");
  return /^(?:@[^/@\s]+\/)?[^/@:\s]+@/.test(base(resolved)) ? resolved : `${name}@${ref}`;
};
const splitKey = (key) => {
  const plain = base(key);
  const at = plain.lastIndexOf("@");
  return { name: plain.slice(0, at), version: plain.slice(at + 1) };
};

export function parseLock(text) {
  const importers = [];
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

export function findPaths(text, query) {
  const { importers, parents } = parseLock(text);
  const at = query.lastIndexOf("@");
  const [name, version] = at > 0 ? [query.slice(0, at), query.slice(at + 1)] : [query, null];
  const matches = (key) => {
    const parsed = splitKey(key);
    return parsed.name === name && (!version || parsed.version === version);
  };
  const keys = new Set([...parents.keys(), ...importers.map((entry) => entry.key)]);
  const results = [];
  for (const target of [...keys].filter(matches)) {
    // Breadth-first search upward, so `next` holds the shortest path back to the target.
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

const SCOPES = { dependencies: "prod", devDependencies: "dev", optionalDependencies: "optional" };

export function format(results) {
  if (!results.length) return "not in lockfile\n";
  const lines = [];
  for (const { target, roots } of results) {
    lines.push(target);
    const ordered = [...roots].sort((a, b) => (a.group === "devDependencies") - (b.group === "devDependencies"));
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
