import assert from "node:assert/strict";
import { test } from "node:test";
import { findPaths } from "../skills/rate-audittool/lock-paths.mjs";

const lock = `lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      '@jangaroo/build':
        specifier: 'catalog:'
        version: 4.1.1(webpack@5.0.0)

  apps/app:
    dependencies:
      '@jangaroo/joounit':
        specifier: ^4.0.0
        version: 4.0.2
      shared:
        specifier: workspace:*
        version: link:../shared

packages:

  tar@7.5.22:
    resolution: {integrity: sha512-x}

snapshots:

  '@jangaroo/build@4.1.1(webpack@5.0.0)':
    dependencies:
      '@jangaroo/core': 4.1.1

  '@jangaroo/core@4.1.1':
    dependencies:
      tar: 7.5.22

  '@jangaroo/joounit@4.0.2':
    dependencies:
      '@jangaroo/core': 4.1.1

  tar@7.5.22: {}
`;

test("finds each root with its scope and shortest path", () => {
  const [result] = findPaths(lock, "tar");
  assert.equal(result.target, "tar@7.5.22");
  const byGroup = Object.fromEntries(result.roots.map((root) => [root.group, root]));
  assert.equal(byGroup.dependencies.importers[0], "apps/app");
  assert.equal(byGroup.dependencies.path, "@jangaroo/joounit@4.0.2 > @jangaroo/core@4.1.1 > tar@7.5.22");
  assert.equal(byGroup.devDependencies.path, "@jangaroo/build@4.1.1 > @jangaroo/core@4.1.1 > tar@7.5.22");
});

test("filters by version and ignores workspace links", () => {
  assert.equal(findPaths(lock, "tar@8.0.0").length, 0);
  assert.equal(findPaths(lock, "shared").length, 0);
});

test("follows direct and transitive aliases to the resolved pnpm snapshot", () => {
  const aliased = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      direct-alias:
        specifier: npm:@scope/target@1.2.3
        version: '@scope/target@1.2.3(peer@2.0.0)'
      parent:
        specifier: 3.0.0
        version: 3.0.0
snapshots:
  '@scope/target@1.2.3(peer@2.0.0)': {}
  parent@3.0.0:
    optionalDependencies:
      nested-alias: '@scope/target@1.2.3(peer@2.0.0)'
`;
  const [result] = findPaths(aliased, "@scope/target@1.2.3");
  assert.equal(result.roots[0].alias, "direct-alias");
  assert.deepEqual(result.roots.map(({ path }) => path), ["@scope/target@1.2.3", "parent@3.0.0 > @scope/target@1.2.3"]);
});
