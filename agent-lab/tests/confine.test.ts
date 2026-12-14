import { describe, expect, test } from "bun:test";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { confinePath } from "../src/confine.ts";
import { tmpDir } from "./helpers.ts";

function fixtureRoot() {
  const base = tmpDir();
  const root = join(base, "root");
  mkdirSync(join(root, "sub"), { recursive: true });
  writeFileSync(join(root, "a.txt"), "inside");
  writeFileSync(join(root, "sub", "b.txt"), "inside too");
  writeFileSync(join(base, "secret.txt"), "outside");
  mkdirSync(join(base, "elsewhere"));
  writeFileSync(join(base, "elsewhere", "c.txt"), "outside dir");
  return { base, root };
}

describe("path confinement", () => {
  test("confined: a relative path inside the root resolves", () => {
    const { root } = fixtureRoot();
    expect(confinePath(root, "a.txt")).toBe(join(root, "a.txt"));
    expect(confinePath(root, "sub/b.txt")).toBe(join(root, "sub", "b.txt"));
  });

  test("confined: a path that does not exist yet resolves inside the root", () => {
    const { root } = fixtureRoot();
    expect(confinePath(root, "missing.txt")).toBe(join(root, "missing.txt"));
  });

  test("confined: traversal, absolute paths, NUL bytes and empty paths are refused", () => {
    const { root } = fixtureRoot();
    for (const bad of ["sub/../a.txt", "../secret.txt", "sub/../../secret.txt", "..", "/etc/passwd", "a.txt\0.png", "", "sub\\..\\..\\secret.txt"]) {
      expect(() => confinePath(root, bad)).toThrow();
    }
  });

  test("confined: a symlink to a file outside the root is refused", () => {
    const { base, root } = fixtureRoot();
    symlinkSync(join(base, "secret.txt"), join(root, "link.txt"));
    expect(() => confinePath(root, "link.txt")).toThrow(/outside/);
  });

  test("confined: a symlinked directory that leaves the root is refused", () => {
    const { base, root } = fixtureRoot();
    symlinkSync(join(base, "elsewhere"), join(root, "dirlink"));
    expect(() => confinePath(root, "dirlink/c.txt")).toThrow(/outside/);
  });

  test("confined: a dangling symlink is refused", () => {
    const { base, root } = fixtureRoot();
    symlinkSync(join(base, "does-not-exist"), join(root, "dangling"));
    expect(() => confinePath(root, "dangling")).toThrow();
  });

  test("confined: a symlink that stays inside the root is allowed", () => {
    const { root } = fixtureRoot();
    symlinkSync(join(root, "a.txt"), join(root, "alias.txt"));
    expect(confinePath(root, "alias.txt")).toBe(join(root, "alias.txt"));
  });
});
