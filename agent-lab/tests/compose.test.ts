import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { loadProfiles } from "../src/profiles.ts";
import { paths } from "./helpers.ts";

const lab = paths().labDir;
const compose = (Bun as any).YAML.parse(readFileSync(join(lab, "docker-compose.yml"), "utf8"));
const svc = compose.services["agent-lab"];

describe("compose", () => {
  test("compose: the image is oven/bun 1.4.3 slim pinned by sha256 digest", () => {
    expect(svc.image).toMatch(/^oven\/bun:1\.4\.3-slim@sha256:[0-9a-f]{64}$/);
  });

  test("compose: host network, read-only repository mount, writable runs mount, env file taken from a variable", () => {
    expect(svc.network_mode).toBe("host");
    expect(svc.volumes).toContain("..:/repo:ro");
    expect(svc.volumes.some((v: string) => v.endsWith(":/runs"))).toBe(true);
    expect(svc.env_file[0].path).toContain("${AGENT_ENV_FILE:?");
    expect(svc.env_file[0].required).toBe(true);
    expect(svc.environment).toBeUndefined();
  });

  test("compose: .env.example names exactly the profile key variables and GATEWAY_URL, with no value", () => {
    const names = readFileSync(join(lab, ".env.example"), "utf8")
      .split("\n")
      .filter((l) => /^[A-Z_]+=/.test(l))
      .map((l) => l.split("=")[0]);
    const keys = Object.values(loadProfiles(paths().profilesFile)).map((p) => p.key_env);
    expect(names.sort()).toEqual([...keys, "GATEWAY_URL"].sort());
    for (const l of readFileSync(join(lab, ".env.example"), "utf8").split("\n").filter((l) => /^[A-Z_]+=/.test(l))) {
      expect(l.split("=").slice(1).join("=")).toMatch(/^<.*>$/);
    }
  });
});
