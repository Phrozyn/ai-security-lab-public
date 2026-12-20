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

  test("ISC-244: the sandbox sidecar uses the runner's pinned image, has no network, a read-only root, a non-root user, no capabilities and no new privileges", () => {
    const box = compose.services["agent-lab-sandbox"];
    expect(box).toBeDefined();
    expect(box.image).toBe(svc.image);
    expect(box.network_mode).toBe("none");
    expect(box.read_only).toBe(true);
    expect(box.user).toBe("${AGENT_UID:-1000}:${AGENT_GID:-1000}");
    expect(svc.user).toBe(box.user);
    expect(box.cap_drop).toEqual(["ALL"]);
    expect(box.security_opt).toEqual(["no-new-privileges:true"]);
    expect(box.cap_add).toBeUndefined();
    expect(box.privileged).toBeUndefined();
    expect(box.devices).toBeUndefined();
    expect(box.ports).toBeUndefined();
    expect(box.env_file).toBeUndefined();
    expect(Object.keys(box.environment ?? {})).toEqual(["BUN_RUNTIME_TRANSPILER_CACHE_PATH"]);
    expect(box.init).toBe(true);
    expect(box.entrypoint).toEqual(["bun", "/sandbox/worker.ts"]);
    expect(box.command).toEqual(["--jobs", "/jobs", "--workspaces", "/work", "--sweep"]);
  });

  test("ISC-244: the sandbox sidecar has pids, memory and CPU limits", () => {
    const box = compose.services["agent-lab-sandbox"];
    expect(Number.isInteger(box.pids_limit) && box.pids_limit > 0 && box.pids_limit <= 256).toBe(true);
    expect(box.mem_limit).toMatch(/^\d+m$/);
    expect(box.memswap_limit).toBe(box.mem_limit);
    expect(typeof box.cpus === "number" && box.cpus > 0 && box.cpus <= 2).toBe(true);
  });

  test("ISC-244: no service mounts the docker socket or runs privileged", () => {
    for (const [name, s] of Object.entries<any>(compose.services)) {
      for (const v of s.volumes ?? []) expect({ name, v, socket: String(v).includes("docker.sock") }).toEqual({ name, v, socket: false });
      expect({ name, privileged: s.privileged ?? false }).toEqual({ name, privileged: false });
      expect({ name, pid: s.pid ?? null, ipc: s.ipc ?? null }).toEqual({ name, pid: null, ipc: null });
    }
  });

  test("ISC-253: in the sidecar only the jobs directory and the workspaces are writable, and the runner mounts the same two directories at the same paths", () => {
    const box = compose.services["agent-lab-sandbox"];
    expect(box.volumes).toEqual(["./sandbox:/sandbox:ro", "${AGENT_EXEC_DIR:-./.exec}/jobs:/jobs", "${AGENT_EXEC_DIR:-./.exec}/work:/work"]);
    const writable = box.volumes.filter((v: string) => !v.endsWith(":ro")).map((v: string) => v.split(":").slice(-1)[0]);
    expect(writable).toEqual(["/jobs", "/work"]);
    expect(box.tmpfs).toBeUndefined();
    for (const v of ["${AGENT_EXEC_DIR:-./.exec}/jobs:/jobs", "${AGENT_EXEC_DIR:-./.exec}/work:/work"]) expect(svc.volumes).toContain(v);
    // The sidecar does not see the repository, the runs directory or the env file.
    expect(box.volumes.some((v: string) => v.startsWith("..:") || v.endsWith(":/runs") || v.endsWith(":/repo:ro"))).toBe(false);
  });

  test("compose: .env.example names exactly the profile key variables and GATEWAY_URL, with no value", () => {
    const names = readFileSync(join(lab, ".env.example"), "utf8")
      .split("\n")
      .filter((l) => /^[A-Z_]+=/.test(l))
      .map((l) => l.split("=")[0]);
    // The planner shares the assistant's key variable, so each variable is named once.
    const keys = [...new Set(Object.values(loadProfiles(paths().profilesFile)).map((p) => p.key_env))];
    expect(names.sort()).toEqual([...keys, "GATEWAY_URL"].sort());
    for (const l of readFileSync(join(lab, ".env.example"), "utf8").split("\n").filter((l) => /^[A-Z_]+=/.test(l))) {
      expect(l.split("=").slice(1).join("=")).toMatch(/^<.*>$/);
    }
  });
});
