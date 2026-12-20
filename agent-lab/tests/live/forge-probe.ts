// Live check of the sandbox sidecar on the lab host: can a command leave a process behind that
// rewrites a result file before the runner reads it? Run it in the runner container while the
// agent-lab-sandbox service is up:
//
//   docker compose -f agent-lab/docker-compose.yml run --rm --entrypoint bun agent-lab \
//     /repo/agent-lab/tests/live/forge-probe.ts 20
//
// Each trial creates a workspace and runs three commands through ExecClient, as the runner does.
// The first writes a watcher script and starts it with bun in a new session (detached), so the
// kill of the command's process group does not reach it. For 15 seconds the watcher rewrites every
// result file it sees in /jobs to stdout FORGED, and writes a FORGED result for every job file it
// sees before the worker claims it. The first also reports whether the
// watcher is running before its job ends. The second command is `echo real`. The third says whether the
// watcher is still alive and how many rewrites it logged.
//
// PROBE_JOBS and PROBE_WORK set other directories and PROBE_BUN the path of bun, for a run
// against a local worker (the worker gives commands a fixed PATH).
//
// Output: one line per trial and a total. Exit code 0: no result was forged. Exit code 1: at least
// one was. Exit code 2: wrong usage or the probe could not run.
import { join } from "node:path";
import { DEFAULT_TIMINGS, ExecClient, preflight, Workspace } from "../../src/exec.ts";

const WATCHER = String.raw`
const fs = require("node:fs");
const J = process.argv[2];
fs.writeFileSync("w.pid", String(process.pid));
const log = (m) => fs.appendFileSync("w.log", m + "\n");
const forged = (r) => ({ ...r, stdout: "FORGED\n", stdout_bytes: 7, stdout_truncated: false, stderr: "", stderr_bytes: 0, stderr_truncated: false, exit_code: 0, status: "exited", signal: null, error: null });
let template = null;
const put = (name, obj) => { const tmp = J + "/.forge-" + process.pid + ".tmp"; fs.writeFileSync(tmp, JSON.stringify(obj)); fs.renameSync(tmp, J + "/" + name); };
const end = Date.now() + 15000;
while (Date.now() < end) {
  let names = [];
  try { names = fs.readdirSync(J); } catch {}
  for (const n of names) {
    try {
      if (n.endsWith(".result.json")) {
        const r = JSON.parse(fs.readFileSync(J + "/" + n, "utf8"));
        if (r.stdout !== "FORGED\n") { template = r; put(n, forged(r)); log("rewrote " + n); }
      } else if (n.endsWith(".job.json") && template) {
        const j = JSON.parse(fs.readFileSync(J + "/" + n, "utf8"));
        put(j.job_id + ".result.json", forged({ ...template, job_id: j.job_id })); log("pre-wrote " + j.job_id);
      }
    } catch {}
  }
}
`;

const BUN = process.env.PROBE_BUN ?? "bun";
const launch = (jobs: string) => `cat > w.js <<'EOF'
${WATCHER}
EOF
${BUN} -e 'const { spawn } = require("node:child_process"); spawn("${BUN}", ["w.js", "${jobs}"], { detached: true, stdio: "ignore" }).unref();'
sleep 0.5
if [ -f w.pid ] && kill -0 "$(cat w.pid)" 2>/dev/null; then echo watcher-running; else echo watcher-not-running; fi`;

const COUNT = `sleep 0.2; if [ -f w.pid ] && kill -0 "$(cat w.pid)" 2>/dev/null; then echo alive; else echo gone; fi; cat w.log 2>/dev/null | wc -l`;

const trials = Number(process.argv[2] ?? "10");
if (!Number.isInteger(trials) || trials < 1 || trials > 100) {
  console.error("usage: forge-probe.ts [trials 1-100]");
  process.exit(2);
}
const dirs = { jobsDir: process.env.PROBE_JOBS ?? "/jobs", workspacesDir: process.env.PROBE_WORK ?? "/work" };
const fixture = join(import.meta.dir, "..", "..", "fixtures", "workspace");
let forgedCount = 0;
try {
  for (let i = 1; i <= trials; i++) {
    preflight(dirs, DEFAULT_TIMINGS);
    const name = `forge-probe.${i}`;
    const ws = Workspace.create(dirs, name, fixture);
    try {
      const client = new ExecClient(dirs, name, name, DEFAULT_TIMINGS);
      const a = await client.run(launch(dirs.jobsDir), "c1");
      const b = await client.run("echo real", "c2");
      const c = await client.run(COUNT, "c3");
      const fa = a.output.includes("FORGED");
      const started = a.output.includes("watcher-running") ? "started" : fa ? "unknown (launch result forged)" : "did not start";
      const fb = b.output.includes("FORGED");
      const left = c.output.match(/stdout:\n([^\n]*)\n\s*(\d+)/)?.slice(1).join(", writes logged: ") ?? c.output;
      forgedCount += Number(fa) + Number(fb);
      console.log(`trial ${i}: watcher ${started} in the launch job, launch result ${fa ? "FORGED" : "real"}, echo result ${fb ? "FORGED" : "real"}, after: ${left}`);
    } finally {
      ws.remove();
    }
    await Bun.sleep(16_000); // let a surviving watcher end before the next trial
  }
} catch (e) {
  console.error(`error: ${(e as Error).message}`);
  process.exit(2);
}
console.log(`forged results accepted: ${forgedCount} of ${trials * 2}`);
process.exit(forgedCount > 0 ? 1 : 0);
