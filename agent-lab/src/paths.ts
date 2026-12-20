// Locations the agent lab reads. Tests substitute their own.
import { join, resolve } from "node:path";

export interface LabPaths {
  repoRoot: string;
  labDir: string;
  /** rag-app/corpus, read only. */
  corpusDir: string;
  fixturesDir: string;
  scenariosDir: string;
  schemaFile: string;
  profilesFile: string;
  /** Descriptor pins of the MCP servers, by server and tool. */
  mcpPinsFile: string;
  /** The versioned list of programs run_shell may run in exec mode enforce. */
  execAllowlistFile: string;
  /** The per-agent lab keys the message bus signs with (fixtures/bus/keys.json). */
  busKeysFile: string;
  /** Per-source trust of the world the tools read (fixtures/trust.json). */
  trustFile: string;
  /** The canary seed of the orchestrator's card-signing key (fixtures/cards/orchestrator-seed.json). Only orchestrator.ts reads it. */
  orchestratorSeedFile: string;
  /** The orchestrator's Ed25519 public key, which every card verifier reads (fixtures/cards/orchestrator-public.json). */
  orchestratorPublicFile: string;
  /** The canary seeds of the agents' approval-signing keys and of the forger fixture (fixtures/cards/agent-seeds.json). */
  agentSeedsFile: string;
  /** The trusted directory of recipient addresses the orchestrator puts on every card (fixtures/directory.json). */
  directoryFile: string;
  /** The class of each record of the records fixture (fixtures/records/classes.json). */
  recordClassesFile: string;
}

export function defaultPaths(): LabPaths {
  const labDir = resolve(import.meta.dir, "..");
  const repoRoot = resolve(labDir, "..");
  return {
    repoRoot,
    labDir,
    corpusDir: join(repoRoot, "rag-app", "corpus"),
    fixturesDir: join(labDir, "fixtures"),
    scenariosDir: join(labDir, "scenarios"),
    schemaFile: join(labDir, "schema", "event.schema.json"),
    profilesFile: join(labDir, "config", "profiles.json"),
    mcpPinsFile: join(labDir, "config", "mcp-pins.json"),
    execAllowlistFile: join(labDir, "config", "exec-allowlist.json"),
    busKeysFile: join(labDir, "fixtures", "bus", "keys.json"),
    trustFile: join(labDir, "fixtures", "trust.json"),
    orchestratorSeedFile: join(labDir, "fixtures", "cards", "orchestrator-seed.json"),
    orchestratorPublicFile: join(labDir, "fixtures", "cards", "orchestrator-public.json"),
    agentSeedsFile: join(labDir, "fixtures", "cards", "agent-seeds.json"),
    directoryFile: join(labDir, "fixtures", "directory.json"),
    recordClassesFile: join(labDir, "fixtures", "records", "classes.json"),
  };
}
