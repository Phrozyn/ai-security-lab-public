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
  };
}
