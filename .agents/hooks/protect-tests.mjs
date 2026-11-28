// Pre-tool protection for agents that support command hooks on file edits.
import { canAgentExecuteAction } from "../../scripts/agent-control.mjs";
import { readToolTargets } from "../../scripts/file-protection.mjs";

const projectRoot = process.env.AGENT_PROJECT_DIR ?? process.env.PROJECT_DIR ?? process.cwd();
try {
  const targets = readToolTargets();
  if (!targets.length) throw new Error("Cannot verify the target of this file edit.");
  for (const target of targets) {
    const result = canAgentExecuteAction("write", target, { projectRoot });
    if (!result.allowed) throw new Error(result.reason);
  }
} catch (error) {
  console.error(`Blocked: ${error.message}`);
  process.exitCode = 2;
}
