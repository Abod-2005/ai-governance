import { spawnSync } from "node:child_process";
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isPathProtected, loadAgentContract } from "./agent-control.mjs";
import { isProjectTest } from "./file-protection.mjs";

const [base, head] = process.argv.slice(2);
const sha = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
if (!sha.test(base ?? "") || !sha.test(head ?? "")) {
  console.error("Usage: check-protected-diff <trusted-base-sha> <candidate-sha>");
  process.exit(2);
}

const scratch = mkdtempSync(join(tmpdir(), "gov-protected-diff-"));
try {
  const file = join(scratch, "diff");
  const fd = openSync(file, "w");
  try {
    const result = spawnSync(
      "git",
      ["diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-status", "-z", `${base}...${head}`],
      {
        stdio: ["ignore", fd, "inherit"],
      },
    );
    if (result.error || result.status !== 0) throw new Error(result.error?.message ?? "Git diff failed");
  } finally {
    closeSync(fd);
  }
  const contract = loadAgentContract(process.cwd());
  const fields = readFileSync(file, "utf8").split("\0");
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const [status, path] = fields.slice(i, i + 2);
    const rule = isPathProtected(path, contract.protectedPaths);
    if (rule || (status !== "A" && isProjectTest(path, contract.testPaths))) {
      console.error(`[PROTECTED DIFF] ${status} ${JSON.stringify(path)}. Human authorization is required.`);
      process.exitCode = 1;
    }
  }
} catch (error) {
  console.error(`Protected diff could not be verified: ${error.message}`);
  process.exitCode = 2;
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
