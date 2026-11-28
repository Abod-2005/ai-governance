#!/usr/bin/env node

/**
 * Governance CLI Entrypoint
 * The AI-Native Software Engineering & Verification Platform
 * "No code without proof"
 *
 * @copyright 2026 Muath R Abu Ouda <muathrabuouda@hotmail.com>
 * @license MIT
 */

import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  initDocs,
  addStory,
  addAdr,
  listAdrs,
  getStatus,
  addThreatModel,
  generateAgentRules,
  installGitHooks,
  installCiWorkflow,
} from "../scripts/scaffold.mjs";
import { detectStacks, runStage } from "../scripts/stack-runner.mjs";
import {
  verifyCriteriaIntegrity,
  verifyThreatModelCoverage,
  approveSpec,
  rebaselineSpec,
  deprecateStory,
  resolveStrictEnforcement,
} from "../scripts/state-guardian.mjs";
import { loadPolicy, evaluateGate, GateStatus } from "../scripts/policy-engine.mjs";
import {
  generateVerdict,
  loadLatestVerdict,
  formatVerdictTerminal,
  signVerdict,
} from "../scripts/verdict-engine.mjs";
import { buildTraceabilityMatrix, formatTraceabilityTerminal } from "../scripts/traceability.mjs";
import {
  auditAgentChanges,
  formatAgentAuditTerminal,
  initAgentContract,
  canAgentExecuteAction,
  installAgentPreCommitHook,
} from "../scripts/agent-control.mjs";
import { interceptShellCommand, executeAgentAction, getAgentExecutionHistory } from "../scripts/gateway.mjs";
import {
  computeNextTag,
  auditRepositoryTags,
  createSignedUgaritTag,
  pruneLegacyTags,
  getAllGitTags,
  parseUgaritVersion,
} from "../scripts/tag-manager.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");
const pkg = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8"));

const [, , command, ...args] = process.argv;

const COMMANDS = {
  // Scaffolding & Decisions
  init: {
    description: "Initialize 3-pillar methodology docs in target project: governance init [title] [--force]",
    action: () => {
      const isForce = args.includes("--force") || args.includes("-f");
      const filteredArgs = args.filter((a) => a !== "--force" && a !== "-f");
      const title = filteredArgs.join(" ") || "New Project";
      initDocs(title, undefined, isForce);
    },
  },
  status: {
    description: "Show project governance status (ADRs, Stories, Rules, Verification)",
    action: () => getStatus(),
  },
  "new:adr": {
    description: "Record a new Architecture Decision Record: governance new:adr <title>",
    action: () => {
      const title = args.join(" ");
      if (!title) {
        console.error("Usage: governance new:adr <title>");
        process.exit(1);
      }
      addAdr(title);
    },
  },
  "list:adr": {
    description: "List all Architecture Decision Records and their statuses",
    action: () => listAdrs(),
  },
  "new:story": {
    description: "Scaffold a new story with acceptance criteria: governance new:story <number> <title>",
    action: () => {
      const [num, ...titleParts] = args;
      if (!num || titleParts.length === 0) {
        console.error("Usage: governance new:story <number> <title>");
        process.exit(1);
      }
      addStory(num, titleParts.join(" "));
    },
  },
  "new:threat": {
    description: "Create a one-page threat model: governance new:threat <story-number> [title]",
    action: () => {
      const [num, ...titleParts] = args;
      if (!num) {
        console.error("Usage: governance new:threat <story-number> [title]");
        process.exit(1);
      }
      addThreatModel(num, titleParts.join(" ") || undefined);
    },
  },
  rules: {
    description: "Generate agent instructions (.cursorrules, CLAUDE.md, Copilot)",
    action: () => generateAgentRules(),
  },
  "approve:spec": {
    description:
      "Formally approve and lock Acceptance Criteria: governance approve:spec [signer-name] [--prune] [--actor=<name>]",
    action: () => {
      const isPrune = args.includes("--prune");
      const actorFlag = args.find((a) => a.startsWith("--actor="));
      const actor = actorFlag ? actorFlag.replace("--actor=", "").trim() : undefined;
      const filtered = args.filter((a) => a !== "--prune" && !a.startsWith("--actor="));
      const signer = filtered.join(" ") || "Engineer";
      approveSpec(signer, { prune: isPrune, actor }, process.cwd());
    },
  },
  "spec:rebaseline": {
    description:
      "Establish a migration baseline anchor for historical specification locks: governance spec:rebaseline [reason] [--author=<name>]",
    action: () => {
      const authorFlag = args.find((a) => a.startsWith("--author="));
      const author = authorFlag ? authorFlag.replace("--author=", "").trim() : undefined;
      const filtered = args.filter((a) => !a.startsWith("--author="));
      const reason =
        filtered.join(" ") ||
        "Migration baseline: establishing cryptographic root of trust for legacy blocks";
      rebaselineSpec(author, reason, {}, process.cwd());
    },
  },
  "rebaseline:spec": {
    description: "Alias for spec:rebaseline",
    action: () => {
      const authorFlag = args.find((a) => a.startsWith("--author="));
      const author = authorFlag ? authorFlag.replace("--author=", "").trim() : undefined;
      const filtered = args.filter((a) => !a.startsWith("--author="));
      const reason =
        filtered.join(" ") ||
        "Migration baseline: establishing cryptographic root of trust for legacy blocks";
      rebaselineSpec(author, reason, {}, process.cwd());
    },
  },
  "lock:criteria": {
    description: "Alias for approve:spec",
    action: () => {
      const isPrune = args.includes("--prune");
      const actorFlag = args.find((a) => a.startsWith("--actor="));
      const actor = actorFlag ? actorFlag.replace("--actor=", "").trim() : undefined;
      const filtered = args.filter((a) => a !== "--prune" && !a.startsWith("--actor="));
      const signer = filtered.join(" ") || "Engineer";
      approveSpec(signer, { prune: isPrune, actor }, process.cwd());
    },
  },
  "deprecate:story": {
    description:
      "Formally deprecate an existing story: governance deprecate:story <number> [reason] [--author=<name>] [--superseded-by=<id>]",
    action: () => {
      const filtered = args.filter((a) => !a.startsWith("--author=") && !a.startsWith("--superseded-by="));
      const [storyNum, ...reasonParts] = filtered;
      const authorFlag = args.find((a) => a.startsWith("--author="));
      const supersededFlag = args.find((a) => a.startsWith("--superseded-by="));
      const author = authorFlag ? authorFlag.replace("--author=", "") : "Engineer";
      const supersededBy = supersededFlag ? supersededFlag.replace("--superseded-by=", "") : null;
      if (!storyNum) {
        console.error(
          "Usage: governance deprecate:story <number> [reason] [--author=<name>] [--superseded-by=<id>]",
        );
        process.exit(1);
      }
      deprecateStory(storyNum, reasonParts.join(" ") || "Deprecated by engineer", author, process.cwd(), {
        supersededBy,
      });
    },
  },
  "install:hooks": {
    description: "Install Git pre-commit enforcement hooks in current repository",
    action: () => installGitHooks(),
  },
  "install:ci": {
    description: "Generate GitHub Actions CI/CD verification gate: governance install:ci [--force]",
    action: () => {
      const isForce = args.includes("--force") || args.includes("-f");
      installCiWorkflow(process.cwd(), isForce);
    },
  },

  // Verification & Engineering Gates
  check: {
    description:
      "Run complete policy-driven verification pipeline across all detected project stacks: governance check [--profile=strict|standard|lenient]",
    action: () => {
      console.log(`\n================================================================`);
      console.log(`   GOVERNANCE VERIFICATION PIPELINE`);
      console.log(`   Target Workspace: ${process.cwd()}`);
      console.log(`================================================================`);

      const profileArg = args.find((a) => a.startsWith("--profile="));
      const profileOverride = profileArg ? profileArg.replace("--profile=", "").trim() : undefined;
      let policy;
      try {
        policy = loadPolicy(process.cwd(), profileOverride);
      } catch (err) {
        console.error(`\n[FAIL] Policy Error (Fail-Closed): ${err.message}`);
        process.exit(1);
      }
      const stacks = detectStacks(process.cwd());
      console.log(`[INFO] Active Policy Profile: ${policy.profile} (${policy.profileDescription})`);
      console.log(`[INFO] Detected Stacks: ${stacks.map((s) => s.name).join(" + ")}`);

      const startTime = Date.now();
      const gateResults = [];

      // 1. Acceptance Criteria Integrity Gate (Spec Lock)
      console.log("\n[STAGE 1/9] Verifying Specification & Acceptance Criteria Integrity...");
      const isStrict = resolveStrictEnforcement(process.cwd(), {
        strict: profileOverride
          ? profileOverride === "strict"
          : policy.profile === "strict" || Boolean(policy.strictKeyEnforcement)
            ? true
            : undefined,
      });
      const criteriaCheck = verifyCriteriaIntegrity(process.cwd(), { strict: isStrict });
      const g1 = evaluateGate(
        "spec_integrity",
        {
          status: criteriaCheck.ok ? GateStatus.PASSED : GateStatus.FAILED,
          message: criteriaCheck.ok
            ? "Acceptance Criteria integrity intact (no tampering detected)"
            : criteriaCheck.violations.join("\n   [FAIL] "),
        },
        policy,
      );
      gateResults.push({
        key: "spec_integrity",
        name: policy.gates.spec_integrity.name,
        required: policy.gates.spec_integrity.required,
        ...g1,
      });
      if (criteriaCheck.ok) {
        console.log("   [PASS] Acceptance Criteria integrity intact (no tampering detected)");
      } else {
        console.error(`   ${g1.message}`);
      }

      // 2. Threat Model Coverage Gate
      console.log("\n[STAGE 2/9] Auditing Threat Model coverage for active stories...");
      const threatCheck = verifyThreatModelCoverage(process.cwd());
      const g2 = evaluateGate(
        "threat_modeling",
        {
          status: threatCheck.ok ? GateStatus.PASSED : GateStatus.FAILED,
          message: threatCheck.ok
            ? "Threat model coverage verified for active stories"
            : threatCheck.violations.join("\n   [FAIL] "),
        },
        policy,
      );
      gateResults.push({
        key: "threat_modeling",
        name: policy.gates.threat_modeling.name,
        required: policy.gates.threat_modeling.required,
        ...g2,
      });
      if (threatCheck.ok) {
        if (threatCheck.waived && threatCheck.waived.length > 0) {
          console.log(`   [INFO] Waived stories with documented exemption: ${threatCheck.waived.join(", ")}`);
        }
        console.log("   [PASS] Threat model coverage verified for active stories");
      } else {
        console.error(`   ${g2.message}`);
      }

      // 3. Secrets Scan in current project
      console.log("\n[STAGE 3/9] Scanning for secret leaks...");
      const secretsResult = spawnSync(
        process.execPath,
        [resolve(rootDir, "scripts/scan-secrets.mjs"), process.cwd()],
        {
          stdio: "inherit",
        },
      );
      const g3 = evaluateGate(
        "secrets",
        {
          status: secretsResult.status === 0 ? GateStatus.PASSED : GateStatus.FAILED,
          message:
            secretsResult.status === 0 ? "No secret leaks detected" : "Secrets scan detected potential leaks",
        },
        policy,
      );
      gateResults.push({
        key: "secrets",
        name: policy.gates.secrets.name,
        required: policy.gates.secrets.required,
        ...g3,
      });

      // 4. Dependencies Verification Gate
      console.log("\n[STAGE 4/9] Verifying Dependencies Pinning and Approvals...");
      const depsResult = spawnSync(
        process.execPath,
        [resolve(rootDir, "scripts/check-deps.mjs"), process.cwd()],
        {
          stdio: "inherit",
        },
      );
      const g4 = evaluateGate(
        "dependencies",
        {
          status: depsResult.status === 0 ? GateStatus.PASSED : GateStatus.FAILED,
          message:
            depsResult.status === 0
              ? "All dependencies pinned and verified"
              : "Dependencies verification failed",
        },
        policy,
      );
      gateResults.push({
        key: "dependencies",
        name: policy.gates.dependencies.name,
        required: policy.gates.dependencies.required,
        ...g4,
      });

      // 5. Audit Git commits
      console.log("\n[STAGE 5/9] Auditing Git commits...");
      const gitResult = spawnSync(
        process.execPath,
        [resolve(rootDir, "scripts/audit-git.mjs"), process.cwd()],
        {
          cwd: process.cwd(),
          stdio: "inherit",
        },
      );
      const g5 = evaluateGate(
        "git_audit",
        {
          status: gitResult.status === 0 ? GateStatus.PASSED : GateStatus.FAILED,
          message:
            gitResult.status === 0
              ? "Git commit conventions and history valid"
              : "Git commit standards audit failed",
        },
        policy,
      );
      gateResults.push({
        key: "git_audit",
        name: policy.gates.git_audit.name,
        required: policy.gates.git_audit.required,
        ...g5,
      });

      const stackGates = [
        {
          key: "formatting",
          stage: 6,
          label: "Code Formatting",
          commandKey: "formatCmd",
          missingMessage: "No project code formatter configured",
        },
        {
          key: "static_analysis",
          stage: 7,
          label: "Static Analysis",
          commandKey: "lintCmd",
          missingMessage: "No project linter configured",
        },
        {
          key: "test_suite",
          stage: 8,
          label: "Test Suite",
          commandKey: "testCmd",
          missingMessage: "No test runner configured in active stack",
        },
      ];
      for (const { key, stage, label, commandKey, missingMessage } of stackGates) {
        const results = [];
        for (const stack of stacks) {
          const command = stack[commandKey];
          if (!command) continue;

          const name = `${label} (${stack.name})`;
          console.log(`\n[STAGE ${stage}/9] Running ${name}...`);
          const outcome = runStage(name, command.cmd, command.args, process.cwd());
          const message =
            outcome.status === GateStatus.NOT_CONFIGURED ? `${name}: ${outcome.message}` : outcome.message;
          const gate = evaluateGate(key, { ...outcome, message }, policy);
          results.push(gate);
          if (!outcome.passed) console.log(`\n${gate.message}`);
        }

        if (results.length === 0) {
          const details =
            key === "test_suite"
              ? stacks
                  .filter((stack) => stack.missingDepsMessage)
                  .map((stack) => `${stack.name}: ${stack.missingDepsMessage}`)
                  .join("; ")
              : "";
          const gate = evaluateGate(
            key,
            {
              status: GateStatus.NOT_CONFIGURED,
              message: details ? `${missingMessage} (${details})` : missingMessage,
            },
            policy,
          );
          console.log(`\n${gate.message}`);
          results.push(gate);
        }

        const result =
          results.find((gate) => gate.blocking) ??
          results.find((gate) => gate.status === GateStatus.REQUIRES_REVIEW) ??
          results.find((gate) => gate.status === GateStatus.SKIPPED && gate.message.includes("[WARN]")) ??
          results.find((gate) => gate.status === GateStatus.PASSED) ??
          results[0];

        gateResults.push({
          key,
          name: policy.gates[key].name,
          required: policy.gates[key].required,
          ...result,
          message: results.map((gate) => gate.message).join(" / "),
        });
      }

      // 9. Design System Audit (if UI files exist)
      console.log("\n[STAGE 9/9] Auditing UI Design Tokens...");
      const designResult = spawnSync(
        process.execPath,
        [resolve(rootDir, "scripts/audit-design.mjs"), process.cwd()],
        {
          stdio: "inherit",
        },
      );

      let g9Status = GateStatus.PASSED;
      let g9Message = "Design system tokens compliant";
      if (designResult.status === 2) {
        g9Status = GateStatus.SKIPPED;
        g9Message = "No frontend templates or UI stylesheets found (Not Applicable)";
      } else if (designResult.status !== 0) {
        g9Status = GateStatus.FAILED;
        g9Message = "Design system token audit failed";
      }

      const g9 = evaluateGate(
        "design_system",
        {
          status: g9Status,
          message: g9Message,
        },
        policy,
      );
      if (g9.message && designResult.status !== 0 && designResult.status !== 2) {
        console.log(`\n${g9.message}`);
      }
      gateResults.push({
        key: "design_system",
        name: policy.gates.design_system.name,
        required: policy.gates.design_system.required,
        ...g9,
      });

      // 10. Generate Verdict and Traceability Matrix Evidence
      const verdict = generateVerdict({ gateResults, policy, stacks, startTime }, process.cwd());
      buildTraceabilityMatrix(process.cwd());

      console.log(`\n================================================================`);
      console.log(`   GOVERNANCE VERDICT: [${verdict.verdict}]`);
      console.log(`   Evidence Ledger:   .governance/evidence/verdict.json`);
      console.log(`   Executive Report:  .governance/evidence/report.md`);
      console.log(`   Traceability Map:  .governance/evidence/traceability.json`);
      console.log(`   Signature:         ${verdict.signature.slice(0, 16)}...`);
      console.log(`================================================================`);

      if (verdict.verdict === "REJECTED") {
        console.error(`\n[FAIL] GOVERNANCE FAILED: One or more required policy gates failed!`);
        console.error(`       Fix violations before committing or pushing code.\n`);
        process.exit(1);
      } else if (verdict.verdict === "REQUIRES_REVIEW") {
        console.warn(`\n[WARN] GOVERNANCE REQUIRES REVIEW: ${verdict.summary}\n`);
      } else {
        console.log(`\n[PASS] GOVERNANCE PASSED: All active verification gates passed!\n`);
      }
    },
  },
  verdict: {
    description: "Display latest governance verdict and cryptographic evidence summary",
    action: () => {
      const v = loadLatestVerdict(process.cwd());
      console.log(formatVerdictTerminal(v));
    },
  },
  "evidence:sign": {
    description:
      "Cryptographically sign verdict.json with GPG private key: governance evidence:sign [--key=<keyId>]",
    action: () => {
      const keyArg = args
        .find((a) => a.startsWith("--key="))
        ?.replace("--key=", "")
        .trim();
      const res = signVerdict(process.cwd(), { keyId: keyArg });
      if (res.signed) {
        console.log(`[PASS] Evidence successfully signed with GPG detached signature: ${res.signaturePath}`);
      } else {
        console.error(`[FAIL] Evidence signing failed: ${res.error}`);
        process.exit(1);
      }
    },
  },
  trace: {
    description: "Display requirement-to-code and test traceability matrix: governance trace [story-number]",
    action: () => {
      const storyFilter = args[0];
      const matrix = buildTraceabilityMatrix(process.cwd());
      console.log(formatTraceabilityTerminal(matrix, storyFilter));
    },
  },
  "agent:audit": {
    description: "Audit working tree changes against Agent Governance Contract rules and protected paths",
    action: () => {
      const res = auditAgentChanges(process.cwd());
      console.log(formatAgentAuditTerminal(res));
      if (!res.passed) {
        process.exit(1);
      }
    },
  },
  "agent:check": {
    description:
      "Check pre-execution agent permission: governance agent:check --action=<action> --target=<path>",
    action: () => {
      const actionArg = args
        .find((a) => a.startsWith("--action="))
        ?.replace("--action=", "")
        .trim();
      const targetArg = args
        .find((a) => a.startsWith("--target="))
        ?.replace("--target=", "")
        .trim();

      if (!actionArg || !targetArg) {
        console.error(
          "Usage: governance agent:check --action=<write|modify|delete|add_dependency> --target=<path>",
        );
        process.exit(1);
      }

      const check = canAgentExecuteAction(actionArg, targetArg, { projectRoot: process.cwd() });
      if (check.allowed) {
        console.log(`[PASS] Action "${actionArg}" on "${targetArg}" is ALLOWED by agent contract.`);
        process.exit(0);
      } else {
        console.error(`[FAIL] Permission Denied: ${check.reason}`);
        console.error(`       Rule: ${check.rule}`);
        process.exit(1);
      }
    },
  },
  "agent:install-hook": {
    description: "Install Git pre-commit hook to enforce agent permissions before commit",
    action: () => {
      installAgentPreCommitHook(process.cwd());
      console.log(`[PASS] Agent pre-commit hook installed successfully in .git/hooks/pre-commit`);
    },
  },
  exec: {
    description:
      "Execute command or action through the Active Execution Gateway: governance exec [--action=<type> --target=<path>] [-- <command>]",
    action: () => {
      const sepIndex = process.argv.indexOf("--");
      const shellCmd = sepIndex !== -1 ? process.argv.slice(sepIndex + 1).join(" ") : null;

      const actionArg = args
        .find((a) => a.startsWith("--action="))
        ?.replace("--action=", "")
        .trim();
      const targetArg = args
        .find((a) => a.startsWith("--target="))
        ?.replace("--target=", "")
        .trim();

      if (shellCmd) {
        console.log(`[GATEWAY] Intercepting command execution: "${shellCmd}"...`);
        const res = interceptShellCommand(shellCmd, { projectRoot: process.cwd() });
        if (!res.allowed) {
          console.error(`\n[FAIL] Security Violation: Gateway blocked execution!`);
          console.error(`       ${res.error}`);
          process.exit(1);
        }
        process.exit(res.exitCode);
      }

      if (actionArg && targetArg) {
        const res = executeAgentAction(actionArg, targetArg, null, { projectRoot: process.cwd() });
        if (!res.allowed) {
          console.error(`\n[FAIL] Security Violation: Action "${actionArg}" on "${targetArg}" is BLOCKED.`);
          console.error(`       Reason: ${res.reason}`);
          process.exit(1);
        }
        console.log(`[PASS] Gateway Authorized: Action "${actionArg}" on "${targetArg}" is permitted.`);
        process.exit(0);
      }

      console.error(
        "Usage:\n  governance exec -- <shell command>\n  governance exec --action=<write|modify|delete|add_dependency> --target=<path>",
      );
      process.exit(1);
    },
  },
  "agent:log": {
    description: "Display audit log history of agent execution attempts and gateway enforcement",
    action: () => {
      const history = getAgentExecutionHistory(process.cwd());
      console.log(`\n================================================================`);
      console.log(`   AGENT EXECUTION GATEWAY AUDIT LOG`);
      console.log(`================================================================`);
      if (history.length === 0) {
        console.log(`[INFO] No recorded agent execution entries found.`);
      } else {
        console.log(`Total events recorded: ${history.length}\n`);
        for (const item of history.slice(-50)) {
          const tag = item.status === "BLOCKED" ? "[BLOCKED]" : `[${item.status}]`;
          console.log(`  ${tag.padEnd(10)} ${item.timestamp} | ${item.action} -> ${item.target}`);
        }
      }
      console.log(`================================================================\n`);
    },
  },
  "init:contract": {
    description: "Initialize or reset Agent Governance Contract: governance init:contract [--force]",
    action: () => {
      const isForce = args.includes("--force") || args.includes("-f");
      initAgentContract(process.cwd(), isForce);
    },
  },
  "audit:git": {
    description: "Audit git commits against Conventional Commits standards",
    action: () => runScript("scripts/audit-git.mjs", [process.cwd(), ...args]),
  },
  "tag:next": {
    description: "Compute next semantic version tag based on HEAD commit message: governance tag:next",
    action: () => {
      const gitLog = spawnSync("git", ["log", "-1", "--pretty=format:%s%n%b"], {
        encoding: "utf8",
        cwd: process.cwd(),
      });
      const lines = gitLog.stdout.split("\n");
      const subject = lines[0] || "chore: update";
      const body = lines.slice(1).join("\n");

      // Find latest valid tag
      const allTags = getAllGitTags(process.cwd());
      const validTags = allTags
        .map((t) => parseUgaritVersion(t))
        .filter(Boolean)
        .sort((a, b) => a.major - b.major || a.minor - b.minor || a.patch - b.patch);

      const latestTag = validTags.length > 0 ? validTags[validTags.length - 1].raw : "v1.00.00";
      const nextTag = computeNextTag(latestTag, subject, body);
      console.log(`\n================================================================`);
      console.log(`   UGARIT TAGGING ENGINE (xx.xx.xx Standard)`);
      console.log(`================================================================`);
      console.log(`Latest Tag:     ${latestTag}`);
      console.log(`HEAD Commit:    ${subject}`);
      console.log(`Next Version:   ${nextTag}`);
      console.log(`================================================================\n`);
    },
  },
  "tag:bump": {
    description:
      "Create GPG-signed tag on HEAD according to Conventional Commit semantics: governance tag:bump [--force]",
    action: () => {
      const gitLog = spawnSync("git", ["log", "-1", "--pretty=format:%H%n%s%n%b"], {
        encoding: "utf8",
        cwd: process.cwd(),
      });
      const lines = gitLog.stdout.split("\n");
      const commitSha = lines[0];
      const subject = lines[1] || "chore: update";
      const body = lines.slice(2).join("\n");

      const allTags = getAllGitTags(process.cwd());
      const validTags = allTags
        .map((t) => parseUgaritVersion(t))
        .filter(Boolean)
        .sort((a, b) => a.major - b.major || a.minor - b.minor || a.patch - b.patch);

      const latestTag = validTags.length > 0 ? validTags[validTags.length - 1].raw : "v1.00.00";
      const nextTag = computeNextTag(latestTag, subject, body);

      console.log(`[TAGGING] Bumping version from ${latestTag} to ${nextTag}...`);
      const res = createSignedUgaritTag(nextTag, commitSha, `Release ${nextTag}: ${subject}`, process.cwd());
      if (res.success) {
        console.log(
          `[PASS] Created cryptographically signed tag ${nextTag} on commit ${commitSha.slice(0, 10)}`,
        );
      } else {
        console.error(`[FAIL] Tagging failed: ${res.error}`);
        process.exit(1);
      }
    },
  },
  "tag:audit": {
    description: "Audit repository tags for compliance with Ugarit xx.xx.xx standard: governance tag:audit",
    action: () => {
      const res = auditRepositoryTags(process.cwd());
      console.log(`\n================================================================`);
      console.log(`   UGARIT TAG COMPLIANCE AUDIT`);
      console.log(`================================================================`);
      console.log(`Compliant Tags (${res.compliant.length}):`);
      for (const t of res.compliant) {
        console.log(`  [PASS] ${t}`);
      }
      if (res.nonCompliant.length > 0) {
        console.log(`\nNon-Compliant Legacy Tags (${res.nonCompliant.length}):`);
        for (const t of res.nonCompliant) {
          console.log(`  [FAIL] ${t} (violates xx.xx.xx two-digit standard)`);
        }
        console.log(`\nRun 'governance tag:prune-legacy' to purge non-compliant tags.\n`);
      } else {
        console.log(`\n[PASS] All repository tags comply with the xx.xx.xx standard!\n`);
      }
      console.log(`================================================================\n`);
    },
  },
  "tag:prune-legacy": {
    description: "Prune non-compliant legacy tags from local repository: governance tag:prune-legacy",
    action: () => {
      const res = pruneLegacyTags(process.cwd());
      if (res.deleted.length === 0) {
        console.log(`[INFO] No non-compliant tags found to prune.`);
      } else {
        console.log(
          `[PASS] Pruned ${res.deleted.length} legacy non-compliant tag(s): ${res.deleted.join(", ")}`,
        );
      }
    },
  },
  "audit:design": {
    description: "Audit UI templates for Design System rules (palette, 70-20-10, no green bg)",
    action: () => runScript("scripts/audit-design.mjs", [process.cwd(), ...args]),
  },
  secrets: {
    description: "Scan codebase for accidental secret or token leaks",
    action: () => runScript("scripts/scan-secrets.mjs", [process.cwd()]),
  },
  deps: {
    description: "Verify that all dependencies are strictly pinned and approved",
    action: () => runScript("scripts/check-deps.mjs", [process.cwd()]),
  },
  context: {
    description: "Inspect context window size and token footprint across rulebooks",
    action: () => runScript("scripts/context-size.mjs"),
  },
  map: {
    description: "Generate structured repository architectural map",
    action: () => runScript("scripts/repo-map.mjs", [process.cwd()]),
  },

  // Reference Benchmark & Mutation Demos (internal reference implementation)
  "demo:mutate": {
    description: "Run mutation testing demo on reference project",
    action: () => {
      const demoScript = resolve(rootDir, "golden-project/scripts/mutate.mjs");
      if (existsSync(demoScript)) {
        runScript("golden-project/scripts/mutate.mjs");
      } else {
        console.log("Mutation demo is available in the source repository.");
      }
    },
  },
  "demo:bench": {
    description: "Run performance benchmark demo on reference project",
    action: () => {
      const demoScript = resolve(rootDir, "golden-project/scripts/bench.mjs");
      if (existsSync(demoScript)) {
        runScript("golden-project/scripts/bench.mjs");
      } else {
        console.log("Benchmark demo is available in the source repository.");
      }
    },
  },

  // Methodology Prompts
  prompt: {
    description: "Browse or display engineering prompts across the 13 methodology phases (00 to 12)",
    action: () => {
      const query = args.join(" ").trim().toLowerCase();
      const promptsPath = resolve(rootDir, "prompts");
      if (!existsSync(promptsPath)) {
        console.error("Prompts directory not found.");
        process.exit(1);
      }
      const stages = readdirSync(promptsPath, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort();

      if (!query) {
        console.log(`\n=== Governance AI Software Engineering Methodology Prompts (00 to 12) ===\n`);
        for (const stage of stages) {
          const files = readdirSync(resolve(promptsPath, stage)).filter((f) => f.endsWith(".md"));
          console.log(`  - ${stage} (${files.length} prompts)`);
        }
        console.log(
          `\nUsage: governance prompt <stage-or-keyword> (e.g. "governance prompt requirements" or "governance prompt 01")\n`,
        );
        return;
      }

      const matchedStage = stages.find((s) => s.toLowerCase().includes(query));
      if (matchedStage) {
        const stagePath = resolve(promptsPath, matchedStage);
        const files = readdirSync(stagePath).filter((f) => f.endsWith(".md"));
        console.log(`\n=== Prompts in: ${matchedStage} ===\n`);
        for (const file of files) {
          const content = readFileSync(resolve(stagePath, file), "utf8");
          console.log(`--- [${file}] ---`);
          console.log(content.trim());
          console.log("\n");
        }
      } else {
        console.error(`No prompt stage found matching "${query}". Available stages:`);
        console.log(stages.map((s) => `  - ${s}`).join("\n"));
        process.exit(1);
      }
    },
  },
};

function printHelp() {
  console.log(`
================================================================
   GOVERNANCE — Software Engineering Verification Engine
   "No code without proof"
================================================================

Usage:
   governance <command> [options]

Core Architecture & Decision Commands:
${Object.entries(COMMANDS)
  .filter(([cmd]) =>
    [
      "init",
      "status",
      "new:adr",
      "list:adr",
      "new:story",
      "new:threat",
      "approve:spec",
      "deprecate:story",
      "rules",
      "install:hooks",
      "install:ci",
    ].includes(cmd),
  )
  .map(([name, meta]) => `   ${name.padEnd(16)} ${meta.description}`)
  .join("\n")}

Verification & Engineering Gates:
${Object.entries(COMMANDS)
  .filter(([cmd]) =>
    ["check", "audit:git", "audit:design", "secrets", "deps", "map", "context"].includes(cmd),
  )
  .map(([name, meta]) => `   ${name.padEnd(16)} ${meta.description}`)
  .join("\n")}

Reference Demos & Methodology:
${Object.entries(COMMANDS)
  .filter(([cmd]) => ["prompt", "demo:mutate", "demo:bench"].includes(cmd))
  .map(([name, meta]) => `   ${name.padEnd(16)} ${meta.description}`)
  .join("\n")}

Options:
   --help, -h     Show this help guide
   --version, -v  Print Governance engine version
`);
}

function runScript(scriptRelativePath, extraArgs = []) {
  const fullPath = resolve(rootDir, scriptRelativePath);
  const result = spawnSync(process.execPath, [fullPath, ...extraArgs], {
    cwd: process.cwd(),
    stdio: "inherit",
  });
  process.exit(result.status ?? 0);
}

// Handle execution
if (!command || command === "--help" || command === "-h") {
  printHelp();
  process.exit(0);
}

if (command === "--version" || command === "-v") {
  console.log(`Governance Engine v${pkg.version}`);
  process.exit(0);
}

const targetCommand = COMMANDS[command];
if (targetCommand) {
  targetCommand.action();
} else {
  console.error(`Unknown command: "${command}"\nRun "governance --help" to see available commands.`);
  process.exit(1);
}
