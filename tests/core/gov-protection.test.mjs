import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { closeSync, openSync } from "node:fs";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { canAgentExecuteAction } from "../../scripts/agent-control.mjs";

test("agent hook and gateway protect existing tests and protected files across stacks", () => {
  const root = mkdtempSync(join(tmpdir(), "gov-protection-"));
  const hook = fileURLToPath(new URL("../../.agents/hooks/protect-tests.mjs", import.meta.url));
  try {
    const paths = [
      "api/tests/AuthTest.php",
      "mobile/test/cart_test.dart",
      "python/test_login.py",
      "app/src/test/java/CartTest.java",
      "frontend/main.spec.ts",
      ".governance/policy.json",
    ];
    for (const path of paths) {
      const file = join(root, path);
      mkdirSync(join(file, ".."), { recursive: true });
      writeFileSync(file, "");
      assert.ok(existsSync(file));
      const response = runFixture(process.execPath, [hook], {
        cwd: root,
        input: JSON.stringify({ tool_input: { file_path: file } }),
        encoding: "utf8",
      });
      assert.equal(response.status, 2, path + ": " + response.stderr);
      assert.equal(canAgentExecuteAction("write", path, { projectRoot: root }).allowed, false, path);
    }
    const contract = join(root, ".governance/agent-contract.json");
    writeFileSync(contract, JSON.stringify({ testPaths: ["custom/**/*.cases"] }));
    const customPath = join(root, "custom/app/example.cases");
    mkdirSync(join(customPath, ".."), { recursive: true });
    writeFileSync(customPath, "");
    assert.equal(canAgentExecuteAction("modify", customPath, { projectRoot: root }).allowed, false);
    assert.equal(
      canAgentExecuteAction("write", "mobile/test/new_test.dart", { projectRoot: root }).allowed,
      true,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("agent protection covers nested inventories and Git metadata", () => {
  const root = mkdtempSync(join(tmpdir(), "gov-agent-boundaries-"));
  try {
    mkdirSync(join(root, "components/service"), { recursive: true });
    mkdirSync(join(root, ".git"), { recursive: true });
    for (const path of ["components/service/governance-dependencies.json", ".git/config"]) {
      writeFileSync(join(root, path), "");
      assert.equal(canAgentExecuteAction("write", path, { projectRoot: root }).allowed, false, path);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the protected diff detects edits and renames independently of hooks", () => {
  const root = mkdtempSync(join(tmpdir(), "gov-protection-diff-"));
  function git(args, input = "") {
    const result = runFixture("git", args, { cwd: root, input });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim();
  }
  const script = fileURLToPath(new URL("../../scripts/check-protected-diff.mjs", import.meta.url));
  try {
    git(["init", "--quiet"]);
    git(["config", "user.name", "Fixture"]);
    git(["config", "user.email", "fixture@example.invalid"]);
    mkdirSync(join(root, "mobile/test"), { recursive: true });
    writeFileSync(join(root, "mobile/test/first_test.dart"), "old");
    git(["add", "."]);
    const base = git(["commit-tree", git(["write-tree"])], "test: base\n");
    git(["update-ref", "HEAD", base]);
    writeFileSync(join(root, "mobile/test/second_test.dart"), "new");
    git(["add", "."]);
    const added = git(["commit-tree", git(["write-tree"]), "-p", base], "test: add test\n");
    assert.equal(runFixture(process.execPath, [script, base, added], { cwd: root }).status, 0);
    git(["mv", "mobile/test/first_test.dart", "mobile/renamed.dart"]);
    const edited = git(["commit-tree", git(["write-tree"]), "-p", base], "test: rename old test\n");
    const outcome = runFixture(process.execPath, [script, base, edited], { cwd: root });
    assert.equal(outcome.status, 1, outcome.stderr);
    assert.match(outcome.stderr, /mobile\/test\/first_test\.dart/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

function runFixture(command, args, { input = "", cwd } = {}) {
  const capture = mkdtempSync(join(tmpdir(), "gov-capture-"));
  const paths = ["in", "out", "err"].map((name) => join(capture, name));
  writeFileSync(paths[0], input);
  const fds = paths.map((path, index) => openSync(path, index === 0 ? "r" : "w"));
  try {
    const result = spawnSync(command, args, { cwd, stdio: fds });
    if (result.error) throw result.error;
    return {
      status: result.status,
      stdout: readFileSync(paths[1], "utf8"),
      stderr: readFileSync(paths[2], "utf8"),
    };
  } finally {
    fds.forEach((fd) => closeSync(fd));
    rmSync(capture, { recursive: true, force: true });
  }
}
