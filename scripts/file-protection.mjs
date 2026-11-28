import { spawnSync } from "node:child_process";
import { closeSync, lstatSync, mkdtempSync, openSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, matchesGlob, relative, resolve, sep } from "node:path";

const testNames =
  /(?:^test_.*\.(?:py|rb)$|^(?:Test|Tests)[A-Z].*\.(?:php|java|kt|cs)$|(?:Test|Tests|Spec)\.(?:php|java|kt|groovy|scala|cs|swift)$|(?:[._-](?:test|spec))\.[\w]+$)/i;
const testDirs = new Set(["test", "tests", "__tests__", "spec", "specs", "androidTest", "integration_test"]);

export function isProjectTest(path, custom = []) {
  const normalized = path.replaceAll("\\", "/");
  const parts = normalized.split("/");
  const file = parts.pop();
  return (
    parts.some((dir) => testDirs.has(dir)) ||
    testNames.test(file) ||
    custom.some((pattern) => matchesGlob(normalized, pattern))
  );
}

export function getProjectPath(projectRoot, target) {
  if (typeof target !== "string" || !target || target.includes("\0")) return null;
  const root = realpathSync(projectRoot);
  const absolute = resolve(root, target);
  const path = relative(root, absolute);
  if (!path || path === ".." || path.startsWith(".." + sep) || isAbsolute(path)) return null;
  let parent = absolute;
  while (parent !== root) {
    try {
      lstatSync(parent);
      break;
    } catch (error) {
      if (error.code !== "ENOENT") return null;
    }
    parent = resolve(parent, "..");
  }
  let resolvedParent;
  try {
    resolvedParent = realpathSync(parent);
  } catch {
    return null;
  }
  const canonical = relative(root, resolvedParent);
  if (canonical === ".." || canonical.startsWith(".." + sep) || isAbsolute(canonical)) return null;
  return {
    absolute,
    path: path.replaceAll("\\", "/"),
    canonical: relative(root, resolve(resolvedParent, relative(parent, absolute))).replaceAll("\\", "/"),
  };
}

export function readGitText(cwd, args) {
  const scratch = mkdtempSync(join(tmpdir(), "gov-git-read-"));
  try {
    const capture = join(scratch, "stdout");
    const fd = openSync(capture, "w");
    try {
      const result = spawnSync("git", ["--no-optional-locks", ...args], {
        cwd,
        stdio: ["ignore", fd, "ignore"],
        timeout: 30_000,
      });
      if (result.error || result.status !== 0)
        throw new Error(result.error?.message ?? `Git exited with ${result.status}`);
    } finally {
      closeSync(fd);
    }
    return readFileSync(capture, "utf8");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

export function readToolTargets() {
  const request = JSON.parse(readFileSync(0, "utf8"));
  const params = request.tool_input ?? request.toolInput ?? request.arguments ?? {};
  const targets = [params.file_path ?? params.filePath ?? params.path];
  if (Array.isArray(params.edits))
    targets.push(...params.edits.map((edit) => edit.file_path ?? edit.filePath ?? edit.path));
  return targets.filter((target) => typeof target === "string" && target.length > 0);
}
