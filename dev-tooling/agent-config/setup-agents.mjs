#!/usr/bin/env node
import { execFile } from "node:child_process";
import {
  lstat,
  mkdir,
  readdir,
  readFile,
  readlink,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

/**
 * Agent tools read their config from dot-directories at the project root, so the real directories
 * live here and the root entries are symlinks to them. A skill lives once, under `.agents/skills`,
 * and every tool's own skills directory holds a symlink to it.
 *
 * `.claude` is a real directory at the root, and only its `skills` entry is a symlink. Claude Code
 * keeps local settings there, such as MCP server approvals, and guards against symlinked settings
 * paths.
 *
 * The upstream repositories and RFCs this project reads are fetched into
 * `dev-tooling/reference-repos`, which `.gitignore` keeps out of source control. A repository with a
 * `ref` is moved to it on every run, so what an agent reads matches what is installed; one without
 * stays where it was first cloned.
 *
 * `--only <name...>` fetches just those references and links nothing, for CI.
 *
 * `git` restores the symlinks on clone; this script recreates them when a checkout drops them, and
 * repairs one that points somewhere else.
 */
const LINKED_DIRECTORIES = [".claude/skills", ".codex", ".pi"];
const SKILL_DIRECTORIES = [".claude/skills", ".codex/skills"];
const RFCS = [5280, 7301, 8017, 8032, 8446, 8448, 9001];

const configDirectory = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(configDirectory, "..", "..");
const skillSourceDirectory = join(projectRoot, ".agents", "skills");
const referenceDirectory = join(dirname(configDirectory), "reference-repos");

const runFile = promisify(execFile);
const git = async (directory, ...args) => {
  const { stdout } = await runFile("git", ["-C", directory, ...args], {
    maxBuffer: 64 * 1024 * 1024,
  });
  return stdout.trim();
};

/** The release tag of the version installed here, so the clone shows the code that really runs. */
const installedTag = async (name) => {
  const manifest = join(projectRoot, "node_modules", name, "package.json");
  try {
    return `refs/tags/${name}@${JSON.parse(await readFile(manifest, "utf8")).version}`;
  } catch (error) {
    throw new Error(`Cannot read the installed ${name}; run \`vp install\` first.`, {
      cause: error,
    });
  }
};

/**
 * The rustls commit is fixed because `agent-docs/tls-references.md` names its files and the
 * comparison in `docs/comparison.md` cites it.
 */
const REFERENCE_REPOSITORIES = [
  { url: "https://github.com/Effect-TS/effect.git", ref: () => installedTag("effect") },
  { url: "https://github.com/UsefulSoftwareCo/executor.git" },
  { url: "https://github.com/dmmulroy/shaledb.git" },
  {
    url: "https://github.com/rustls/rustls.git",
    ref: async () => "e3b09eeb8ad93913901d20fca08884685a5b364f",
  },
];

const readStats = async (path) => {
  try {
    return await lstat(path);
  } catch (error) {
    if (error.code === "ENOENT") return undefined;
    throw error;
  }
};

const requireLinkableDirectory = async (path) => {
  const stats = await readStats(path);
  if (stats === undefined) throw new Error(`Missing ${path}; the repository is incomplete.`);
  if (!stats.isDirectory()) throw new Error(`${path} is not a directory.`);
};

const linkTarget = async (linkPath) => resolve(dirname(linkPath), await readlink(linkPath));

/**
 * Points `linkPath` at `target`, and returns what it had to do: `created`, `repaired`, or `current`.
 * An entry that is not a symlink is left alone, because replacing it would discard whatever it holds.
 */
const ensureLink = async (linkPath, target) => {
  const stats = await readStats(linkPath);
  if (stats !== undefined && !stats.isSymbolicLink())
    throw new Error(
      `${linkPath} is a real ${stats.isDirectory() ? "directory" : "file"}; move it into ${target} and delete it.`,
    );
  const wanted = relative(dirname(linkPath), target);
  if (stats !== undefined && (await readlink(linkPath)) === wanted) return "current";
  if (stats !== undefined) await rm(linkPath);
  await symlink(wanted, linkPath, "dir");
  return stats === undefined ? "created" : "repaired";
};

/**
 * Makes `path` a real directory. Earlier versions of this script linked the whole of `.claude` to
 * `formerTarget`, so that link is removed; a link to anywhere else is left alone and reported.
 */
const ensureRealDirectory = async (path, formerTarget) => {
  const stats = await readStats(path);
  if (stats?.isSymbolicLink()) {
    if ((await linkTarget(path)) !== formerTarget)
      throw new Error(`${path} is a symlink to somewhere else; remove it and run this again.`);
    await rm(path);
  }
  await mkdir(path, { recursive: true });
};

const listSkills = async () => {
  const stats = await readStats(skillSourceDirectory);
  if (stats === undefined) return [];
  const entries = await readdir(skillSourceDirectory, { withFileTypes: true });
  return entries
    .filter((entry) => entry.isDirectory() || entry.isSymbolicLink())
    .map((entry) => entry.name);
};

const isStaleSkillLink = async (linkPath) => {
  const stats = await readStats(linkPath);
  if (stats === undefined || !stats.isSymbolicLink()) return false;
  const target = await linkTarget(linkPath);
  if (!target.startsWith(skillSourceDirectory + sep)) return false;
  return (await readStats(target)) === undefined;
};

const dropStaleSkillLinks = async (skillsDirectory) => {
  for (const name of await readdir(skillsDirectory)) {
    const linkPath = join(skillsDirectory, name);
    if (await isStaleSkillLink(linkPath)) await rm(linkPath);
  }
};

const linkSkills = async (consumer, skills) => {
  const skillsDirectory = join(configDirectory, consumer);
  await mkdir(skillsDirectory, { recursive: true });
  await dropStaleSkillLinks(skillsDirectory);
  const report = [];
  for (const name of skills) {
    const outcome = await ensureLink(join(skillsDirectory, name), join(skillSourceDirectory, name));
    report.push(`${outcome.padEnd(8)} ${consumer}/${name}`);
  }
  return report;
};

const linkConfigDirectory = async (name) => {
  const target = join(configDirectory, name);
  const linkPath = join(projectRoot, name);
  await requireLinkableDirectory(target);
  if (dirname(linkPath) !== projectRoot)
    await ensureRealDirectory(dirname(linkPath), dirname(target));
  const outcome = await ensureLink(linkPath, target);
  return `${outcome.padEnd(8)} ${name}`;
};

const checkOut = async (directory, ref) => {
  const target = ref.startsWith("refs/") ? `${ref}:${ref}` : ref;
  await git(directory, "fetch", "--quiet", "--depth", "1", "origin", target);
  await git(directory, "checkout", "--quiet", "--detach", "FETCH_HEAD");
};

/**
 * Clones one reference repository. A failed clone leaves no directory behind, so the next run
 * retries it instead of treating a partial checkout as complete.
 */
const cloneRepository = async (url, directory, ref) => {
  await mkdir(directory, { recursive: true });
  try {
    await git(directory, "init", "--quiet");
    await git(directory, "remote", "add", "origin", url);
    await checkOut(directory, ref);
  } catch (error) {
    await rm(directory, { recursive: true, force: true });
    throw new Error(`Could not clone ${url}.\n${error.message}`, { cause: error });
  }
};

const isAt = async (directory, ref) => {
  try {
    const wanted = await git(directory, "rev-parse", "--verify", "--quiet", `${ref}^{commit}`);
    return wanted === (await git(directory, "rev-parse", "HEAD"));
  } catch {
    return false;
  }
};

/** Clones a missing repository and moves one that is at another version, unless it has local edits. */
const prepareRepository = async ({ url, ref: findRef }) => {
  const name = basename(url, ".git");
  const directory = join(referenceDirectory, name);
  const label = `reference-repos/${name}`;
  const ref = findRef === undefined ? undefined : await findRef();
  if ((await readStats(directory)) === undefined) {
    await cloneRepository(url, directory, ref ?? "HEAD");
    return `cloned   ${label}`;
  }
  if (ref === undefined || (await isAt(directory, ref))) return `current  ${label}`;
  if ((await git(directory, "status", "--porcelain")) !== "")
    throw new Error(`${label} has local edits, so it was not moved to ${ref}.`);
  await checkOut(directory, ref);
  return `moved    ${label} to ${ref}`;
};

const downloadRfc = async (number) => {
  const path = join(referenceDirectory, "rfcs", `rfc${number}.txt`);
  if ((await readStats(path)) !== undefined)
    return `current  reference-repos/rfcs/rfc${number}.txt`;
  const response = await fetch(`https://www.rfc-editor.org/rfc/rfc${number}.txt`);
  if (!response.ok) throw new Error(`Could not download RFC ${number}: HTTP ${response.status}.`);
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, await response.text());
  return `fetched  reference-repos/rfcs/rfc${number}.txt`;
};

/** Runs every step and reports each failure, so one unreachable host does not stop the others. */
const reportAll = async (steps) => {
  for (const result of await Promise.allSettled(steps)) {
    if (result.status === "fulfilled") console.log(result.value);
    else {
      console.error(result.reason.message);
      process.exitCode = 1;
    }
  }
};

const linkEverything = async () => {
  for (const name of LINKED_DIRECTORIES) console.log(await linkConfigDirectory(name));
  const skills = await listSkills();
  for (const consumer of SKILL_DIRECTORIES)
    for (const line of await linkSkills(consumer, skills)) console.log(line);
};

const selectRepositories = (names) =>
  names.map((name) => {
    const found = REFERENCE_REPOSITORIES.find(({ url }) => basename(url, ".git") === name);
    if (found === undefined) throw new Error(`There is no reference repository named ${name}.`);
    return found;
  });

const main = async ([flag, ...names]) => {
  if (flag === "--only") return reportAll(selectRepositories(names).map(prepareRepository));
  if (flag !== undefined) throw new Error(`Unknown option ${flag}; the only one is --only.`);
  await linkEverything();
  await reportAll([...REFERENCE_REPOSITORIES.map(prepareRepository), ...RFCS.map(downloadRfc)]);
};

await main(process.argv.slice(2)).catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
