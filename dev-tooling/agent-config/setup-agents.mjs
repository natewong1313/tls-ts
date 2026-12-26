#!/usr/bin/env node
import { execFile } from "node:child_process";
import { lstat, mkdir, readFile, readlink, rm, symlink, writeFile } from "node:fs/promises";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

/**
 * pi reads its config from a dot-directory at the project root, so the real directory lives here and
 * the root entry is a symlink to it. It reads the skills straight from `.agents/skills`, so nothing
 * links them.
 *
 * The upstream repositories and RFCs this project reads are fetched into
 * `dev-tooling/reference-repos`, which `.gitignore` keeps out of source control. A repository with a
 * `ref` is moved to it on every run, so what an agent reads matches what is installed; one without
 * stays where it was first cloned.
 *
 * `--only <name...>` fetches just those references and links nothing, for CI.
 *
 * `git` restores the symlink on clone; this script recreates it when a checkout drops it, and
 * repairs one that points somewhere else.
 */
const CONFIG_DIRECTORY = ".pi";
const RFCS = [5280, 7301, 8017, 8032, 8446, 8448, 9001];

const configDirectory = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(configDirectory, "..", "..");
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

/** Links the `.pi` directory at the project root to the one that holds it here. */
const linkConfigDirectory = async () => {
  const target = join(configDirectory, CONFIG_DIRECTORY);
  const linkPath = join(projectRoot, CONFIG_DIRECTORY);
  await requireLinkableDirectory(target);
  const outcome = await ensureLink(linkPath, target);
  return `${outcome.padEnd(8)} ${CONFIG_DIRECTORY}`;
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

const selectRepositories = (names) =>
  names.map((name) => {
    const found = REFERENCE_REPOSITORIES.find(({ url }) => basename(url, ".git") === name);
    if (found === undefined) throw new Error(`There is no reference repository named ${name}.`);
    return found;
  });

const main = async ([flag, ...names]) => {
  if (flag === "--only") return reportAll(selectRepositories(names).map(prepareRepository));
  if (flag !== undefined) throw new Error(`Unknown option ${flag}; the only one is --only.`);
  console.log(await linkConfigDirectory());
  await reportAll([...REFERENCE_REPOSITORIES.map(prepareRepository), ...RFCS.map(downloadRfc)]);
};

await main(process.argv.slice(2)).catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
