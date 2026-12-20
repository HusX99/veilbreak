"use strict";

const assert = require("node:assert/strict");

const CHROME_UA =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

function makeBrowserHeaders(overrides = {}) {
  return {
    "user-agent": CHROME_UA,
    "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
    "sec-ch-ua-platform": '"Linux"',
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
    "sec-fetch-dest": "empty",
    "accept-language": "en-US,en;q=0.9",
    ...overrides,
  };
}

async function terminateChromeProcessGroup(ch, closeP) {
  const cpMod = require("node:child_process");
  const pid = ch && typeof ch.pid === "number" && ch.pid > 0 ? ch.pid : 0;
  if (pid) {
    if (process.platform === "win32") {
      if (ch.exitCode === null && ch.signalCode === null) {
        try { cpMod.spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore", windowsHide: true }); } catch {}
        try { ch.kill("SIGKILL"); } catch {}
      }
    } else {
      try { process.kill(-pid, "SIGKILL"); } catch {}
      if (ch.exitCode === null && ch.signalCode === null) {
        try { ch.kill("SIGKILL"); } catch {}
      }
    }
  }
  await Promise.race([closeP, new Promise((r) => setTimeout(r, 3000))]);
  if (pid && process.platform !== "win32") {
    const deadline = Date.now() + 2000;
    while (Date.now() < deadline) {
      try {
        process.kill(-pid, 0);
        try { process.kill(-pid, "SIGKILL"); } catch {}
        await new Promise((r) => setTimeout(r, 25));
      } catch (err) {
        if (err && err.code === "ESRCH") break;
        break;
      }
    }
  }
}

function resolvePortableTscBin(fsMod, pathMod, env = process.env) {
  const repoRoot = pathMod.resolve(__dirname, "..");
  const isWin = process.platform === "win32";
  const binNames = isWin ? ["tsc.cmd", "tsc.exe", "tsc"] : ["tsc"];

  if (env.TSC_BIN) {
    if (fsMod.existsSync(env.TSC_BIN)) return env.TSC_BIN;
    if (env.CI_REQUIRE_TSC === "1") {
      assert.fail(`CI_REQUIRE_TSC=1 set, but TSC_BIN '${env.TSC_BIN}' does not exist`);
    }
    return null;
  }

  for (const name of binNames) {
    const localBin = pathMod.join(repoRoot, "node_modules", ".bin", name);
    if (fsMod.existsSync(localBin)) return localBin;
  }

  const pathDirs = String(env.PATH || "")
    .split(pathMod.delimiter)
    .map((d) => d.trim())
    .filter(Boolean);
  for (const dir of pathDirs) {
    for (const name of binNames) {
      const cand = pathMod.join(dir, name);
      if (fsMod.existsSync(cand)) return cand;
    }
  }

  if (env.CI_REQUIRE_TSC === "1") {
    assert.fail("CI_REQUIRE_TSC=1 requires TypeScript compiler (tsc) to be installed and discoverable");
  }
  return null;
}

function linkTypePackagesForTsc(fsMod, pathMod, tscBin, nmDir, env = process.env, repoRootOverride = null) {
  const symType = process.platform === "win32" ? "junction" : "dir";
  const repoNm = pathMod.join(repoRootOverride || pathMod.resolve(__dirname, ".."), "node_modules");
  const realTsc = (() => {
    try {
      return fsMod.realpathSync(tscBin);
    } catch {
      return tscBin;
    }
  })();
  const candidateNmDirs = [
    repoNm,
    pathMod.resolve(pathMod.dirname(tscBin), ".."),
    pathMod.resolve(pathMod.dirname(realTsc), "..", ".."),
  ];
  for (const parts of [["@types", "node"], ["undici-types"]]) {
    const dest = pathMod.join(nmDir, ...parts);
    if (fsMod.existsSync(dest)) continue;
    for (const srcNm of candidateNmDirs) {
      const srcPkg = pathMod.join(srcNm, ...parts);
      if (fsMod.existsSync(srcPkg)) {
        fsMod.symlinkSync(srcPkg, dest, symType);
        break;
      }
    }
  }
  const hasNodeTypes = fsMod.existsSync(pathMod.join(nmDir, "@types", "node"));
  if (!hasNodeTypes && env.CI_REQUIRE_TSC === "1") {
    assert.fail(`CI_REQUIRE_TSC=1 requires '@types/node' to be installed alongside tsc (${tscBin}) or in ${repoNm}`);
  }
  return hasNodeTypes;
}

module.exports = {
  CHROME_UA,
  makeBrowserHeaders,
  terminateChromeProcessGroup,
  resolvePortableTscBin,
  linkTypePackagesForTsc,
};
