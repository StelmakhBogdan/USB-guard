// Збірка USB Guard без сторонніх npm-пакетів.
//   node scripts/build.mjs            -> dist/UsbGuard.exe (Windows x64)
//   node scripts/build.mjs --res      -> перегенерувати rsrc_windows_amd64.syso (іконка, маніфест, версія)
//   node scripts/build.mjs --package  -> зібрати exe + dist/UsbGuard-<версія>-portable.zip
//   node scripts/build.mjs --vet      -> go vet для всіх варіантів збірки
//   node scripts/build.mjs --clean    -> видалити dist/
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const version = pkg.version;
const dist = path.join(root, "dist");
const args = new Set(process.argv.slice(2));

function run(cmd, cmdArgs, env = {}, { allowFail = false } = {}) {
  console.log(`> ${cmd} ${cmdArgs.join(" ")}`);
  const r = spawnSync(cmd, cmdArgs, { cwd: root, stdio: "inherit", env: { ...process.env, ...env }, shell: false });
  if (r.error && r.error.code === "ENOENT") {
    if (allowFail) return false;
    console.error(`\nНе знайдено «${cmd}». Встановіть його та додайте в PATH.`);
    process.exit(1);
  }
  if (r.status !== 0) {
    if (allowFail) return false;
    process.exit(r.status ?? 1);
  }
  return true;
}

function buildRes() {
  const [maj, min, patch] = version.split(".").map((n) => parseInt(n, 10) || 0);
  const rcSrc = fs.readFileSync(path.join(root, "winres", "app.rc"), "utf8")
    .replace(/\d+,\d+,\d+,\d+/g, `${maj},${min},${patch},0`)
    .replace(/"FileVersion", "[^"]*"/, `"FileVersion", "${maj}.${min}.${patch}.0"`)
    .replace(/"ProductVersion", "[^"]*"/, `"ProductVersion", "${version}"`);
  const rc = path.join(root, "winres", ".app.generated.rc");
  fs.writeFileSync(rc, rcSrc);
  const out = path.join(root, "rsrc_windows_amd64.syso");
  const tools = [
    ["llvm-windres", ["--target=pe-x86-64"]],
    ["llvm-windres-18", ["--target=pe-x86-64"]],
    ["x86_64-w64-mingw32-windres", []],
    ["windres", []],
  ];
  for (const [tool, extra] of tools) {
    if (run(tool, [...extra, "-i", rc, "-O", "coff", "-o", out], {}, { allowFail: true })) {
      fs.rmSync(rc);
      console.log(`Ресурси оновлено: ${path.relative(root, out)}`);
      return;
    }
  }
  fs.rmSync(rc);
  console.error("\nНе знайдено windres (LLVM або MinGW). Готовий rsrc_windows_amd64.syso вже лежить у репозиторії — " +
    "перегенеровувати його треба лише після зміни іконки/маніфесту.");
  process.exit(1);
}

function buildExe() {
  fs.mkdirSync(dist, { recursive: true });
  const out = path.join(dist, "UsbGuard.exe");
  run("go", ["build", "-trimpath", "-ldflags", `-H windowsgui -s -w -X main.AppVersion=${version}`, "-o", out, "."],
    { GOOS: "windows", GOARCH: "amd64", CGO_ENABLED: "0" });
  console.log(`\nГотово: ${path.relative(root, out)} (v${version})`);
  return out;
}

function vet() {
  run("go", ["vet", "./..."]);
  run("go", ["vet", "-tags", "mock", "./..."]);
  run("go", ["vet", "./..."], { GOOS: "windows", GOARCH: "amd64" });
  run("go", ["vet", "-tags", "mock", "./..."], { GOOS: "windows", GOARCH: "amd64" });
  console.log("go vet: OK");
}

function packageZip(exe) {
  const name = `UsbGuard-${version}-portable`;
  const stage = path.join(dist, "UsbGuard");
  fs.rmSync(stage, { recursive: true, force: true });
  fs.mkdirSync(stage, { recursive: true });
  fs.copyFileSync(exe, path.join(stage, "UsbGuard.exe"));
  fs.copyFileSync(path.join(root, "docs", "USER_GUIDE_uk.txt"), path.join(stage, "README.txt"));
  fs.copyFileSync(path.join(root, "examples", "whitelist_example.txt"), path.join(stage, "whitelist_example.txt"));
  const zip = path.join(dist, `${name}.zip`);
  fs.rmSync(zip, { force: true });
  // Windows 10/11: вбудований tar.exe вміє створювати zip; Linux/macOS: утиліта zip
  const r = process.platform === "win32"
    ? spawnSync("tar", ["-a", "-c", "-f", zip, "UsbGuard"], { cwd: dist, stdio: "inherit" })
    : spawnSync("zip", ["-qr", zip, "UsbGuard"], { cwd: dist, stdio: "inherit" });
  if (r.status !== 0) {
    console.error("Не вдалося створити zip-архів");
    process.exit(1);
  }
  console.log(`Архів: ${path.relative(root, zip)}`);
}

if (args.has("--clean")) {
  fs.rmSync(dist, { recursive: true, force: true });
  console.log("dist/ видалено");
} else if (args.has("--vet")) {
  vet();
} else if (args.has("--res")) {
  buildRes();
} else {
  const exe = buildExe();
  if (args.has("--package")) packageZip(exe);
}
