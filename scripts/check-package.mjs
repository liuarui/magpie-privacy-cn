import { createHash } from "node:crypto"
import { access, readFile, readdir, stat } from "node:fs/promises"
import { join } from "node:path"
import { fileURLToPath } from "node:url"

const root = fileURLToPath(new URL("..", import.meta.url))
const pkg = JSON.parse(await readFile(join(root, "package.json"), "utf8"))
const failures = []
const fail = (message) => failures.push(message)

if (pkg.name !== "magpie-privacy-cn") fail(`unexpected package name ${pkg.name}`)
if (!/^0\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/.test(pkg.version ?? "")) fail(`unexpected version ${pkg.version}`)
if (pkg.main || pkg.exports) fail("a privacy-only plugin must not set main or exports")
if (pkg.bin) fail("a privacy-only plugin must not set bin; Magpie starts bin/detect itself")
if (pkg.license !== "MIT") fail("license must be MIT")
if (pkg.publishConfig?.access !== "public") fail("publishConfig.access must be public")
if (pkg.publishConfig?.registry !== "https://registry.npmjs.org/") fail("publishConfig.registry must be npmjs")

const launcher = pkg.magpie?.privacyModels
if (launcher?.command !== "bin/detect") fail("privacyModels.command must be bin/detect")
if (!launcher?.args?.includes("--quiet")) fail("privacyModels.args must include --quiet")
const localizedText = (value) => {
  if (typeof value === "string") return value.trim().length > 0
  if (!value || typeof value !== "object" || Array.isArray(value)) return false
  const entries = Object.values(value)
  return entries.length > 0 && entries.every((text) => typeof text === "string") && entries.some((text) => text.trim().length > 0)
}
const rules = pkg.magpie?.privacyRules
if (rules?.command !== "bin/detect") fail("privacyRules.command must be bin/detect")
if (!rules?.args?.includes("--rules")) fail("privacyRules.args must include --rules")
if (!localizedText(rules?.name)) fail("privacyRules.name must not be empty")
if (!Array.isArray(rules?.categories) || rules.categories.length === 0) {
  fail("privacyRules.categories must not be empty")
} else {
  const ids = new Set()
  const labels = new Set()
  for (const category of rules.categories) {
    if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(category.id ?? "")) fail(`invalid privacyRules category id: ${category.id}`)
    if (!/^[A-Z][A-Z0-9_]{0,23}$/.test(category.label ?? "")) {
      fail(`invalid privacyRules category label: ${category.label}`)
    }
    if (ids.has(category.id)) fail(`duplicate privacyRules category id: ${category.id}`)
    if (labels.has(category.label)) fail(`duplicate privacyRules category label: ${category.label}`)
    if (!localizedText(category.name)) fail(`missing name for category ${category.id}`)
    if (!localizedText(category.summary)) fail(`missing summary for category ${category.id}`)
    if (category.on !== undefined && typeof category.on !== "boolean") fail(`invalid on for category ${category.id}`)
    ids.add(category.id)
    labels.add(category.label)
  }
}
const example = pkg.magpie?.options?.models?.[0]
if (!example?.path?.startsWith("/")) fail("options example must show an absolute model path")
if (!example?.path?.endsWith("/magpie-privacy-cn/weights")) fail("options example must end at the package's weights directory")

const requiredFiles = [
  "bin/detect",
  "bin/detect.exe",
  "bin/magpie-privacy-cn-darwin-arm64",
  "bin/magpie-privacy-cn-darwin-amd64",
  "bin/magpie-privacy-cn-linux-arm64",
  "bin/magpie-privacy-cn-linux-amd64",
  "bin/magpie-privacy-cn-windows-arm64.exe",
  "bin/magpie-privacy-cn-windows-amd64.exe",
  "bin/SHA256SUMS",
  "weights/README.txt",
  "icon.svg",
  "README.md",
  "README.zh-CN.md",
  "LICENSE",
  "NOTICE",
]

const stats = new Map()
for (const path of requiredFiles) {
  try {
    const st = await stat(join(root, path))
    if (!st.isFile() || st.size === 0) fail(`${path} is missing or empty`)
    stats.set(path, st)
    await access(join(root, path))
  } catch {
    fail(`${path} is missing`)
  }
}

if (process.platform !== "win32") {
  for (const path of ["bin/detect", "bin/detect.exe"]) {
    const st = stats.get(path)
    if (st && (st.mode & 0o111) !== 0o111) fail(`${path} must be executable (mode 755)`)
  }
}

try {
  const script = await readFile(join(root, "bin/detect"), "utf8")
  if (!script.startsWith("#!/bin/sh\n")) fail("bin/detect must start with a #!/bin/sh line")
  if (script.includes("\r")) fail("bin/detect must use LF line endings")
  if (!script.includes("magpie-privacy-cn-$os-$arch")) fail("bin/detect must exec the binary for the current OS and architecture")
} catch {
  // the missing-file failure above is enough
}

try {
  const exe = await readFile(join(root, "bin/detect.exe"))
  if (exe[0] !== 0x4d || exe[1] !== 0x5a) fail("bin/detect.exe is not a PE executable")
  const x64 = await readFile(join(root, "bin/magpie-privacy-cn-windows-amd64.exe"))
  if (!exe.equals(x64)) fail("bin/detect.exe must be the Windows amd64 binary")
} catch {
  // the missing-file failure above is enough
}

try {
  const svg = await readFile(join(root, "icon.svg"), "utf8")
  if (!svg.trimStart().startsWith("<svg")) fail("icon.svg must be an SVG document")
} catch {
  // the missing-file failure above is enough
}

try {
  const sums = (await readFile(join(root, "bin/SHA256SUMS"), "utf8")).trim().split("\n")
  const listed = new Set()
  for (const line of sums) {
    const match = /^([0-9a-f]{64})  (bin\/[^/]+)$/.exec(line)
    if (!match) {
      fail(`malformed SHA256SUMS line: ${JSON.stringify(line)}`)
      continue
    }
    listed.add(match[2])
    const data = await readFile(join(root, match[2]))
    const digest = createHash("sha256").update(data).digest("hex")
    if (digest !== match[1]) fail(`SHA256SUMS mismatch for ${match[2]}`)
  }
  const binaries = (await readdir(join(root, "bin")))
    .filter((name) => name.startsWith("magpie-privacy-cn-") || name === "detect.exe")
    .map((name) => `bin/${name}`)
  for (const path of binaries) if (!listed.has(path)) fail(`SHA256SUMS does not cover ${path}`)
} catch (err) {
  if (err?.code !== "ENOENT") fail(`SHA256SUMS: ${err.message}`)
}

const files = pkg.files ?? []
for (const path of ["bin", "weights", "icon.svg", "README.md", "README.zh-CN.md", "LICENSE", "NOTICE"]) {
  if (!files.includes(path)) fail(`files must include ${path}`)
}

if (failures.length) {
  for (const failure of failures) console.error(failure)
  process.exit(1)
}
console.log("package is ready")
