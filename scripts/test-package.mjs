import { execFileSync, spawnSync } from "node:child_process"
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"

const root = fileURLToPath(new URL("..", import.meta.url))
const pkg = JSON.parse(await readFile(join(root, "package.json"), "utf8"))
const npmCli = process.env.npm_execpath
const npm = npmCli
  ? { command: process.execPath, prefix: [npmCli] }
  : process.platform === "win32"
    ? { command: process.env.ComSpec || "cmd.exe", prefix: ["/d", "/s", "/c", "npm"] }
    : { command: "npm", prefix: [] }
const work = await mkdtemp(join(tmpdir(), "magpie-privacy-pack-"))
const childEnv = { ...process.env, npm_config_update_notifier: "false" }
delete childEnv.npm_config_dry_run
delete childEnv.npm_config_pack_dry_run

const fail = (message) => {
  throw new Error(message)
}

try {
  execFileSync(npm.command, [...npm.prefix, "pack", "--ignore-scripts", "--pack-destination", work], {
    cwd: root,
    env: childEnv,
    stdio: ["ignore", "ignore", "inherit"],
  })
  const tarball = (await readdir(work)).find((name) => name.endsWith(".tgz"))
  if (!tarball) fail("npm pack wrote no tarball")

  const app = join(work, "app")
  await mkdir(app)
  await writeFile(join(app, "package.json"), JSON.stringify({ name: "magpie-privacy-probe", private: true }))
  execFileSync(
    npm.command,
    [...npm.prefix, "install", "--ignore-scripts", "--no-audit", "--no-fund", "--no-package-lock", join(work, tarball)],
    { cwd: app, stdio: ["ignore", "ignore", "inherit"], env: childEnv },
  )

  const installed = join(app, "node_modules", "magpie-privacy-cn")
  const weights = join(installed, "weights")
  const weightsStat = await stat(weights)
  if (!weightsStat.isDirectory()) fail("the installed package's weights path is not a directory")

  const launcher = process.platform === "win32" ? join(installed, "bin", "detect.exe") : join(installed, "bin", "detect")
  if (process.platform !== "win32") {
    const launched = await stat(launcher)
    if ((launched.mode & 0o111) !== 0o111) fail("the installed bin/detect is not executable")
  }

  const plate = "\u7ca4" + "B" + "12345"
  const phone = "010" + "-" + "62345678"
  const email = "\u5f20\u4e09" + "@" + "qq.com"
  const text = `车辆 ${plate}；座机 ${phone}；邮箱 ${email}。`
  const expected = [
    [plate, "account_number"],
    [phone, "private_phone"],
    [email, "private_address"],
  ]

  const probe = spawnSync(launcher, ["--quiet", weights], {
    cwd: installed,
    input: frame([text, ""]),
    maxBuffer: 8 << 20,
  })
  if (probe.error) fail(String(probe.error))
  if (probe.status !== 0) fail(`detector exited ${probe.status}: ${probe.stderr}`)

  const out = probe.stdout
  const newline = out.indexOf(0x0a)
  if (newline < 0) fail("detector wrote no hello line")
  let hello
  try {
    hello = JSON.parse(out.subarray(0, newline).toString("utf8"))
  } catch {
    fail(`hello is not JSON: ${JSON.stringify(out.subarray(0, newline).toString("utf8"))}`)
  }
  if (hello.device !== "cpu" || hello.gpu !== false) fail(`unexpected hello: ${JSON.stringify(hello)}`)
  if (typeof hello.id !== "string" || !hello.id.startsWith(`${pkg.name}/${pkg.version}`)) {
    fail(`hello id is not ${pkg.name}/${pkg.version}: ${JSON.stringify(hello.id)}`)
  }

  let offset = newline + 1
  const u32 = () => {
    if (offset + 4 > out.length) fail("response ended inside a uint32")
    const value = out.readUInt32LE(offset)
    offset += 4
    return value
  }

  const status = u32()
  if (status !== 0) {
    const size = u32()
    fail(`detector reported an error: ${out.subarray(offset, offset + size).toString("utf8")}`)
  }
  const first = []
  const count = u32()
  for (let i = 0; i < count; i++) {
    const start = u32()
    const end = u32()
    const score = out.readFloatLE(offset)
    offset += 4
    const size = out.readUInt8(offset)
    offset += 1
    const label = out.subarray(offset, offset + size).toString("utf8")
    offset += size
    first.push({ value: Buffer.from(text, "utf8").subarray(start, end).toString("utf8"), label, score })
  }
  if (u32() !== 0) fail("the empty text returned spans")
  if (offset !== out.length) fail(`${out.length - offset} trailing bytes after the response`)

  if (first.length !== expected.length) {
    fail(`detected ${first.length} spans, want ${expected.length}: ${JSON.stringify(first)}`)
  }
  for (let i = 0; i < expected.length; i++) {
    if (first[i].value !== expected[i][0] || first[i].label !== expected[i][1]) {
      fail(`span ${i} is ${JSON.stringify(first[i])}, want ${JSON.stringify(expected[i])}`)
    }
    if (!(first[i].score > 0 && first[i].score <= 1)) fail(`span ${i} has score ${first[i].score}`)
  }

  console.log(`packed ${tarball} and ran ${hello.id}`)
  console.log(first.map((span) => `${span.label}: ${span.value}`).join("\n"))
} finally {
  await rm(work, { recursive: true, force: true })
}

function frame(texts) {
  const parts = [u32(texts.length)]
  for (const text of texts) {
    const bytes = Buffer.from(text, "utf8")
    parts.push(u32(bytes.length), bytes)
  }
  return Buffer.concat(parts)
}

function u32(value) {
  const bytes = Buffer.alloc(4)
  bytes.writeUInt32LE(value)
  return bytes
}
