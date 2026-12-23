import { execFileSync, spawnSync } from "node:child_process"
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { isAbsolute, join, relative, resolve } from "node:path"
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
  const installedPkg = JSON.parse(await readFile(join(installed, "package.json"), "utf8"))
  if (installedPkg.name !== pkg.name || installedPkg.version !== pkg.version) {
    fail(`installed package is ${installedPkg.name}@${installedPkg.version}, want ${pkg.name}@${pkg.version}`)
  }
  const legacyManifest = installedPkg.magpie?.privacyModels
  const rulesManifest = installedPkg.magpie?.privacyRules
  if (!legacyManifest) fail("installed package has no magpie.privacyModels")
  if (!rulesManifest) fail("installed package has no magpie.privacyRules")
  const legacyArgs = manifestArgs(legacyManifest, "privacyModels")
  const rulesArgs = manifestArgs(rulesManifest, "privacyRules")
  const launcher = await manifestCommand(installed, legacyManifest, "privacyModels")
  const rulesLauncher = await manifestCommand(installed, rulesManifest, "privacyRules")

  const weights = join(installed, "weights")
  const weightsStat = await stat(weights)
  if (!weightsStat.isDirectory()) fail("the installed package's weights path is not a directory")

  if (process.platform !== "win32") {
    for (const candidate of new Set([launcher, rulesLauncher])) {
      const launched = await stat(candidate)
      if ((launched.mode & 0o111) !== 0o111) fail(`the installed launcher is not executable: ${candidate}`)
    }
  }

  const plate = "\u7ca4" + "B" + "12345"
  const phone = "010" + "-" + "62345678"
  const email = "\u5f20\u4e09" + "@" + "qq.com"
  const github = "ghp_" + "Q7bC".repeat(9)
  const sub2api = "sk-" + "1a2b3c4d".repeat(8)
  const btc = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
  const evm = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
  const solana = "So11111111111111111111111111111111111111112"
  const cryptoKey = "0x" + "ab".repeat(32)
  const cryptoSeed = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima"
  const text = `车辆 ${plate}；座机 ${phone}；邮箱 ${email}；GitHub ${github}；Sub2API ${sub2api}；BTC wallet ${btc}；Ethereum address ${evm}；Solana wallet ${solana}；Ethereum private key ${cryptoKey}；mnemonic ${cryptoSeed}。`
  const expected = [
    [plate, "account_number"],
    [phone, "private_phone"],
    [email, "private_address"],
    [github, "secret"],
    [sub2api, "secret"],
    [btc, "secret"],
    [evm, "secret"],
    [solana, "secret"],
    [cryptoKey, "secret"],
    [cryptoSeed, "secret"],
  ]

  const legacy = runDetector(launcher, installed, [...legacyArgs, weights], [text, ""])
  const hello = legacy.hello
  const first = legacy.results[0]
  if (legacy.results[1].length !== 0) fail("the empty text returned spans")

  if (first.length !== expected.length) {
    fail(`detected ${first.length} spans, want ${expected.length}: ${JSON.stringify(first)}`)
  }
  for (let i = 0; i < expected.length; i++) {
    if (first[i].value !== expected[i][0] || first[i].label !== expected[i][1]) {
      fail(`span ${i} is ${JSON.stringify(first[i])}, want ${JSON.stringify(expected[i])}`)
    }
    if (!(first[i].score > 0 && first[i].score <= 1)) fail(`span ${i} has score ${first[i].score}`)
  }

  const uscc = makeUSCC("91330100MA2B7X8Y9")
  const id15 = "110105" + "900101" + "001"
  const id18 = makeID18("11010519900101001")
  const vin = makeVIN("LSVAA4180D2123456")
  const imei = makeLuhn("86123456789012")
  const iccid = makeLuhn("8986001234567890123")
  const otp = "1234" + "-" + "5678"
  const cvv = "321"
  const wechat = "alice_88"
  const qq = "98765" + "43210"
  const travel = "H12345678"
  const hkid = makeHKID("A", "123456")
  const twid = makeTWID("A12345678")
  const rulesText = [
    `信用代码 ${uscc}`,
    `居民身份证号 ${id15}`,
    `身份证 ${id18}`,
    `车辆 ${plate}`,
    `座机 ${phone}`,
    `邮箱 ${email}`,
    `车架号 ${vin}`,
    `IMEI: ${imei}`,
    `ICCID: ${iccid}`,
    `验证码：${otp}`,
    `CVV: ${cvv}`,
    `微信：${wechat}`,
    `QQ号：${qq}`,
    `回乡证：${travel}`,
    `香港身份证：${hkid}`,
    `台湾身份证：${twid}`,
    `GitHub ${github}`,
    `Sub2API ${sub2api}`,
    `BTC wallet ${btc}`,
    `Ethereum address ${evm}`,
    `Solana wallet ${solana}`,
    `Ethereum private key ${cryptoKey}`,
    `mnemonic ${cryptoSeed}`,
  ].join("；")
  const rules = runDetector(rulesLauncher, installed, rulesArgs, [rulesText])
  const rulesExpected = [
    [uscc, "USCC"],
    [id15, "ID_CARD"],
    [id18, "ID_CARD"],
    [plate, "PLATE"],
    [phone, "LANDLINE"],
    [email, "EMAIL_CN"],
    [vin, "VIN"],
    [imei, "IMEI"],
    [iccid, "ICCID"],
    [otp, "OTP"],
    [cvv, "CVV"],
    [wechat, "WECHAT_ID"],
    [qq, "QQ"],
    [travel, "TRAVEL_DOCUMENT"],
    [hkid, "HKID"],
    [twid, "TW_ID"],
    [github, "API_KEY"],
    [sub2api, "API_KEY"],
    [btc, "CRYPTO_ADDRESS"],
    [evm, "CRYPTO_ADDRESS"],
    [solana, "CRYPTO_ADDRESS"],
    [cryptoKey, "CRYPTO_PRIVATE_KEY"],
    [cryptoSeed, "CRYPTO_SEED"],
  ]
  const rulesFirst = rules.results[0]
  if (rulesFirst.length !== rulesExpected.length) {
    fail(`--rules detected ${rulesFirst.length} spans, want ${rulesExpected.length}: ${JSON.stringify(rulesFirst)}`)
  }
  const categories = rulesManifest.categories
  if (!Array.isArray(categories) || categories.length === 0) fail("installed privacyRules has no categories")
  const manifestLabels = categories.map((category) => category.label)
  if (new Set(manifestLabels).size !== manifestLabels.length) fail("installed privacyRules has duplicate labels")
  for (const language of ["zh", "en"]) {
    const summary = rulesManifest.summary?.[language]
    if (typeof summary !== "string" || !summary.trim()) fail(`privacyRules has no ${language} summary`)
  }
  for (const category of categories) {
    for (const language of ["zh", "en"]) {
      const name = category.name?.[language]
      const summary = category.summary?.[language]
      if (typeof name !== "string" || !name.trim()) fail(`${category.id} has no ${language} name`)
      if (typeof summary !== "string" || !summary.trim()) fail(`${category.id} has no ${language} summary`)
      if (!`${name} ${summary}`.split(/[^A-Z0-9_]+/).includes(category.label)) {
        fail(`${category.id} does not show the record label ${category.label} in ${language}`)
      }
    }
  }
  const residentID = categories.find((category) => category.label === "ID_CARD")
  if (residentID?.id !== "idcard" || residentID.name.zh !== "居民身份证号") {
    fail("ID_CARD must match the 居民身份证号 switch")
  }
  const expectedLabels = rulesExpected.map(([, label]) => label)
  for (const label of manifestLabels) {
    if (!expectedLabels.includes(label)) fail(`installed privacyRules label ${label} has no install-test probe`)
  }
  for (const label of expectedLabels) {
    if (!manifestLabels.includes(label)) fail(`install test probes ${label}, but the installed manifest does not declare it`)
  }
  const gotLabels = new Set(rulesFirst.map((span) => span.label))
  for (const label of manifestLabels) {
    if (!gotLabels.has(label)) fail(`installed privacyRules detected no ${label} span`)
  }
  for (const span of rulesFirst) {
    if (!manifestLabels.includes(span.label)) fail(`detector emitted undeclared label ${span.label}`)
  }
  for (let i = 0; i < rulesExpected.length; i++) {
    if (rulesFirst[i].value !== rulesExpected[i][0] || rulesFirst[i].label !== rulesExpected[i][1]) {
      fail(`--rules span ${i} is ${JSON.stringify(rulesFirst[i])}, want ${JSON.stringify(rulesExpected[i])}`)
    }
  }

  console.log(`packed ${tarball} and ran ${hello.id}`)
  console.log(`Verified ${first.length} model spans and ${manifestLabels.length} rule categories with Chinese and English label references`)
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

function manifestArgs(manifest, name) {
  if (!Array.isArray(manifest?.args) || !manifest.args.every((arg) => typeof arg === "string")) {
    fail(`${name}.args must be an array of strings`)
  }
  return manifest.args
}

async function manifestCommand(installed, manifest, name) {
  const command = manifest?.command
  if (typeof command !== "string" || command.trim() === "") fail(`${name}.command must not be empty`)
  if (isAbsolute(command)) fail(`${name}.command must be relative: ${command}`)
  const target = resolve(installed, command)
  const rel = relative(installed, target)
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) fail(`${name}.command escapes the package: ${command}`)
  const candidates = process.platform === "win32" && !/\.exe$/i.test(target) ? [`${target}.exe`, target] : [target]
  for (const candidate of candidates) {
    try {
      const st = await stat(candidate)
      if (st.isFile()) return candidate
    } catch {}
  }
  fail(`${name}.command not found: ${command}`)
}

function runDetector(launcher, cwd, args, texts) {
  const probe = spawnSync(launcher, args, { cwd, input: frame(texts), maxBuffer: 8 << 20 })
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
  const readU32 = () => {
    if (offset + 4 > out.length) fail("response ended inside a uint32")
    const value = out.readUInt32LE(offset)
    offset += 4
    return value
  }

  const status = readU32()
  if (status !== 0) {
    const size = readU32()
    fail(`detector reported an error: ${out.subarray(offset, offset + size).toString("utf8")}`)
  }
  const results = []
  for (const text of texts) {
    const spans = []
    const count = readU32()
    for (let i = 0; i < count; i++) {
      const start = readU32()
      const end = readU32()
      const score = out.readFloatLE(offset)
      offset += 4
      const size = out.readUInt8(offset)
      offset += 1
      const label = out.subarray(offset, offset + size).toString("utf8")
      offset += size
      spans.push({ value: Buffer.from(text, "utf8").subarray(start, end).toString("utf8"), label, score })
    }
    results.push(spans)
  }
  if (offset !== out.length) fail(`${out.length - offset} trailing bytes after the response`)
  return { hello, results }
}

function u32(value) {
  const bytes = Buffer.alloc(4)
  bytes.writeUInt32LE(value)
  return bytes
}

function makeUSCC(base) {
  const alphabet = "0123456789ABCDEFGHJKLMNPQRTUWXY"
  const weights = [1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28]
  if (base.length !== 17) fail(`USCC base must be 17 characters: ${base}`)
  let sum = 0
  for (let i = 0; i < base.length; i++) {
    const n = alphabet.indexOf(base[i])
    if (n < 0) fail(`invalid USCC base character: ${base[i]}`)
    sum += weights[i] * n
  }
  return base + alphabet[(31 - (sum % 31)) % 31]
}

function makeID18(base) {
  const weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
  const check = "10X98765432"
  if (!/^[0-9]{17}$/.test(base)) fail(`ID base must be 17 digits: ${base}`)
  let sum = 0
  for (let i = 0; i < base.length; i++) sum += Number(base[i]) * weights[i]
  return base + check[sum % 11]
}

function makeVIN(base) {
  const values = {
    0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9,
    A: 1, B: 2, C: 3, D: 4, E: 5, F: 6, G: 7, H: 8, J: 1, K: 2, L: 3,
    M: 4, N: 5, P: 7, R: 9, S: 2, T: 3, U: 4, V: 5, W: 6, X: 7, Y: 8, Z: 9,
  }
  const weights = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]
  if (!/^[A-HJ-NPR-Z0-9]{17}$/.test(base)) fail(`invalid VIN base: ${base}`)
  let sum = 0
  for (let i = 0; i < base.length; i++) {
    if (i !== 8) sum += values[base[i]] * weights[i]
  }
  const remainder = sum % 11
  const check = remainder === 10 ? "X" : String(remainder)
  return base.slice(0, 8) + check + base.slice(9)
}

function makeHKID(letters, digits) {
  if (!/^[A-Z]{1,2}$/.test(letters) || !/^[0-9]{6}$/.test(digits)) fail("invalid HKID base")
  const values = Array(9).fill(0)
  if (letters.length === 1) {
    values[0] = 36
    values[1] = letters.charCodeAt(0) - 55
  } else {
    values[0] = letters.charCodeAt(0) - 55
    values[1] = letters.charCodeAt(1) - 55
  }
  for (let i = 0; i < 6; i++) values[2 + i] = Number(digits[i])
  const weights = [9, 8, 7, 6, 5, 4, 3, 2]
  let sum = 0
  for (let i = 0; i < 8; i++) sum += values[i] * weights[i]
  const check = (11 - (sum % 11)) % 11
  return `${letters}${digits}(${check === 10 ? "A" : check})`
}

function makeTWID(base) {
  if (!/^[A-Z][0-9]{8}$/.test(base)) fail("invalid TWID base")
  const codes = [10, 11, 12, 13, 14, 15, 16, 17, 34, 18, 19, 20, 21, 22, 35, 23, 24, 25, 26, 27, 28, 29, 32, 30, 31, 33]
  const code = codes[base.charCodeAt(0) - 65]
  let sum = Math.floor(code / 10) + (code % 10) * 9
  const weights = [8, 7, 6, 5, 4, 3, 2, 1]
  for (let i = 0; i < 8; i++) sum += Number(base[i + 1]) * weights[i]
  return base + ((10 - (sum % 10)) % 10)
}

function makeLuhn(base) {
  if (!/^[0-9]+$/.test(base)) fail(`invalid Luhn base: ${base}`)
  let sum = 0
  let double = true
  for (let i = base.length - 1; i >= 0; i--) {
    let n = Number(base[i])
    if (double) {
      n *= 2
      if (n > 9) n -= 9
    }
    sum += n
    double = !double
  }
  return base + String((10 - (sum % 10)) % 10)
}
