import { createHash } from "node:crypto"
import { readdir, readFile, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { fileURLToPath } from "node:url"

const root = fileURLToPath(new URL("..", import.meta.url))
const bin = join(root, "bin")
const files = (await readdir(bin))
  .filter((name) => name.startsWith("magpie-privacy-cn-") || name === "detect.exe")
  .sort()
if (!files.length) throw new Error("no binaries in bin/")

const lines = []
for (const name of files) {
  const digest = createHash("sha256").update(await readFile(join(bin, name))).digest("hex")
  lines.push(`${digest}  bin/${name}`)
}
await writeFile(join(bin, "SHA256SUMS"), lines.join("\n") + "\n")
console.log(`checksummed ${files.length} binaries`)
