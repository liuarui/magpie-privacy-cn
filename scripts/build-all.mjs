import { spawnSync } from "node:child_process"
import { chmod, copyFile, mkdir, readFile, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { fileURLToPath } from "node:url"

const root = fileURLToPath(new URL("..", import.meta.url))
const pkg = JSON.parse(await readFile(join(root, "package.json"), "utf8"))
const bin = join(root, "bin")

await mkdir(bin, { recursive: true })

// The POSIX launcher picks the binary for this platform. It is built here
// rather than committed so every file in bin/ comes from the tagged source.
const launcher = `#!/bin/sh
set -eu

dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

case "$(uname -s)" in
Darwin) os=darwin ;;
Linux) os=linux ;;
*)
\techo "${pkg.name}: unsupported OS: $(uname -s)" >&2
\texit 1
\t;;
esac

case "$(uname -m)" in
arm64|aarch64) arch=arm64 ;;
x86_64|amd64) arch=amd64 ;;
*)
\techo "${pkg.name}: unsupported architecture: $(uname -m)" >&2
\texit 1
\t;;
esac

bin="$dir/${pkg.name}-$os-$arch"
if [ ! -x "$bin" ]; then
\techo "${pkg.name}: missing $os-$arch binary: $bin" >&2
\texit 1
fi

exec "$bin" "$@"
`
await writeFile(join(bin, "detect"), launcher)

const targets = [
  ["darwin", "arm64"],
  ["darwin", "amd64"],
  ["linux", "arm64"],
  ["linux", "amd64"],
  ["windows", "arm64"],
  ["windows", "amd64"],
]

for (const [goos, goarch] of targets) {
  const output = join(bin, `magpie-privacy-cn-${goos}-${goarch}${goos === "windows" ? ".exe" : ""}`)
  console.log(`building ${goos}/${goarch}`)
  const build = spawnSync(
    "go",
    [
      "build",
      "-trimpath",
      "-buildvcs=false",
      "-ldflags",
      `-s -w -X main.version=${pkg.version}`,
      "-o",
      output,
      "./cmd/detect",
    ],
    {
      cwd: root,
      env: { ...process.env, CGO_ENABLED: "0", GOOS: goos, GOARCH: goarch },
      stdio: "inherit",
    },
  )
  if (build.error) throw build.error
  if (build.status !== 0) throw new Error(`go build failed for ${goos}/${goarch}`)
}

// Windows resolves "bin/detect" to "bin/detect.exe" beside it. The x64
// build also runs on Windows on ARM under emulation.
await copyFile(join(bin, "magpie-privacy-cn-windows-amd64.exe"), join(bin, "detect.exe"))
await chmod(join(bin, "detect"), 0o755)
await chmod(join(bin, "detect.exe"), 0o755)

await import("./checksums.mjs")
console.log(`built ${pkg.version}`)
