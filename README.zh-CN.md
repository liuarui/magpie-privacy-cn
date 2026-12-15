# magpie-privacy-cn

[![npm](https://img.shields.io/npm/v/magpie-privacy-cn.svg)](https://www.npmjs.com/package/magpie-privacy-cn)

给 [Magpie](https://github.com/yetone/magpie) 的本机隐私模型协议增加中国大陆结构化标识符识别：

- 统一社会信用代码（校验位）
- 中国大陆车牌（含新能源车牌）
- 18 位、15 位身份证（省市、日期、校验位）
- 中国大陆座机（区号、本地号码）
- 含中文的邮箱（兼容映射，见下）

检测器不联网、不上传文本、没有模型权重，也不保存状态。它只读取 Magpie 通过 stdin 发来的文本，并按 `privacyModels` 协议返回 UTF-8 字节偏移。

需要 Magpie v0.1.4753 或更新版本；这是首个支持 `privacyModels` 插件的版本线。

## 安装

按包名安装：

```sh
magpie plugin add magpie-privacy-cn
```

也可以在 Magpie 的 **Plugins → Install** 中填入 `magpie-privacy-cn`。

Magpie 要求模型路径是**绝对路径**，并且目录必须已经存在。包内的 `weights` 就是这个占位目录；检测器不会读取或写入它。

Linux、macOS 和 Windows（Git Bash 或 POSIX shell）：

```sh
p="$HOME/.config/magpie/plugins/node_modules/magpie-privacy-cn/weights"
test -d "$p"
magpie plugin options magpie-privacy-cn \
  "{\"models\":[{\"id\":\"cn-v1\",\"name\":\"Silencer\",\"path\":\"$p\",\"minScore\":0.5}]}"
```

如果设置了 `XDG_CONFIG_HOME`，把 `$HOME/.config` 换成 `$XDG_CONFIG_HOME`。便携版把数据放在程序旁的 `data/`，路径为 `<便携数据目录>/plugins/node_modules/magpie-privacy-cn/weights`。

Windows PowerShell：

```powershell
$p = Join-Path $HOME ".config\magpie\plugins\node_modules\magpie-privacy-cn\weights"
if (-not (Test-Path $p)) { throw "weights path not found: $p" }
$o = @{ models = @(@{ id = "cn-v1"; name = "Silencer"; path = $p; minScore = 0.5 }) } |
  ConvertTo-Json -Compress -Depth 5
magpie plugin options magpie-privacy-cn $o
```

也可以在 Plugins 页面的 **Options** 编辑器中把示例里的 `/ABSOLUTE/PATH/TO/magpie-privacy-cn/weights` 换成实际路径。

然后打开 **Settings → Privacy**，在本地模型列表中选择 **Silencer** 并启用。

## 商城展示

已发布到 npm：`magpie-privacy-cn`；并已提交到 Magpie 社区插件列表（[magpie-community/plugins#2501](https://github.com/magpie-community/plugins/pull/2501)），展示名称为 **Silencer**。

Magpie 的插件 registry 现在有 `privacy` 分类，因此在 Magpie v0.1.6493 或更新版本中，条目会显示在 **Privacy** 下（[yetone/magpie#10170](https://github.com/yetone/magpie/issues/10170)）。包本身声明的是 `magpie.privacyModels`，没有 `main` 或 `exports`，Magpie 只会把它作为 **Settings → Privacy** 里的本地隐私模型加载。

## 重要限制

Magpie 的隐私模型是“当前选中的本地模型”，不是额外的并集。选中本插件后，它会替代当前被选中的神经网络模型；Magpie 自己的脱敏规则仍然运行，并且可能优先于插件返回的 span。本插件是确定性规则检测器，不负责自由文本中的姓名、地址识别。如果你主要依赖内置模型识别姓名/地址，请不要把它换成本插件，或只在明确需要结构化证件、车牌、座机时使用。

Unicode 邮箱受 Magpie 当前后处理限制：`private_email` 标签要求 span 以 ASCII 字节开头。本插件把包含中文的邮箱整体作为 `private_address` 上报，确保内容被遮蔽，但界面占位符会显示为 `ADDRESS`。这是兼容映射，不是 Magpie 原生邮箱标签支持。

## 输出标签

| 类型 | 协议标签 | Magpie 占位符 |
| --- | --- | --- |
| 统一社会信用代码 | `account_number` | `ACCOUNT` |
| 中国大陆车牌 | `account_number` | `ACCOUNT` |
| 身份证 | `account_number` | `ID_CARD`（通常由 Magpie 内置 ID 规则优先生效） |
| 座机 | `private_phone` | `PHONE` |
| 中文邮箱 | `private_address` | `ADDRESS` |

## 支持平台

包内带有 macOS、Linux、Windows 的 amd64 / arm64 二进制。macOS 和 Linux 上 `bin/detect` 是 POSIX shell 启动器，会执行同目录下对应平台的二进制；Windows 上 Magpie 会把 `bin/detect` 解析为 `bin/detect.exe`，那是 x64 构建，Windows on ARM 通过 x64 模拟运行。不依赖 Node、Bun 或 Python 运行时。

## 更新与卸载

```sh
magpie plugin update
magpie plugin rm magpie-privacy-cn
```

卸载会连同包内的占位 `weights` 目录一起删除。如果本插件正是当前选中的隐私模型，卸载后请到 **Settings → Privacy** 另选一个模型。

## 开发

```sh
npm test
npm run build
npm run check
npm run check:install
```

`npm run build` 会重建六个二进制并重新生成 `bin/SHA256SUMS`。`npm run check:install` 会打包 tarball、安装到临时项目，并用真实协议调用安装后的启动器。

发布由 `.github/workflows/release.yml` 在推送 `v*` tag 时执行：工作流从该 tag 的提交构建 `bin/`，并带 npm provenance 发布，因此每个 npm 版本都能追溯到对应的提交和工作流运行。`bin/` 不纳入版本库。

本项目使用 MIT 许可证。Magpie 自己的隐私规则仍然生效。
