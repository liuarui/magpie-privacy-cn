# magpie-privacy-cn

[![npm](https://img.shields.io/npm/v/magpie-privacy-cn.svg)](https://www.npmjs.com/package/magpie-privacy-cn)

给 [Magpie](https://github.com/yetone/magpie) 的隐私模型与规则包协议增加中国及跨境场景的结构化敏感信息识别：

- 统一社会信用代码（校验位）
- 中国大陆车牌（含新能源车牌）
- 18 位、15 位身份证（省市、日期、校验位）
- 香港身份证号（带括号或明确标签，校验位）
- 台湾身份证号与新式居留证统一证号（校验位）
- 中国大陆座机（区号、本地号码）
- 含中文的邮箱（兼容映射，见下）
- 车架号 VIN（17 位，ISO 3779 校验位）
- IMEI（带 IMEI 标注，Luhn 校验）
- 短信、动态与一次性验证码（中文/英文标注）
- 微信号（微信号、vx、wx、WeChat ID、wxid_…）
- QQ 号与 QQ 群号
- ICCID（带 ICCID/SIM 标注，或 8986 开头的 19/20 位中国 SIM 卡号，Luhn 校验）
- 银行卡安全码 CVV/CVC（中文/英文标注）
- 出入境证件（回乡证、台胞证、往来港澳台通行证）

检测器不联网、不上传文本、没有模型权重，也不保存状态。它只读取 Magpie 通过 stdin 发来的文本，并按 Magpie 的隐私协议（`privacyRules`，旧版本走 `privacyModels`）返回 UTF-8 字节偏移。

旧版 `privacyModels` 模式需要 Magpie v0.1.4753 或更新版本；`privacyRules` 模式需要包含规则包支持的 Magpie 版本（[yetone/magpie#10262](https://github.com/yetone/magpie/issues/10262)）。

## 安装

按包名安装：

```sh
magpie plugin add magpie-privacy-cn
```

也可以在 Magpie 的 **Plugins → Install** 中填入 `magpie-privacy-cn`。

### 支持 `privacyRules` 的 Magpie

支持 `magpie.privacyRules` 的 Magpie 会把本包作为规则包加载。在 **Settings → Privacy** 先打开 **「脱敏个人信息」**，再开启 **Silencer** 分组，并按需打开里面的具体分类即可；打开分组总开关会一次启用全部分类，也可以只开需要的几项。规则包仅在「脱敏个人信息」开启时运行。不需要配置 weights 路径，也不需要选择本地模型。

### 旧版 Magpie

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

已发布到 npm：`magpie-privacy-cn`；并已收录到 Magpie 社区插件列表（[magpie-community/plugins#2501](https://github.com/magpie-community/plugins/pull/2501)），展示名称为 **Silencer**。

Magpie 的插件 registry 现在有 `privacy` 分类，因此在 Magpie v0.1.6493 或更新版本中，条目会显示在 **Privacy** 下（[yetone/magpie#10170](https://github.com/yetone/magpie/issues/10170)）。包本身没有 `main` 或 `exports`，Magpie 只会把它用于 **Settings → Privacy** 的隐私功能。它同时声明了 `magpie.privacyRules` 和 `magpie.privacyModels`：新版 Magpie 使用规则包，旧版回退到本地模型。

## 重要限制

在 `privacyModels` 模式下，Magpie 的隐私模型是“当前选中的本地模型”，不是额外的并集；选中本插件后，它会替代当前被选中的神经网络模型。在 `privacyRules` 模式下，每个分类都是「脱敏个人信息」下的独立开关。本插件是确定性规则检测器，不负责自由文本中的姓名、地址识别。Magpie 自己的脱敏规则仍然运行，并且可能优先于插件返回的 span。插件专注补齐 Magpie 内置规则未覆盖的场景，不重复实现 API 密钥、通用密码、银行卡、普通护照和中国大陆手机号。香港身份证号在无括号时需要明确标签；台湾证件支持国民身份证号（1/2）与新式居留证统一证号（8/9）。

旧版 `privacyModels` 模式下，Magpie 要求 `private_email` 的 span 以 ASCII 字节开头。本插件因此把包含中文的邮箱整体作为 `private_address` 上报，确保内容被遮蔽，但界面占位符会显示为 `ADDRESS`；`privacyRules` 模式下则上报为 `EMAIL_CN`。

旧版 `privacyModels` 回退是尽力而为：旧版 Magpie 会用神经网络模型的后置校验过滤 span，可能丢弃 OTP/CVV、VIN、IMEI、ICCID、QQ、微信、出入境证件等新增类型。需要完整规则集请使用 `privacyRules`。

## 输出标签

| 类型 | `privacyRules` 标签 | 旧版 `privacyModels` 映射（尽力而为） |
| --- | --- | --- |
| 统一社会信用代码 | `USCC` | `account_number` |
| 身份证 | `ID_CARD` | `account_number` |
| 香港身份证 | `HKID` | `account_number` |
| 台湾身份证 / 新式居留证 | `TW_ID` | `account_number` |
| 中国大陆车牌 | `PLATE` | `account_number` |
| 座机 | `LANDLINE` | `private_phone` |
| 中文邮箱 | `EMAIL_CN` | `private_address` |
| 车架号 VIN | `VIN` | `account_number` |
| IMEI | `IMEI` | `account_number` |
| ICCID / SIM 卡号 | `ICCID` | `account_number` |
| 验证码 | `OTP` | `secret` |
| 银行卡安全码 CVV/CVC | `CVV` | `secret` |
| 微信号 | `WECHAT_ID` | `account_number` |
| QQ 号 | `QQ` | `account_number` |
| 出入境证件 | `TRAVEL_DOCUMENT` | `account_number` |

## 支持平台

包内带有 macOS、Linux、Windows 的 amd64 / arm64 二进制。macOS 和 Linux 上 `bin/detect` 是 POSIX shell 启动器，会执行同目录下对应平台的二进制；Windows 上 Magpie 会把 `bin/detect` 解析为 `bin/detect.exe`，那是 x64 构建，Windows on ARM 通过 x64 模拟运行。不依赖 Node、Bun 或 Python 运行时。

Magpie 的本地规则检查（插件页面上的「在它的文件里发现」）会把编译后的可执行文件标为「程序文件」警告。由于包内带有所有平台的构建，每台电脑上都会列出这七个可执行文件——`bin/detect.exe` 和六个 `magpie-privacy-cn-*` 二进制。它标出的格式（Mach-O、ELF、Windows）取自文件的真实文件头，不是误判；这项检查读不了编译后的代码，只是把无法检查的文件列出来。对本插件来说这是预期内的提示，不代表检查未通过。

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
