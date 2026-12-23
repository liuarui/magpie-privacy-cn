# Silencer · Magpie 本地脱敏插件

安装这个 Magpie 脱敏插件，在提示词发送给 AI 前自动遮住敏感内容：证件、手机号、验证码、API 密钥、加密钱包、私钥和助记词。在 **设置 → 隐私** 打开需要的分类。检测器离线运行，处理完即丢弃输入。[English](README.md) · [更新记录](CHANGELOG.md) · [npm](https://www.npmjs.com/package/magpie-privacy-cn)

## 安装与更新

1. 在 **插件 → 发现** 搜索 `magpie-privacy-cn`，安装并启用。已安装的用户在 **插件 → 已安装** 中检查更新，点击 **更新**。
2. 进入 **设置 → 隐私**，打开 **脱敏个人信息**。要保护密钥时，也打开 **脱敏密钥**。
3. 在 **Silencer** 分组打开所需分类，例如 **居民身份证号**、**车牌号**、**加密钱包地址** 或 **加密私钥**。打开分组总开关会启用全部分类。插件分类默认关闭。

插件会扫描提示词和请求字段中的已验证敏感片段。仅出现「钱包」「私钥」「系统提示词」等普通文字不会触发脱敏；地址、密钥或助记词必须符合严格格式，并满足必要的链或密钥上下文。

以上步骤适用于 [Magpie v0.1.6690 起](https://github.com/yetone/magpie/issues/10262#issuecomment-7853236495) 和插件 v0.2.0 起，无需配置路径或切换本地模型。从旧版的本地模型切换到规则时，需手动开启分类。商城搜不到时，可用 `magpie plugin add magpie-privacy-cn` 安装。

## 验证与查看记录

- **试一试**　在 **设置 → 隐私** 打开 **车牌号**，在 **试一试** 输入 `车辆 粤B12345`。预览会替换车牌，不会新增脱敏记录。
- **查看请求**　在 **观测 → 脱敏 → 按请求** 点开一条记录。列表最多显示三类，`+N` 表示还有 N 类。详情里可查看各项的识别来源。
- **识别来源**　Magpie v0.1.6723 会将「居民身份证号」显示为「身份证号」，内置规则和插件可能合并计数。[查看上游进展](https://github.com/yetone/magpie/issues/10700)
- **查找开关**　从插件 v0.2.2 起，在 **设置** 中搜索记录里的英文标签就能找到对应分类，例如 `PLATE` 对应「车牌号」，`OTP` 对应「验证码」。

## 旧版 Magpie（v0.1.4753 至 v0.1.6689）

旧版通过本地模型加载插件，会替换当前模型，部分分类可能被模型过滤器忽略。

1. 打开 **设置 → 关于 → 配置目录**，进入 `plugins/node_modules/magpie-privacy-cn/weights`，复制这个文件夹的完整路径。
2. 打开 **插件 → 已安装 → Silencer → 选项**，把示例中 `path` 的值换成刚复制的路径，点 **保存**。保留双引号，Windows 路径用正斜杠 `/`。
3. 回到 **设置 → 隐私 → 用本地模型查找**，点击当前模型名，选择 **Silencer**，点 **开启**。

**选项示例**（请把 `path` 换成第 1 步复制的路径）

```json
{
  "models": [{
    "id": "cn-v1",
    "name": "Silencer",
    "path": "/Users/alex/.config/magpie/plugins/node_modules/magpie-privacy-cn/weights",
    "minScore": 0.5
  }]
}
```

Windows 示例为 `C:/Users/alex/.config/magpie/plugins/node_modules/magpie-privacy-cn/weights`。路径必须是本机已存在的绝对路径，以 `weights` 结尾。

升级后若旧模型显示「不可用」，可另选本地模型或关闭「用本地模型查找」。

## 识别范围

| 类别 | 支持的内容 |
| --- | --- |
| 证件与企业 | 大陆、香港、台湾身份证件，出入境通行证，统一社会信用代码 |
| 联系方式 | 座机、中文邮箱、微信号、QQ 号和群号 |
| 车辆与设备 | 车牌、车架号（VIN）、IMEI、ICCID |
| 验证与支付 | 验证码、银行卡安全码（CVV/CVC） |
| API 密钥与令牌 | GitHub、Sub2API、GitLab、npm、OpenAI、Anthropic、OpenRouter、DeepSeek、Google、Hugging Face、Stripe 等常见格式 |
| 加密钱包与密钥 | 校验 Bitcoin、Litecoin、Dogecoin、Tron、XRP、Tezos、Algorand、Stellar 和 Bech32 地址；识别带上下文的 Ethereum/EVM、Solana、TON、Aptos、Sui、NEAR、Monero 地址；支持 WIF、扩展私钥、明确标注的十六进制私钥、Stellar secret key、Solana keypair 数组和助记词 |

Sub2API 支持默认密钥和管理员密钥。自定义密钥可写成 `SUB2API_API_KEY=…`。Magpie 内置规则也可能命中同一密钥。

带校验位的地址可以不写标签直接识别。没有校验位的格式（例如全小写 EVM 地址或 Solana 公钥）必须在附近出现链名称或钱包上下文，以降低误判。十六进制私钥和助记词始终要求明确的私钥或助记词标签。

## 为什么提示 7 个「程序文件」？

安装包包含 macOS、Linux、Windows 各两种架构（amd64、arm64）的 6 个检测程序，另有 Windows 入口 `bin/detect.exe`（x64 版本的副本）。Magpie 按文件头列出所有平台的程序。可用 `bin/SHA256SUMS` 校验文件，通过 npm provenance 查看构建来源。

## 开发

```sh
npm test
npm run build
npm run check
npm run check:install
```

[发布工作流](.github/workflows/release.yml) 从版本标签构建并发布。许可证为 [MIT](LICENSE)。
