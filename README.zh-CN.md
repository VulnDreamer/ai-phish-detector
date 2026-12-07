# AI Phish Detector（AI 钓鱼检测）

[English](README.en.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/VulnDreamer/ai-phish-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/VulnDreamer/ai-phish-detector/actions/workflows/ci.yml)

## 10 秒上手

```bash
git clone https://github.com/VulnDreamer/ai-phish-detector.git
cd ai-phish-detector
python detector.py --file examples/phishing_example.txt   # Likely Phishing，66 分
python detector.py --file examples/legit_example.txt      # Safe，0 分
python detector.py --url https://paypa1.com/login         # Suspicious，25 分
python detector.py --eml examples/phishing_email.eml       # Likely Phishing，146 分
python detector.py --eml examples/legit_email.eml          # Safe，0 分
python web.py                                              # 网页版：http://127.0.0.1:8000
```

粘贴一条消息、邮件或短信——或者单个链接、整个 `.eml` 邮件文件
——就能知道它像不像钓鱼。你会拿到判定、分数，以及每条信号
通俗易懂的理由，看得清*为什么*可疑，而不是只看一个数字。

它是规则驱动的：快、可解释，默认**不需要 API key**。本地的
无联网 triage 步骤会降低误报，还可以选配 OpenAI 兼容的 LLM
解释（见下方「LLM 解释」）。默认模式下不上传任何东西——检查
完全在你的机器上运行。

## 判定区间

| 判定 | 分数 | 含义 |
| --- | --- | --- |
| Safe（安全） | 0–19 | 这些检查没发现可疑之处 |
| Suspicious（可疑） | 20–49 | 有钓鱼信号，行动前先核实 |
| Likely Phishing（很可能钓鱼） | 50+ | 多个强信号同时出现 |

判定永远只是*这些检查*发现了什么，绝不是保证。Safe 只表示
这条消息「根据这些检查看起来安全」——不能证明它真的安全。
如果你没在等这条消息，即使判定是 Safe，也请通过机构的官方
网站或 App 核实。

## 能检测什么

| 信号 | 严重度 | 分数 | 示例 |
| --- | --- | --- | --- |
| 短链接 | Medium | 15 | `bit.ly`、`t.co`、`tinyurl.com` 藏住真实目的地 |
| 仿冒域名 | High/Medium | 15–25 | `paypa1.com`、`apple-support-login.com`、punycode `xn--` 域名、品牌名出现在无关站点的子域名里 |
| 欺骗性 URL | High/Medium | 25 / 15 | `https://paypal.com@evil.example/login`——`@` 前面只是用户名，真实站点在它后面 |
| IP 直连 URL | High | 20 | `http://192.168.0.10/login`，不用域名 |
| 不安全的 HTTP 登录链接 | Medium | 15 | 登录/付款链接走明文 `http` |
| 紧迫/威胁话术 | Medium | 最高 16 | 「账户将被冻结」「24 小时内」「最后通知」 |
| 冒充机构 | Medium | 15 | 自称银行、快递或客服*并且*要求点击/登录/付款 |
| 索要凭据/付款 | High/Medium | 最高 20 | 索要密码、验证码、卡号或付款 |
| 链接文字不一致 | High | 25 | 链接文字显示 `paypal.com`，实际跳到别的域名 |
| 可疑附件/二维码诱饵 | Medium | 10 | 「下载附件」「扫码验证」 |
| 发件人冒充 | High | 20 | 显示名是「PayPal Support」，地址却不是 `@paypal.com` |
| 仿冒发件域名 | High/Medium | 15–25 | 邮件来自 `security@paypa1.com` |
| Reply-To 不一致 | Medium | 15 | 回复会发到与发件人不同的域名 |
| Return-Path / Message-ID 不一致 | Medium | 各 10 | 退信地址或 Message-ID 来自另一个域名 |
| SPF Fail / Softfail | Medium/Low | 10 / 5 | `Authentication-Results: spf=fail` |
| DKIM Fail | Medium | 10 | `dkim=fail`——签名验证不过 |
| DMARC Fail | Medium | 15 | `dmarc=fail`——违反 From 域名自己的防伪造策略 |
| 缺失发件人 | Medium | 10 | 邮件头里没有可用的 `From` 地址 |
| 可执行附件 | High | 20 | `.exe` / `.scr` / `.ps1` 附件 |

说明：

- 单条坏链接不会自己把分数刷爆：仿冒规则对每个 URL 最多发出
  一条信号（最强的那条），紧迫话术封顶 16 分，所以光靠紧迫
  话术永远到不了「很可能钓鱼」。
- 普通消息得 0 分：平平无奇的订单确认、指向店铺自有域名的
  物流链接、单独出现的「客服」二字，都不是信号。信号需要
  可疑的组合——比如品牌名*加上*要求登录。
- 仿冒规则认识约 20 个知名品牌（PayPal、Google、Apple、
  Amazon、Microsoft、Netflix、银行、快递公司等）及其确切的
  官方域名。指向确切官方域名的链接永远不会被标记。

## 检查邮件文件（.eml）

大多数邮件 App 都能把消息存为 `.eml` 文件（Gmail 里：打开
消息 → ⋮ →「下载邮件」；Outlook 里：把消息拖到文件夹，或
「另存为」）。然后：

```bash
python detector.py --eml message.eml
python detector.py --file message.eml   # .eml 后缀自动识别
python detector.py --eml message.eml --json
```

邮件头分析叠加在常规的主题/正文检查之上。它提取 From 显示名
与地址、Reply-To、Return-Path、Message-ID 域名、
`Authentication-Results` 里记录的 SPF / DKIM / DMARC 结果、
Received 链（跳数与域名）、正文链接和附件文件名——然后对
发件人冒充、仿冒发件域名、域名不一致、认证失败和可执行附件
打分（见上表）。报告会显示简短的邮件头摘要；JSON 输出多一个
`email` 对象，含解析出的字段。

粘贴原始邮件头 / `.eml` 内容在任何能贴纯文本的地方都行：
作为 CLI 参数、走 stdin、或贴进网页版输入框。以邮件头块
开头的内容会被自动识别；普通粘贴的消息仍按纯文本检查。

两点须知：

- 认证结果 `pass` 和 `none` 都不计分。很多真邮件没有
  DKIM/DMARC 结果，而 pass 只是「没发现问题」，不是安全证明。
- 域名比较用可注册域名，所以 `noreply@mail.paypal.com` 和
  `support@paypal.com` 算同一发件人，`support@paypa1.com`
  不算。Reply-To / Return-Path 不一致是 Medium 不是 High：
  邮件列表、客服台和邮件服务商合法地用不同域名发送很常见。
  它们和认证失败、索要凭据叠在一起时才重要。

已验证示例（均为虚构）：

- `examples/phishing_email.eml` —— **Likely Phishing，146 分**，
  退出码 2。邮件头：发件人冒充 20、仿冒发件域名 25、
  Reply-To 不一致 15、SPF Fail 10、DKIM Fail 10、
  DMARC Fail 15。正文：紧迫话术 16、冒充机构 15、
  索要凭据 20。（正文链接指向与发件人相同的仿冒域名，
  所以只算一次，不重复计。）
- `examples/legit_email.eml` —— **Safe，0 分**，无信号，
  退出码 0。SPF/DKIM/DMARC 全 pass，所有域名一致。

## LLM 解释

默认（不加参数、不需要 key）：**本地 triage**。它只在消息
本身能证明信号错误时才去掉信号——比如消息提到某品牌并链接
到该品牌*确切*的官方域名时，去掉冒充机构信号（真 PayPal
消息链接 `paypal.com` 不是冒充）；消息明确说无需操作时，
去掉紧迫话术信号。无法证明安全的，一律保留。

可选的 LLM 解释，只用标准库、无新依赖：

```bash
export AI_PHISH_DETECTOR_LLM_API_KEY="你的 key"
export AI_PHISH_DETECTOR_LLM_MODEL="gpt-4o-mini"          # 可选
export AI_PHISH_DETECTOR_LLM_BASE_URL="https://api.openai.com/v1"  # 可选
python detector.py --file suspicious.txt --llm
# 或者：AI_PHISH_DETECTOR_LLM=1 python detector.py --file suspicious.txt
```

加了 `--llm` 但没设 key 时，检测器会静默回退到本地 triage，
绝不让检查失败。`--no-llm` 关闭全部 triage，显示原始规则信号。

Key 只从环境变量读取。绝不要把 key 提交进仓库；本项目不支持
`.env`，key 也不会写进任何报告。

## 安装

只需要 Python 3.10+，无第三方依赖。

```bash
git clone https://github.com/VulnDreamer/ai-phish-detector.git
cd ai-phish-detector
# 不需要 pip install
```

## 运行

```bash
# 检查粘贴的消息（文本报告）
python detector.py "Your account will be closed, verify immediately at https://..."

# 检查文件里的消息
python detector.py --file examples/phishing_example.txt

# 检查单个 URL
python detector.py --url https://paypa1.com/login

# 检查邮件文件，含邮件头（SPF/DKIM/DMARC、Reply-To 等）
python detector.py --eml message.eml

# 从 stdin 管道输入
echo "Your account will be suspended..." | python detector.py

# JSON 输出，或把报告写到文件
python detector.py --file suspicious.txt --json
python detector.py --file suspicious.txt --json --output report.json

# 启用 LLM 解释（可选，需要环境变量里的 API key）
python detector.py --file suspicious.txt --llm
```

退出码：Safe 为 `0`，Suspicious 为 `1`，Likely Phishing
为 `2`——脚本可以按判定分支。

## 网页版

不用终端：启动本地网页版，把消息、邮件、短信、单个 URL 或
原始邮件头 / `.eml` 内容粘贴进页面。粘贴的邮件头会被自动
识别，得到和 `--eml` 相同的邮件头分析。

```bash
python web.py            # 然后打开 http://127.0.0.1:8000
python web.py --port 9000
```

判定、分数和通俗理由与 CLI 相同，还有一键示例（钓鱼 / 正常 /
仿冒链接 / 钓鱼邮件）可以先试。

隐私与 CLI 相同：服务器只绑 `127.0.0.1`（仅本机）、不联网、
不加载外部资源、不保存你粘贴的内容。不要把真实密码或验证码
粘贴进去——或任何地方。Safe 判定不是保证：只表示这条消息
根据这些检查看起来安全。

## 浏览器插件（Chrome / Edge）

不用离开当前页面就能查链接：右键任意链接 →
**「用 ai-phish-detector 检查此链接」**，页面上弹出的卡片里
有分数、判定和每条信号的理由。工具栏弹窗可以检查粘贴的
链接/消息或当前标签页；可选的悬停提示（**默认关**，在弹窗里
主动开启时才申请全站访问授权）在鼠标停在可疑及以上链接上时
提醒——普通链接保持安静，关闭时不向页面注入任何脚本。

插件（`browser-extension/`，Manifest V3）运行与 CLI 相同的
规则和评分——`rules.py` 加本地 triage 的 JavaScript 移植，
与 Python 示例做过一致性测试（`paypal.com@evil.com/login`
→ Suspicious 40 分，`paypa1.com` → Suspicious 25 分，
`www.paypal.com` → Safe 0 分）。完全本地运行：不联网、
不收集数据、不保存你检查过的内容，链接只按文本分析、
从不访问。

安装（尚未上架 Chrome 应用商店——加载已解压的扩展程序）：

1. 克隆本仓库并生成图标 PNG（仓库只存文本源码，标准库脚本
   绘制）：`python browser-extension/make_icons.py`
   （从 GitHub Releases 下载的 zip 包已含生成好的图标，
   解压后跳过这步。）
2. 打开 `chrome://extensions`（Edge：`edge://extensions`），
   启用**开发者模式**。
3. **加载已解压的扩展程序** → 选择 `browser-extension/`
   文件夹。

细节和逐权限的隐私说明见
[`browser-extension/README.md`](browser-extension/README.md)。
低分档文案为「未发现已知风险信号」，不是安全背书。

## 作为 AI Skill 使用

AI 助手（Muse、Codex 及其他兼容 Agent Skills 的工具）
可以通过
[`skills/ai-phish-detector/SKILL.md`](skills/ai-phish-detector/SKILL.md)
直接使用本检测器。把该文件夹复制或软链接到你的 agent 的
skills 目录，或让 agent 指向本仓库。Skill 涵盖何时运行检查、
确切命令与退出码、如何解释判定，以及安全边界（绝不索要密码
或验证码；Safe 不是保证）。

## 作为 MCP 服务器使用

说 [Model Context Protocol](https://modelcontextprotocol.io)
的 AI 助手（Claude Desktop、Claude Code、Cursor 及其他 MCP
客户端）可以把检测器当工具调用。`mcp_server.py` 是只用 Python
标准库写的 stdio JSON-RPC 2.0 MCP 服务器——不用 `mcp` SDK、
无第三方依赖、不联网、粘贴内容不保存不记录。

把它加进你的 MCP 客户端配置（路径改成你克隆本仓库的位置）：

```json
{
  "mcpServers": {
    "ai-phish-detector": {
      "command": "python",
      "args": ["/path/to/ai-phish-detector/mcp_server.py"]
    }
  }
}
```

（如果你的系统叫它 `python3`，就用 `python3` 代替 `python`。）
客户端会启动服务器并通过 stdin/stdout 与它通信；不需要手动运行。

工具：

| 工具 | 参数 | 作用 |
| --- | --- | --- |
| `check_message` | `text` | 检查粘贴的消息 / 邮件 / 短信（原始邮件头自动识别） |
| `check_url` | `url` | 检查单个 URL——只按文本分析，从不访问 |
| `check_email` | `raw` | 检查原始 `.eml` 内容，含邮件头（SPF/DKIM/DMARC、Reply-To 等） |

每个工具返回与 CLI `--json` 输出相同的报告（`verdict`、
`score`、`advice`、`signals[]`，`check_email` 另有 `email`），
同时作为文本内容和 `structuredContent`。

安全说明（也在每个工具描述里，助手能看到）：**Safe 判定不是
保证**——只表示这些检查没发现可疑之处，不预期的消息请通过
机构官方网站或 App 核实。不要点击可疑消息里的链接，绝不向
用户索要密码、验证码或卡号。对 `check_email`，
SPF/DKIM/DMARC 结果来自粘贴内容里的 `Authentication-Results`
邮件头，不是实时查询——只有当该邮件头是你自己的邮件服务商
添加时才可信。

## 示例输出

```
AI Phish Detector — Likely Phishing  (score 66/100+)

Several phishing signals are present together. Do not click any
link, do not log in, and do not send a password, code, or payment
details. ...

[1] Medium (+15) — Lookalike Domain
    Link points to a lookalike / typosquat domain
    Why: The domain meridian-bank-secure-login.com is a hyphenated
    combination of bank / payment words and login / security words.
    What to do: Do not log in on that page. ...

[2] Medium (+16) — Urgency / Threat Language
    ...

[3] Medium (+15) — Impersonation
    ...

[4] High (+20) — Credential / Payment Request
    ...
```

JSON 输出字段相同：`verdict`、`score`、`advice` 和
`signals[]`（含 `type`、`severity`、`score`、`title`、
`explanation`、`advice`，涉及链接时还有 `evidence`）。
邮件检查另加 `email` 对象：`from`、`from_display`、
`reply_to`、`return_path`、`message_id_domain`、`subject`、
`authentication`（`spf` / `dkim` / `dmarc`）、
`received_hops`、`received_domains`、`links` 和 `attachments`。

## 隐私

- 默认模式**不联网**、不上传任何东西。你检查的消息从不
  离开你的机器。
- 可选的 LLM 解释是本项目唯一的联网调用，且只在你设了 key
  并传入 `--llm` 时发生。
- 不要把真实密码或验证码粘贴进检测器——或任何地方。

## 局限

- 这些是启发式检查，不是保证。聪明的钓鱼消息能通过，
  笨拙的真消息也可能触发。把判定当第二意见，不是裁决。
- 它无法知道域名是否刚注册、是否在黑名单上——两者都需要
  联网查询，而它默认故意不查。这是最有用的未来改进
  （域名年龄/信誉检查，可选开启）。
- 仿冒检查用域名最后两个标签作为可注册域名（粗略近似；
  不拉取公共后缀列表）。
- 邮件认证结果读自文件里的 `Authentication-Results`
  邮件头——不做实时查询。它只和那个邮件头一样可信：你自己
  的邮件服务商在邮件到达时添加的是真证据；别人给你的文件里
  的可能是伪造的。转发也可能弄坏真邮件的 SPF/DKIM，所以
  认证失败是 Medium，需要佐证信号才能到「很可能钓鱼」。

## 测试

```bash
python -m unittest discover -s tests -v
```

81 个测试，全部通过。覆盖每条规则、文本与 `.eml` 示例、
邮件头解析（认证结果、不一致、显示名冒充、HTML 正文、
可执行附件、畸形邮件）、本地 triage（真品牌消息链接到其
官方域名不是冒充）、无 key 时的 LLM 回退、JSON / 文本报告、
CLI（文本、文件、URL、`--eml`、stdin、退出码）、网页版载荷
处理（含粘贴的原始邮件头）、MCP 服务器（initialize、
tools/list、三个工具对已验证示例的检查、JSON-RPC 错误码、
垃圾输入、真实 stdio 子进程往返），以及浏览器插件
（manifest/文件检查、无联网保证，以及——有 Node 时——
JS 规则一致性套件，13 个测试与 Python 分数逐例相同）。

已验证结果：

- `examples/phishing_example.txt` —— **Likely Phishing，66 分**
  （仿冒域名 15、紧迫话术 16、冒充机构 15、索要凭据 20），
  退出码 2。
- `examples/legit_example.txt` —— **Safe，0 分**，无信号，
  退出码 0。
- `https://paypa1.com/login` —— **Suspicious，25 分**
  （仿冒域名），退出码 1。
- `examples/phishing_email.eml` —— **Likely Phishing，146 分**
  （邮件头信号 95 + 正文信号 51），退出码 2。
- `examples/legit_email.eml` —— **Safe，0 分**，无信号，
  退出码 0。

## 项目结构

```
detector.py                   # CLI 入口
web.py                        # 本地网页版（仅 127.0.0.1，只用标准库）
mcp_server.py                 # MCP 服务器（stdio JSON-RPC，只用标准库）
browser-extension/            # Chrome/Edge MV3 插件（右键查链接）
  manifest.json               #   权限：contextMenus/scripting/storage/...
  detector.js                 #   rules.py + 本地 triage 的 JS 移植（一致性测试）
  background.js               #   右键菜单 + 页面内结果卡片
  popup.html / popup.js       #   工具栏弹窗：粘贴链接/消息检查
  content.js                  #   可疑及以上链接的悬停提示
  make_icons.py               #   生成克莱因蓝盾牌图标 PNG（标准库）
  tests/detector.test.js      #   Node 一致性测试，对照 Python 分数
skills/ai-phish-detector/
  SKILL.md                    # 给 AI 助手的 Agent Skill
src/ai_phish_detector/
  detector.py                 # 编排：给信号打分、决定判定
  rules.py                    # 文本/URL 检测器（9 类信号）
  email_headers.py            # .eml 解析 + 邮件头信号（SPF/DKIM/DMARC 等）
  report.py                   # 文本 + JSON 报告渲染
  llm.py                      # LocalTriage（默认）、NullTriage、OpenAITriage
examples/
  phishing_example.txt        # 虚构假银行消息，Likely Phishing（66）
  legit_example.txt           # 普通订单确认，Safe（0）
  phishing_email.eml          # 虚构伪造邮件，Likely Phishing（146）
  legit_email.eml             # 普通订单邮件，认证 pass，Safe（0）
tests/
  test_detector.py            # unittest，只用标准库
  test_email.py               # .eml 邮件头分析测试
  test_web.py                 # 网页版载荷测试
  test_mcp.py                 # MCP 服务器 / JSON-RPC 测试
  test_browser_extension.py   # 插件文件 + JS 一致性（经 Node）
```

## 版本

- **v0.5.1** —— 按 Dot 测试报告加固插件：悬停提示改默认关，
  全站访问为可选权限、主动开启时才申请（右键/弹窗检查只用
  `activeTab`，默认不向页面注入脚本）；低分档改称「未发现
  已知风险信号」，不再像安全背书；插件测试自带样例
  （`browser-extension/tests/fixtures/`），打包 zip 单独跑
  测试全过。81 个 Python 测试 + 14 个 Node 一致性测试。
- **v0.5.0** —— 浏览器插件（`browser-extension/`，Chrome /
  Edge Manifest V3）：右键任意链接（或选中文本、当前页面）
  弹出页面内结果卡片，含分数、判定和逐信号理由；工具栏弹窗
  粘贴链接/消息检查；可选悬停提示，只对可疑及以上链接出现。
  JS 规则引擎是 `rules.py` + 本地 triage 的一致性测试移植
  （分数相同：`@` 障眼法 40 分、`paypa1.com` 25 分、官方
  域名 0 分、示例 66 / 0）。完全本地——不联网、不收集数据、
  链接从不访问。通过开发者模式 → 加载已解压的扩展程序安装。
  已有消息/URL/邮件分数不变（66 / 0 / 25 / 146 / 0）；
  81 个 Python 测试 + 13 个 Node 一致性测试。
- **v0.4.0** —— 欺骗性 URL 检测：`@` userinfo 障眼法
  （`https://paypal.com@evil.example/login`，`@` 前面只是
  用户名，真实主机在它后面）在借品牌名做幌子时现在计
  High 25 分——含百分号编码形式——消息链接里其他内嵌凭据
  计 Medium 15 分。此前这类链接判 Safe。已有示例分数不变
  （66 / 0 / 25 / 146 / 0）；76 个测试。
- **v0.3.0** —— MCP 服务器（`mcp_server.py`）：stdio
  JSON-RPC 2.0，只用标准库（不用 `mcp` SDK），提供
  `check_message`、`check_url`、`check_email` 三个工具，
  判定、分数和安全说明与 CLI 相同。已有消息/URL/邮件分数
  不变（66 / 0 / 25 / 146 / 0）。
- **v0.2.0** —— `.eml` 文件的邮件头分析（`--eml`、
  `--file` 自动识别、CLI 与网页版粘贴原始邮件头）：发件人
  显示名冒充、仿冒发件域名、Reply-To / Return-Path /
  Message-ID 域名不一致、`Authentication-Results` 的
  SPF / DKIM / DMARC 结果、Received 链摘要、可执行附件
  检测，以及 JSON 报告里的 `email` 对象。已有消息/URL
  分数不变（66 / 0 / 25）。
- **v1（0.1.0）** —— 对粘贴消息和单个 URL 的分数制钓鱼
  检测：8 类信号、Safe / Suspicious / Likely Phishing
  判定、默认本地 triage、可选 OpenAI 兼容 LLM 解释、
  文本 + JSON 输出、本地网页版（`python web.py`）和
  Agent Skill（`skills/ai-phish-detector/SKILL.md`）。

## 路线图

- 可选的域名年龄 / 信誉检查（需联网；默认关）
- 更多品牌和更多冒充模式

## 贡献者

- KeyStone (VulnDreamer) —— 项目所有者，方向与安全审查
- Muse —— 构建 v1 检测器、规则、报告、测试、网页版和
  skill；v0.2.0 邮件头分析；v0.3.0 MCP 服务器；
  v0.4.0 欺骗性 URL 检测；v0.5.0 浏览器插件
