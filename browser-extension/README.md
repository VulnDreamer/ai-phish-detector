# ai-phish-detector 浏览器插件（Chrome / Edge，Manifest V3）

不用打开终端、不用复制粘贴到别的网站：在网页上**右键任何链接**
就能查它像不像钓鱼链接，分数、判定和逐条理由直接弹在页面上。

## 功能

- **右键检查链接**：右键链接 →「用 ai-phish-detector 检查此链接」，
  结果卡片显示分数、判定（安全 / 可疑 / 很可能钓鱼）和每条信号的
  理由与建议；工具栏图标同时显示分数徽章。
- **右键检查选中文本 / 当前页面链接**：选中一段短信或邮件文字右键
  即可整段检查；空白处右键可查当前页面自身的链接。
- **工具栏弹窗**：点插件图标，粘贴链接或整条消息即查；也能一键
  检查当前页面链接，附三个示例（`@` 障眼法、paypa1、官网）。
- **悬停风险提示**（可在弹窗里关）：鼠标停在链接上时本地检查，
  **只在可疑（≥20 分）时**才弹出小提示，正常浏览不打扰。

检查规则与 Python 版完全一致（同一套信号与评分，含
`@`-userinfo 障眼法、仿冒/形近域名、短链接、IP 直连、http 登录页、
紧迫话术、冒充机构、索要密码/验证码、链接文字与实际地址不一致、
附件/二维码诱饵，并带本地 triage 降误报）：

| 输入 | 结果 |
| --- | --- |
| `https://paypal.com@evil.com/login` | 可疑，40 分 |
| `https://paypa1.com/login` | 可疑，25 分 |
| `https://www.paypal.com/login` | 安全，0 分 |

判定区间与 CLI 相同：0–19 安全、20–49 可疑、50+ 很可能钓鱼。
**Safe 不是保证**——只表示这些检查没发现问题；不是你预期的消息，
仍应通过官方 App / 官网核实。

## 安装（开发者模式加载）

插件尚未上架 Chrome 应用商店，用开发者模式加载本目录即可：

1. 克隆或下载本仓库，生成图标 PNG（仓库只存文本源码，图标由
   标准库脚本生成）：`python browser-extension/make_icons.py`
2. Chrome 打开 `chrome://extensions`（Edge 打开 `edge://extensions`）。
3. 打开右上角「开发者模式」。
4. 点「加载已解压的扩展程序」，选择仓库里的 `browser-extension/`
   文件夹。
5. 把插件图标固定到工具栏（可选）。更新代码后在扩展管理页点
   「重新加载」即可。

需要 Chrome / Edge 109 或更新版本（Manifest V3）。

## 隐私

- **纯本地运行**：规则引擎 `detector.js` 只做文本分析，
  **不联网、不收集数据、不保存你检查过的内容**，链接从不被访问。
- 权限说明：
  - `contextMenus`：右键菜单；
  - `scripting` + `activeTab`：把结果卡片显示在当前页面；
  - `storage`：只存「悬停提示开/关」这一个开关；
  - `notifications`：在无法注入卡片的页面（如浏览器设置页）
    用系统通知显示结果；
  - 站点访问（http/https）：悬停提示需要读取页面里链接的地址
    做本地检查，仅此而已，不读取页面内容、不上传任何东西。
- 不要把真实密码或验证码粘贴进弹窗——或任何地方。

## 开发 / 测试

规则引擎是 `src/ai_phish_detector/rules.py` + 本地 triage 的
JavaScript 移植，改规则时两边要同步。一致性测试（分数与
Python 版逐例相同）：

```bash
node --test browser-extension/tests/detector.test.js   # 13 tests
python -m unittest discover -s tests -v                # 含插件文件与一致性检查
```

文件：`manifest.json`（MV3）、`detector.js`（规则引擎）、
`background.js`（右键菜单 + 结果卡片）、`popup.html` / `popup.js`
（工具栏弹窗）、`content.js`（悬停提示）、`make_icons.py`
（生成克莱因蓝 `#002FA7` + 白 + 黑盾牌图标 PNG 到 `icons/`）。
