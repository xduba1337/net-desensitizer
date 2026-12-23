# Net-Desensitizer — 系统集成行业本地脱敏工具 SPEC（V1 MVP）

> **文档状态**：Ready for Orchestrator
> **目标平台**：Windows 10/11（兼容 macOS/Linux）
> **分发方式**：Git 仓库（跨主机 `git clone` / `git pull` 即用，敏感数据严格本地隔离）
> **运行约束**：100% 离线本地运行，零外部网络请求，零第三方重依赖

---

## 1. 背景与目标

### 1.1 业务痛点
系统集成工程师在借助外部 AI 审阅配置、排查故障、润色方案或整理纪要时，剪贴板/文本中高频包含客户 IP 与网段规划、宽带专线号、设备主机名、硬件序列号、拓扑互联描述以及网络设备认证密文。人工脱敏耗时易漏，简单打码（全部替换为 `***`）又会破坏路由下一跳、网段归属和接口对应关系，且处理完难以还原。

### 1.2 V1 MVP 范围（In Scope）
1. **剪贴板与多行文本双向流转**：一键读取剪贴板脱敏、复制结果，外部处理后再一键可逆还原。
2. **厂商配置规则**：**华为 VRP、华三 Comware 为主**，**思科 IOS / NX-OS 为备选开关**。
3. **保拓扑 / 保网段一致映射**：同项目多次脱敏共享映射表，保留 `/24` 网段归属与主机位关系，支持一键无损还原。
4. **防漏脱审计面板**：输出替换明细与可疑未脱敏残留词，支持一键加入项目词典重跑。
5. **本地图形界面**：浏览器打开 `http://127.0.0.1:<port>`，零构建步骤、零 CDN 外链。
6. **Git 跨机便携 + 敏感数据零泄露**：代码与内置规则可自由同步；项目词典、映射表、审计日志默认被 `.gitignore` 严格隔离。

### 1.3 非目标（Out of Scope for V1）
- 不接入任何本地或云端大模型（LLM）。
- V1 不解析 `.docx` / `.xlsx` / `.pptx` / `.vsdx`（但保留 `adapters/` 扩展接口给 V2/V3）。
- 不处理图片或截图 OCR。

---

## 2. 技术栈与界面方案

### 2.1 选型结论
**Python 3.10+ 标准库后端 + 单页原生 HTML/CSS/JS 前端**（双击 `start.bat` 启动本地服务并自动打开默认浏览器）。

**选型理由**：
- **零环境折腾**：仅依赖 Python 3.10+ 标准库（`http.server`、`json`、`re`、`ipaddress`、`pathlib`、`webbrowser`、`tkinter` 剪贴板兜底），另一台电脑 `git pull` 后**无需 `pip install`、无需 Node.js、无内网代理阻塞**。
- **界面交互强**：HTML/CSS 原生支持左右双栏对比、高亮 Span 悬浮看原值、可疑词一键加词典，远优于 Tkinter 原生控件。
- **扩展路径顺畅**：V2 扩展 `.docx`/`.xlsx`/`.vsdx` 时只需在后端新增适配器模块，前端零架构重写。

### 2.2 本地安全边界
- HTTP 服务**仅绑定 `127.0.0.1`**（默认端口 `18765`，被占用时自动递增找空闲端口），禁止绑定 `0.0.0.0`。
- 校验请求 `Host` 与 `Origin` 必须为本机回环地址，防止网页跨站访问本地接口。
- 前端禁止引用任何外部 CDN 字体、图标或 JS 库，确保断网环境 100% 正常渲染。

---

## 3. 仓库结构与 Git 隔离契约

```text
net-desensitizer/
├─ SPEC.md                        # 本规格文档
├─ README.md                      # 跨机安装与使用说明
├─ .gitignore                     # 强制隔离所有本地敏感数据
├─ start.bat                      # Windows 一键启动脚本（自动检查 Python 并拉起浏览器）
├─ run.py                         # 主入口（启动本地 HTTP 服务 + 打开浏览器）
├─ .githooks/
│  └─ pre-commit                  # 可选防误提交钩子（拦截 mapping / projects 文件）
├─ rules/
│  ├─ builtin_rules.json          # 内置规则（华为/华三/思科凭证与通用正则元数据）
│  └─ whitelist.json              # 白名单（掩码、组播、公开DNS、版本号模式）
├─ core/
│  ├─ __init__.py
│  ├─ models.py                   # 数据结构（RuleMatch, Span, MaskResult, RestoreResult）
│  ├─ mapper.py                   # 一致性映射器（保网段IP映射 + 碰撞避让 + 持久化/还原）
│  ├─ whitelist.py                # 白名单判定（含掩码/反掩码上下文识别）
│  ├─ vendor_rules.py             # 华为 VRP / 华三 Comware / 思科 IOS 上下文凭证与主机名规则
│  ├─ entity_rules.py             # IPv4/IPv6/MAC/BGP ASN/SN/电路号/手机号/邮箱/内网域名
│  ├─ engine.py                   # 主流水线编排（Pass 0 -> Pass 1 -> Pass 2 -> Pass 3 -> Audit）
│  └─ audit.py                    # 可疑残留词扫描器
├─ adapters/
│  ├─ __init__.py
│  └─ clipboard.py                # 本地剪贴板读写（Windows tkinter/ctypes 兜底）
├─ server/
│  ├─ __init__.py
│  └─ app.py                      # ThreadingHTTPServer REST API + 静态资源托管
├─ web/
│  ├─ index.html                  # 单页界面
│  ├─ styles.css                  # 本地样式（支持浅色/深色或清爽工程风）
│  └─ app.js                      # 交互逻辑（剪贴板/双栏高亮/还原/词典管理/审计面板）
├─ local_data/                    # 【Git 敏感隔离目录】
│  ├─ README.md                   # 说明目录用途（进 Git）
│  ├─ project.example.json        # 项目词典模板（进 Git，仅含假数据）
│  ├─ projects/                   # [IGNORED] 真实客户词典 <project_id>.json
│  └─ mappings/                   # [IGNORED] 真实映射表 <project_id>.mapping.json
└─ tests/
   ├─ test_ip_mapper.py           # 保网段映射、碰撞避让、掩码白名单测试
   ├─ test_huawei_vrp.py          # 华为 VRP 真实风格配置测试
   ├─ test_h3c_comware.py         # 华三 Comware 真实风格配置测试
   ├─ test_cisco_ios.py           # 思科 IOS 备选规则测试
   ├─ test_roundtrip.py           # 脱敏 -> 还原 100% 往返一致性测试
   └─ fixtures/                   # 脱敏构造的厂商模拟配置样本（仅假数据）
```

### `.gitignore` 强制规则
```gitignore
local_data/projects/
local_data/mappings/
local_data/audit/
*.mapping.json
__pycache__/
*.pyc
```

---

## 4. 核心引擎流水线与规则设计

处理必须严格按以下顺序执行，使用 **Span 区间占位防重叠机制**（已替换区间加锁，后续 Pass 不得二次篡改已替换文本）：

### Pass 0：白名单与掩码上下文保护
以下内容标记为 `PROTECTED`，不参与脱敏：
1. **标准子网掩码与反掩码（Wildcard Mask）**：
   - 点分十进制有效子网掩码（连续 1 后接连续 0，如 `255.255.255.0`、`255.255.255.252`、`255.255.248.0`）。
   - 反掩码（连续 0 后接连续 1，如 `0.0.0.255`、`0.0.0.3`、`0.0.0.0`），当其紧跟在 IPv4 之后或处于 `network` / `rule` / `acl` / `permit` / `deny` / `area` 上下文时保护。
2. **保留/特殊地址**：`0.0.0.0`、`127.0.0.1`、`255.255.255.255`、组播段 `224.0.0.0/24`（如 OSPF `224.0.0.5`/`224.0.0.6`、VRRP `224.0.0.18`）。
3. **公共 DNS 白名单（可配置）**：默认 `114.114.114.114`、`223.5.5.5`、`223.6.6.6`、`8.8.8.8`、`8.8.4.4`、`1.1.1.1`。
4. **软件/硬件版本号**：匹配 `V\d+R\d+C\d+(SPC\d+)?`（华为）、`R\d+P\d+`（华三），以及前缀紧邻 `ver|version|v\.?|release`（忽略大小写）的点分数字（如 `Version 7.1.070`、`v1.15.2.3`）。

### Pass 1：项目自定义词典（高优先、最长匹配）
每个项目对应 `local_data/projects/<project_id>.json`：
```json
{
  "id": "demo_bank",
  "name": "示例项目",
  "vendors": ["huawei", "h3c"],
  "ip_mode": "subnet_preserve",
  "mask_description": false,
  "one_way_secrets": false,
  "dictionary": [
    {"value": "XX银行北京数据中心", "category": "ORG"},
    {"value": "XX银行", "category": "ORG"},
    {"value": "BJ-CORE", "category": "HOST_PREFIX"},
    {"value": "张三", "category": "PERSON"},
    {"value": "BJ-DX-2026001", "category": "CIRCUIT"}
  ],
  "extra_whitelist": []
}
```
- 匹配时按 `len(value)` **降序**排列，防止短词截断长词。
- 替换格式：`[<CATEGORY>_<序号>]`，如 `[ORG_01]`、`[PERSON_01]`、`[CIRCUIT_01]`。

### Pass 2：厂商配置上下文规则（华为 / 华三为主，思科备选）

#### 2.1 设备主机名自动提取与联动
- 华为/华三：`^\s*sysname\s+(\S+)`
- 思科：`^\s*hostname\s+(\S+)`
- 匹配到主机名 `<NAME>` 后，生成映射 `DEV_01`（或 `SW_01`），并**将该 `<NAME>` 动态加入本次运行的词典**，确保下文提示符（`<BJ-Core-SW01>`、`[BJ-Core-SW01]`）与 `description` 中出现的同一主机名全部同步替换。

#### 2.2 华为 VRP 高危凭证规则（默认开启）
匹配到以下语法时，**保留命令关键字，仅替换敏感值部分**为 `[SECRET_01]`（若含用户名则替换为 `[USER_01]`）：
- `local-user <USER> password (irreversible-cipher|cipher|simple) <SECRET>`
- `set authentication password (cipher|simple) <SECRET>`
- `super password (?:\d+\s+|level\s+\d+\s+)?(cipher|simple) <SECRET>`
- `snmp-agent community (read|write) (?:(cipher|simple)\s+)?<SECRET>`
- `snmp-agent usm-user .*?(?:auth-mode|privacy-mode)\s+\S+\s+(?:cipher|simple)?\s*<SECRET>`
- `pre-shared-key (?:(cipher|simple)\s+)?<SECRET>`
- `(?:radius-server|hwtacacs-server) shared-key (?:(cipher|simple)\s+)?<SECRET>`
- `authentication-mode (?:md5|hmac-sha256|sha256|simple)\s+(?:\d+\s+)?(?:cipher|plain|simple)?\s*<SECRET>`
- `ppp pap local-user <USER> password (?:cipher|simple)\s+<SECRET>`
- `ppp chap user <USER>` / `ppp chap password (?:cipher|simple)\s+<SECRET>`
- `ftp|sftp|ssh` 及通用 `password (irreversible-cipher|cipher|simple) <SECRET>` 兜底。

#### 2.3 华三 Comware (V5/V7) 高危凭证规则（默认开启）
- `local-user <USER>`（可选脱敏用户名，默认对非 `admin/root/manage` 外的自定义账号脱敏或提供开关）
- `password (hash|cipher|simple) <SECRET>`
- `super password (?:level\s+\d+\s+)?(hash|cipher|simple) <SECRET>`
- `snmp-agent community (read|write) (?:(cipher|simple)\s+)?<SECRET>`
- `key (?:authentication|accounting) (?:cipher|simple)\s+<SECRET>`（RADIUS / HWTACACS）
- `pre-shared-key (?:address\s+\S+\s+)?key (?:cipher|simple)\s+<SECRET>`
- `ppp pap local-user <USER> password (?:cipher|simple)\s+<SECRET>` / `ppp chap user <USER>` / `ppp chap password (?:cipher|simple)\s+<SECRET>`
- `(?:ospf|vrrp|bgp).*?authentication-mode.*?(?:cipher|simple|plain)\s+<SECRET>`

#### 2.4 思科 IOS / NX-OS 备选规则（勾选开启）
- `enable (secret|password)\s+(?:[05789]\s+)?<SECRET>`
- `username <USER>.*?(secret|password)\s+(?:[05789]\s+)?<SECRET>`
- `snmp-server community <SECRET>\s+(RO|RW)`
- `crypto isakmp key <SECRET>` / `pre-shared-key <SECRET>`
- `(?:tacacs-server|radius-server) key (?:[07]\s+)?<SECRET>` / `key-string (?:[07]\s+)?<SECRET>`

#### 2.5 接口描述（`description`）处理策略
- 默认策略（`mask_description: false`）：保留 `description` 中的接口/角色词，仅对其中的项目词典、主机名、IP 进行正常脱敏。
- 严格策略（`mask_description: true`）：整段替换 `description <TEXT>` 为 `description [DESC_01]`。

#### 2.6 通用高危凭证块
- PEM 证书/私钥块：`-----BEGIN [A-Z0-9 ]+-----` 至 `-----END [A-Z0-9 ]+-----` 整块替换为 `[PEM_BLOCK_01]`。
- 数据库/URL 内嵌密码：`://user:password@host` 中的 `password` 替换。

---

### Pass 3：网络与通用实体规则

#### 3.1 IPv4 保网段映射算法（核心设计）
支持两种模式，默认为 `subnet_preserve`：

1. **`subnet_preserve`（保网段伪造模式）**：
   - 将合法 IPv4 `a.b.c.d` 按 `/24` 桶 `(a, b, c)` 分组：
     - **A 类私网** `10.b.c.d` → 映射到 `10.<pool_b>.<seq>.d`（默认 `pool_b = 200`，若原文已占用 `10.200.x.x` 则自动切换 `240`、`250` 等未占用桶）。
     - **B 类私网** `172.16-31.c.d` → 映射到 `172.31.<seq>.d`（碰撞时切 `172.30`）。
     - **C 类私网** `192.168.c.d` → 映射到 `192.168.<seq>.d`（从 `200` 起递增，碰撞自动跳过原文已有网段）。
     - **运营商 NAT 段** `100.64.0.0/10` → 映射到 `100.127.<seq>.d`。
     - **公网 IPv4** → 优先映射到 RFC 5737 文档专用段 `198.51.100.x` / `203.0.113.x` / `192.0.2.x`（按公网 `/24` 分桶，保留主机位 `d`；若公网 `/24` 桶数 >3，回退到保留测试段 `198.18.<seq>.d`）。
   - **拓扑完整性验证**：
     - 同一 `/24` 内的 `10.88.12.1` 与 `10.88.12.254` 会映射为 `10.200.1.1` 与 `10.200.1.254`；
     - 互联 `/30`（如 `.1`/`.2`）主从关系与掩码 `/30` 完全合法不冲突；
     - 同一网段地址 `10.88.12.0/24` 会映射为 `10.200.1.0/24`，与该网段内的主机 IP 自动一致。
2. **`placeholder`（占位符模式）**：
   - 映射为 `[IP_PRIV_001]` / `[IP_PUB_001]`（适合纯商务文档/邮件）。

#### 3.2 其他网络与资产实体
- **IPv6**：按前 64 位分桶映射至 RFC 3849 `2001:db8:<seq>::<host_suffix>`（或 `[IPV6_001]`）。
- **MAC 地址**：识别 4 种格式，**替换后保持原分隔符风格**：
  - 华为/华三：`xxxx-xxxx-xxxx` → `0000-5e00-0001`（使用 RFC 7042 文档 MAC 前缀）
  - 思科：`xxxx.xxxx.xxxx` → `0000.5e00.0001`
  - 标准冒号/短横：`xx:xx:xx:xx:xx:xx` / `xx-xx-xx-xx-xx-xx` → `00:00:5e:00:00:01` / `00-00-5e-00-00-01`
- **BGP AS 号**：仅上下文触发（`bgp <ASN>`、`as-number <ASN>`、`remote-as <ASN>`），映射至私网保留段 `65001` 递增。
- **硬件 SN / 宽带专线号**：
  - 上下文触发：`(?:SN|ESN|Serial(?:\s*Number)?|BarCode|LOID|宽带账号|电路号|专线号|电路编号)\s*[:：=]?\s*([A-Za-z0-9_-]{6,32})` → `[SN_01]` / `[CIRCUIT_01]`。
- **通用 PII**：
  - 中国大陆手机号（独立边界 11 位 `1[3-9]\d{9}`）→ `[PHONE_01]`
  - 邮箱 → `[EMAIL_01]`
  - 18 位身份证号 → `[IDCARD_01]`
  - 内网域名（匹配 `.corp` / `.local` / `.lan` / `.intra` / `.internal` 及多级公司域名上下文）→ `host-01.example.internal`

---

### Pass 4：可逆还原（Restore）规范
- 加载当前项目的 `local_data/mappings/<project_id>.mapping.json`。
- 提取所有 `masked -> original` 映射，按 `len(masked)` **降序**一次性单轮正则替换（避免 A 还原成 B 后又被 C 匹配造成二次污染）。
- 支持选项 `one_way_secrets`：若用户开启，则凭证类密文仅单向替换为 `[SECRET_REDACTED]`、不写入映射表（防止映射表本身存密码）；默认关闭（允许还原回完整可执行配置）。
- 返回统计：`restored_count`（成功还原处数）、`unmatched_in_input`（当前映射表中未在返回文本里出现的脱敏键列表，用于发现 AI 漏改/幻觉）。

---

### Pass 5：可疑残留审计（Audit Scanner）
在脱敏后的文本上扫描潜在漏脱风险（只告警不自动替换）：
1. **组织/地点中文后缀词**：含 `公司|集团|银行|医院|学院|大学|中心|政务|机房|大厦|支行|分行|分局|局|委|厅` 且未被方括号包裹的词段。
2. **疑似未脱敏密文/Token**：未在规则中命中但包含 `password|secret|key|token|cipher|community` 关键字的残余行。
3. **高熵长字符串**：连续 ≥20 位字母+数字混合串（排除白名单和标准 UUID/已知型号）。
4. **未脱敏的 `description` / `vlan` 名称提示**：提醒人工扫一眼是否含客户业务简称。

---

## 5. HTTP API 契约（`server/app.py`）

所有接口返回 `application/json; charset=utf-8`：

| Method | Path | 说明 | 请求体 / 关键响应字段 |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | 前端单页 | `web/index.html` |
| `GET` | `/api/projects` | 列出本地项目 | `{projects: [{id, name, vendors, ip_mode, mapping_count}]}` |
| `POST` | `/api/projects` | 新建项目 | `{name, vendors, ip_mode}` → `{project}` |
| `GET` | `/api/projects/{id}` | 获取项目配置与词典 | `{project}` |
| `PUT` | `/api/projects/{id}` | 更新项目词典/开关/白名单 | `{project}` → `{project}` |
| `POST` | `/api/projects/{id}/dictionary/add` | 一键添加审计可疑词到词典 | `{value, category}` → `{project}` |
| `POST` | `/api/mask` | 执行脱敏并更新本地映射 | 请求：`{project_id, text, vendors?, ip_mode?, mask_description?, one_way_secrets?}`<br>响应：`{masked_text, spans, summary, suspects}` |
| `POST` | `/api/restore` | 执行可逆还原 | 请求：`{project_id, text}`<br>响应：`{restored_text, restored_count, details}` |
| `GET` | `/api/projects/{id}/mapping` | 查看当前映射表 | `{entries: [{original, masked, category, count}]}` |
| `DELETE` | `/api/projects/{id}/mapping` | 清空当前项目映射表 | `{ok: true}` |
| `GET` | `/api/clipboard` | 读取系统剪贴板（后端兜底） | `{text}` |
| `POST` | `/api/clipboard` | 写入系统剪贴板（后端兜底） | `{text}` → `{ok: true}` |

---

## 6. 前端界面规范（`web/`）

采用紧凑实用的单页工具布局（适配 1080p 及笔记本 14"/16" 屏幕）：
1. **顶部控制栏**：
   - 项目下拉选择 + 「新建项目」弹窗；
   - 工作模式切换：`脱敏 (Mask)` / `还原 (Restore)`；
   - 厂商多选标签：`[✓] 华为 VRP`、`[✓] 华三 Comware`、`[ ] 思科 IOS`；
   - IP 模式：`保网段伪造` / `占位符`；附加开关：`整段脱敏 description`。
2. **主工作区（左右 50% / 50% 双栏）**：
   - **左栏（输入）**：按钮「从剪贴板粘贴并处理」「加载华为/华三示例」「清空」+ 等宽字体多行文本框（方便看网络配置对齐）。
   - **右栏（输出）**：按钮「一键复制结果」「高亮/纯文本切换」+ 脱敏结果区（高亮模式下不同类别用不同柔和底色区分，鼠标悬浮显示原值）。
   - **快捷键**：`Ctrl+Enter` 执行脱敏/还原，`Ctrl+Shift+C` 复制结果。
3. **底部工作面板（三 Tab）**：
   - **Tab 1 — 审计与风险提醒**：顶部显示告警徽章（可疑词数量），每条可疑词右侧提供 `[设为 ORG]` `[设为 PERSON]` `[忽略]` 按钮，点击后立刻写入词典并自动重跑脱敏。
   - **Tab 2 — 替换对照表**：展示本次及该项目累计映射，支持搜索和清空。
   - **Tab 3 — 项目词典 & 白名单**：表单式增删词典条目和额外白名单，实时保存本地 JSON。

---

## 7. 验收标准与测试用例（Definition of Done）

Orchestrator 完成实现后，必须满足以下全部硬性标准：

1. **零依赖可启动**：仅使用 Python 3.10+ 标准库即可通过 `python run.py` 或 `start.bat` 启动，`python -m unittest discover -s tests` 全部通过（0 failed / 0 error）。
2. **华为 VRP 验收用例**：输入含 `sysname`、`local-user ... irreversible-cipher`、`snmp-agent community read cipher`、`pre-shared-key`、多个 `/24` 和 `/30` 接口 IP、静态路由下一跳、OSPF 反掩码 `0.0.0.255`、版本号 `V200R022C00` 的模拟配置：
   - 所有密码/团体字/主机名 100% 替换；
   - 掩码、反掩码、组播 `224.0.0.5`、版本号 0 误伤；
   - 接口 IP 与静态路由下一跳在脱敏后仍处于同一合法子网且主机位一致。
3. **华三 Comware 验收用例**：输入含 `sysname`、`password hash/cipher`、`super password`、`snmp-agent`、`radius key authentication cipher`、`ppp pap/chap`、MAC `xxxx-xxxx-xxxx` 的模拟配置，全部正确替换且 MAC 保留短横格式。
4. **思科 IOS 备选开关测试**：关闭思科开关时不触发思科专属规则；开启后正确脱敏 `hostname`、`enable secret`、`username ... secret`、`snmp-server community`、MAC `xxxx.xxxx.xxxx`。
5. **往返还原测试（Round-trip）**：脱敏结果（含模拟 AI 修改过注释或新增配置行后）执行 `restore`，原值 100% 准确恢复，且不破坏新增内容；重复对同一项目连续脱敏两段不同配置时，相同 IP/主机名映射结果保持一致。
6. **碰撞避让测试**：当原始配置本身已使用 `10.200.1.0/24` 时，映射到其他网段绝不与 `10.200.1.0/24` 冲突。
7. **Git 隔离验收**：运行完整脱敏流程生成词典和映射表后，执行 `git status`（在初始化后的仓库内）不得出现任何 `local_data/projects/` 或 `local_data/mappings/` 文件。
