# Net-Desensitizer V2 — 双向 Excel 适配器、网段级反向还原与超网对齐规格（SPEC V2）

> **文档状态**：Ready for Orchestrator
> **基线版本**：V1 MVP（含思科 IOS/IOS-XE 扩展规则、审计日志持久化、左右同行对照视图、证书链略写开关）
> **目标平台**：Windows 10/11（兼容 macOS/Linux）
> **开发方法**：Spec-Driven Development（规格驱动）+ Fixture/Test-Driven Development（样本与测试驱动）
> **硬性约束**：Python 3.10+ 零第三方依赖、100% 离线本地运行、HTTP 仅绑定 `127.0.0.1`、真实敏感数据严格受 `.gitignore` 隔离

---

## 1. 背景与 V2 要解决的核心问题

在 V1 投入实际网络配置巡检与 AI 辅助分析流程后（典型链路：导出设备配置 -> Net-Desensitizer 脱敏 -> 交由外部 AI 生成多 Sheet Excel 端口/网段/核查表 -> 导回真实信息），暴露出三个无法靠 V1 文本流水线解决的问题：

1. **缺少 `.xlsx` 双向原地处理能力**
   - 将 AI 生成的多 Sheet Excel 拆成纯文本再重建表格，会丢失合并单元格、表头底色、异常标红行、冻结窗格、筛选器、列宽与公式，且强绑定固定表头模板。
   - 同时存在反向场景：客户直接提供含真实 IP/主机名/描述的 `.xlsx` 资产表或端口表，需要脱敏为 `.xlsx` 后再发给外部 AI。

2. **精确查表还原无法覆盖 AI 推算出的衍生网段与简写**
   - 当前 `core/mapper.py` 的 `ProjectMapper.restore_text()` 仅按 `entries_by_masked` 做精确字面替换。
   - AI 分析脱敏配置生成表格时，会自行推算并写出原配置从未出现过的文本：
     - 推算出的网络号与主机边界：如 `10.200.2.0/23`、`10.200.2.0/24`、`10.200.3.254`、`192.168.200.0/24`、`192.168.200.1`。
     - 网段通配简写：如 `10.200.1.x`、`10.200.5.x`、`10.200.5.*`。
     - 省略前段的合并缩写：如 `10.200.5.69 / 6.69`、`0000.5e00.0002~0004`。
   - 精确查表会导致表格中同时混杂真实值与未还原的伪造段，形成半真半假的脏表。

3. **`/24` 连续分桶在宽掩码（`/23`、`/22` 等）下引发虚假网段重叠**
   - 仿真示例：原配置中 `Vlan500` 为 `10.88.71.4 / 255.255.255.0`（`/24`），`Vlan100` 为 `10.88.68.4 / 255.255.254.0`（`/23`，真实范围 `10.88.68.0 ~ 10.88.69.255`），两个真实网段原本互不重叠。
   - V1 按 `/24` 连续分配桶号，可能将两者依次映为 `10.200.2.x` 与 `10.200.3.x`，使 `10.200.3.4 / 255.255.254.0` 推导出的 `/23` 范围（`10.200.2.0/23`）意外吞掉 `10.200.2.4/24`，导致 AI 在巡检表中标红虚假的“网段重叠故障”。

---

## 2. V2 范围与边界

### 2.1 In Scope
1. **双向 `.xlsx` 原地 XML 适配器（`adapters/xlsx_adapter.py`）**：仅用 Python 标准库 `zipfile` + `xml.etree.ElementTree` 实现 `.xlsx` 脱敏与还原，完整保留样式、合并单元格、冻结窗格、筛选器、列宽与公式。
2. **两级单轮反向还原与残余扫描（`core/mapper.py`、`core/models.py`）**：
   - 第一级：精确查 `entries_by_masked`；
   - 第二级：基于 `subnet_buckets` 反推未直接出现过的衍生 IPv4、CIDR 与 `.x`/`.X`/`.*` 简写；
   - 残余核查：对无法安全猜测的省略前缀缩写（如 `6.69`、`~0004`）不改原单元格内容，仅在 Web/CLI 返回报告中列出 `Sheet!Cell` 核查清单（不向导回的 `.xlsx` 追加额外 Sheet）。
3. **超网对齐分桶（`core/mapper.py`、`core/entity_rules.py`）**：预扫描配置中 `/20` 至 `/23` 的宽掩码网段并按自然边界整块分配，兼容旧项目映射表。
4. **双入口交付**：
   - Web 界面上传 `.xlsx` 脱敏/还原并下载结果，在底部面板展示统计与 `Sheet!Cell` 残余核查清单；
   - CLI 命令行子命令（`python run.py mask-xlsx` / `python run.py restore-xlsx`）支持单文件与多文件批量处理。

### 2.2 Out of Scope
- 不引入 `openpyxl`、`pandas`、`lxml` 等任何第三方依赖。
- 不支持旧版二进制 `.xls`、密码加密 `.xlsx`、`.docx` / `.pptx` / `.vsdx`（遇到非 `.xlsx` 或加密文件直接返回明确错误提示）。
- 不自动改写 Excel 公式表达式 `<f>`，也不猜测性补全已丢失前段的缩写（如把 `6.69` 强行改写）。
- 不做“按类别隐藏配置行进行端口统计”的脱敏界面改造。

---

## 3. 架构总览与仓库变更清单

```mermaid
flowchart LR
    subgraph Entry["入口层"]
        WEB["Web UI (文本 + .xlsx 上传下载)"]
        CLI["CLI (run.py mask-xlsx / restore-xlsx)"]
    end

    subgraph Adapter["适配器层"]
        XLSX["adapters/xlsx_adapter.py (stdlib zipfile + XML)"]
        CLIP["adapters/clipboard.py"]
    end

    subgraph Core["核心引擎层"]
        ENG["core/engine.py (Pass 0-5)"]
        ENT["core/entity_rules.py (超网预扫描 + 实体规则)"]
        MAP["core/mapper.py (超网对齐 + 两级还原 + 残余扫描)"]
        MOD["core/models.py (RestoreWarning / XlsxResult)"]
        STO["core/storage.py (projects / mappings / audit)"]
    end

    WEB -->|"HTTP JSON (127.0.0.1)"| XLSX
    WEB -->|"HTTP JSON (127.0.0.1)"| ENG
    CLI --> XLSX
    XLSX --> ENG
    XLSX --> MAP
    ENG --> ENT
    ENG --> MAP
    ENG --> STO
    XLSX --> STO
    CLIP --> WEB
```

### 涉及文件清单

| 文件路径 | 动作 | 职责 |
| :--- | :--- | :--- |
| `core/models.py` | 修改 | 新增 `RestoreWarning`，扩展 `RestoreResult` |
| `core/mapper.py` | 修改 | 超网对齐分桶（`/20`~`/23`）、单轮两级反向还原、残余缩写扫描 |
| `core/entity_rules.py` | 修改 | 在 Pass 3 预扫描阶段调用超网注册 `register_supernets` |
| `adapters/xlsx_adapter.py` | 新增 | 零依赖 OOXML `.xlsx` 双向脱敏/还原适配器 |
| `server/app.py` | 修改 | 新增 `POST /api/mask/xlsx` 与 `POST /api/restore/xlsx` |
| `web/index.html`、`web/app.js`、`web/styles.css` | 修改 | 增加 `.xlsx` 上传/下载入口与 `Sheet!Cell` 残余核查展示 |
| `run.py` | 修改 | 保持默认 Web 启动兼容，新增 `mask-xlsx` / `restore-xlsx` 子命令 |
| `tests/test_supernet_mapper.py` | 新增 | 超网对齐、反向网段还原、残余扫描与旧映射兼容性测试 |
| `tests/test_xlsx_adapter.py` | 新增 | `.xlsx` 保真双向测试、富文本拆分测试、安全防御、API 与 CLI 测试 |

---

## 4. Phase 1 规格：两级反向还原与残余缩写扫描

### 4.1 数据模型扩展（`core/models.py`）

新增 `RestoreWarning`：
```python
@dataclass
class RestoreWarning:
    location: str   # 文本模式: "L12"；Excel 模式: "设备概览与核查清单!D9"
    value: str      # 命中的疑似残余片段，如 "6.69" 或 "~0004"
    reason: str     # 人类可读原因
    preview: str    # 所在行或单元格截断预览（<= 160 字符）

    def to_dict(self) -> dict[str, Any]:
        return {
            "location": self.location,
            "value": self.value,
            "reason": self.reason,
            "preview": self.preview,
        }
```

扩展 `RestoreResult`（所有新增字段给默认值，确保 V1 调用方 100% 兼容）：
```python
@dataclass
class RestoreResult:
    restored_text: str
    restored_count: int
    details: list[dict[str, Any]] = field(default_factory=list)
    unmatched_in_input: list[str] = field(default_factory=list)
    bucket_restored_count: int = 0
    residual_warnings: list[RestoreWarning] = field(default_factory=list)
```
`to_dict()` 必须包含 `bucket_restored_count` 与 `residual_warnings`（序列化为 dict 列表）。

### 4.2 单轮防二次污染两级还原（`core/mapper.py` -> `ProjectMapper.restore_text`）

1. **反向桶映射构建**：
   - 从 `self.subnet_buckets`（`"{oa}.{ob}.{oc}" -> [ma, mb, mc]`）构建 `masked_prefix_to_orig: dict[tuple[int, int, int], tuple[int, int, int]]`。
   - 若因历史异常映射导致同一伪造前缀对应多个原前缀，记入歧义集合并跳过该前缀的自动反推（改由残余扫描告警），绝不盲猜。

2. **单轮组合正则构建（禁止两轮串行替换，防止二次污染）**：
   - **优先分支（Tier 1 精确键）**：`self.entries_by_masked` 所有键按 `len(key)` 降序排列，边界规则保持与 V1 一致。
   - **兜底分支（Tier 2 网段桶前缀）**：对每个无歧义的 `(ma, mb, mc)`，拼接匹配分支：
     - 完整 IPv4（覆盖衍生网络号 `.0`、末地址 `.254`、广播 `.255` 及 CIDR 如 `10.200.2.0/24`）：
       `(?<![0-9.])(?:{ma}\.{mb}\.{mc})\.(\d{{1,3}})(?!\.\d)(?![0-9])`
     - 通配简写（覆盖 `10.200.5.x`、`10.200.5.X`、`10.200.5.*`）：
       `(?<![0-9.])(?:{ma}\.{mb}\.{mc})\.([xX*])(?![A-Za-z0-9.])`
   - 在 `_replace(match)` 回调中：
     - 若 `token in self.entries_by_masked`：走 Tier 1 精确还原并计入 `exact_counts`；
     - 否则解析前 3 段 `(ma, mb, mc)` 与第 4 段 `tail`：
       - 若 `tail` 为数字：必须满足无前导零（`len(tail) == 1 or not tail.startswith("0")`）且 `0 <= int(tail) <= 255`，否则原样返回不替换；
       - 合法时还原为 `f"{oa}.{ob}.{oc}.{tail}"`，计入 `bucket_counts`（`category="IPV4_BUCKET"`）。
   - 统计口径：`restored_count = sum(exact_counts) + sum(bucket_counts)`，`bucket_restored_count = sum(bucket_counts)`；`details` 中包含两类明细（`bucket` 条目可标记 `"source": "subnet_bucket"`）。

### 4.3 残余缩写只读扫描器（`core/mapper.py` -> `scan_restore_residuals`）

在还原完成后的文本上执行只读扫描（绝不修改 `restored_text`），支持传入 `location_prefix: str | None`（Excel 模式传 `"Sheet!Cell"`，文本模式自动按行号生成 `"L{line_no}"`）：

1. **省略前段的 IP 尾缀**：
   - 匹配紧跟在合法 IPv4 后的 `/\s*(\d{1,3})\.(\d{1,3})(?!\.\d)(?![0-9])`（例如 `10.88.254.69 / 6.69` 中的 `6.69`），其中前两段值 `(p1, p2)` 若 `p1` 命中当前 `allocated_prefixes` 的任一第三段 `mc`（且 `0 <= p2 <= 255`），产出 `RestoreWarning`：`疑似省略前段的伪造 IP 简写，请人工核查`。
2. **省略前段的 MAC 尾缀范围**：
   - 匹配紧跟在任意风格 MAC 地址后的 `[~～-]\s*([0-9a-fA-F]{4})(?![0-9a-fA-F])`（例如 `aabb.ccdd.eeff~0004` 中的 `~0004`），产出 `RestoreWarning`：`疑似省略前段的 MAC 范围简写，请人工核查`。
3. **未还原的占位符残留**：
   - 匹配仍残留的 `\[(?:DESC|ORG|PERSON|USER|SECRET|PEM_BLOCK|HOST_PREFIX|SN|CIRCUIT|PHONE|EMAIL|IDCARD|IP_PRIV|IP_PUB|IPV6)_\d+\]`（排除显式单向占位符 `[SECRET_REDACTED]`、`[PEM_REDACTED]`）或 `\bDEV_\d{2,}\b`，产出 `RestoreWarning`：`疑似未在当前项目映射表中找到对应项的占位符残留`。
4. **未还原的伪造网段前缀残留**：
   - 若文本中仍出现属于 `allocated_prefixes` 且不在 `original_prefixes` 中的 `ma.mb.mc.` 前缀（例如存在歧义桶未能自动反推时），产出 `RestoreWarning`。

---

## 5. Phase 2 规格：零依赖 `.xlsx` 双向原地 XML 适配器

新增文件：`adapters/xlsx_adapter.py`

### 5.1 安全与输入校验约束

常量定义：
- `MAX_XLSX_INPUT_BYTES = 15 * 1024 * 1024`（15 MB，留足 Base64 膨胀后仍在 HTTP 20 MB 限制内）
- `MAX_XLSX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024`（50 MB，防 ZIP 炸弹）

校验逻辑（任一不满足均抛出 `ValueError` 并返回清晰中文错误信息）：
1. 拒绝空数据或超出 `MAX_XLSX_INPUT_BYTES`；
2. 拒绝 OLE2 旧版 `.xls` / 加密工作簿（魔数 `D0 CF 11 E0`）及非法 ZIP 文件；
3. 遍历 `ZipInfo` 校验：拒绝绝对路径、含 `..` 路径穿越的条目，累计 `file_size` 超出 `MAX_XLSX_UNCOMPRESSED_BYTES` 时拒绝解压；
4. 必须包含 `xl/workbook.xml`。

### 5.2 OOXML 解析、原地替换与保真规则

1. **命名空间注册**：
   - 解析与写回前使用 `ET.register_namespace` 保留 OOXML 默认主命名空间 `http://schemas.openxmlformats.org/spreadsheetml/2006/main` 及关系命名空间 `http://schemas.openxmlformats.org/officeDocument/2006/relationships`，避免生成破坏 Excel 兼容性的多余前缀冲突。

2. **工作表名称映射**：
   - 读取 `xl/workbook.xml` 的 `<sheets><sheet name="..." r:id="..."/>` 与 `xl/_rels/workbook.xml.rels` 的 `<Relationship Id="..." Target="..."/>`，使用 `posixpath.normpath` 解析出每张工作表对应的 ZIP 内路径（如 `xl/worksheets/sheet1.xml` -> `"端口汇总表"`）。

3. **单元格坐标索引与遍历**：
   - 遍历每张工作表 XML 中的 `<c r="<CELL_REF>" t="<TYPE>">`：
     - `t="s"`（Shared String）：读取 `<v>` 整数索引 `idx`，登记 `shared_idx_to_cells[idx].append((sheet_name, cell_ref))`；
     - `t="inlineStr"`：读取 `<is>` 内全部 `<t>` 拼接文本，直接执行脱敏/还原并原地写回；
     - 含 `<f>` 公式节点：**严禁修改 `<f>` 内容**；若还原模式下其 `<f>` 文本或缓存 `<v>`（当 `t="str"`）包含已分配伪造前缀或占位符，添加一条 `RestoreWarning(location=f"{sheet_name}!{cell_ref}", ...)` 提醒人工检查公式重算。

4. **`xl/sharedStrings.xml` 富文本 `<r>` 防断裂策略**：
   - 对每个 `<si>`（索引 `idx`）：
     - 按文档顺序拼接该 `<si>` 下所有 `<t>`（无论直接子 `<t>` 还是 `<r><t>`）的文本得到 `full_text`；
     - 对 `full_text` 执行脱敏或还原得到 `new_text`；
     - **零改动快速路径**：若 `new_text == full_text`，**完全不修改该 `<si>` 的 XML 子树**，100% 保留原有富文本 `<rPr>` 局部字体/颜色；
     - **改动写回路径**：若 `new_text != full_text`，清空该 `<si>` 子节点，写入单一 `<t>`（若含首尾空格或 `\n`，必须设置 `xml:space="preserve"`）。
     - 若某个 `sharedStrings` 条目被多个单元格引用，审计告警或残余告警按 `shared_idx_to_cells[idx]` 映射到每一个实际 `Sheet!Cell` 坐标（或去重列明）。

5. **无损重新打包**：
   - 将原 ZIP 中所有未修改的条目按原 bytes 原样写入输出 `BytesIO` ZIP（包括 `xl/styles.xml`、`xl/theme/*`、`[Content_Types].xml`、`_rels/*`、图元与扩展属性），仅替换被修改过的 `xl/sharedStrings.xml` 和发生 `inlineStr` 改动的 `xl/worksheets/sheet*.xml`。
   - 还原模式下**不向工作簿新增任何工作表**。

### 5.3 模块对外接口

```python
@dataclass
class XlsxMaskResult:
    output_bytes: bytes
    summary: dict[str, Any]
    sheet_stats: list[dict[str, Any]]    # [{"sheet": "端口汇总表", "cells_modified": 23, "replacements": 25}, ...]
    suspects: list[AuditSuspect]         # line_preview 前缀标注 "[Sheet!Cell] ..."

@dataclass
class XlsxRestoreResult:
    output_bytes: bytes
    restored_count: int
    bucket_restored_count: int
    sheet_stats: list[dict[str, Any]]    # [{"sheet": "...", "cells_modified": 18, "restored": 24, "bucket_restored": 6}, ...]
    details: list[dict[str, Any]]
    residual_warnings: list[RestoreWarning]

def mask_xlsx_bytes(
    data: bytes,
    project: ProjectConfig,
    mapper: ProjectMapper,
    vendors: list[str] | None = None,
    ip_mode: str | None = None,
    mask_description: bool | None = None,
    one_way_secrets: bool | None = None,
    omit_cert_chain: bool | None = None,
) -> XlsxMaskResult: ...

def restore_xlsx_bytes(
    data: bytes,
    mapper: ProjectMapper,
) -> XlsxRestoreResult: ...
```

---

## 6. Phase 3 规格：超网对齐分桶（`/20` ~ `/23`）

目标文件：`core/mapper.py`、`core/entity_rules.py`

### 6.1 超网预扫描规则（`ProjectMapper.register_supernets(text, tracker)`）

在 `core/entity_rules.py` 的 `apply_entity_rules()` 中，紧随 `mapper.register_occupied_ipv4_prefixes(text, tracker)` 之后、在 `_apply_ipv4_rules()` 之前调用 `mapper.register_supernets(text, tracker)`。

识别以下 4 种 IPv4 + 掩码上下文（跳过被 `tracker.is_protected()` 锁定的 IPv4，如 `0.0.0.0`、`127.0.0.1`、组播、公共 DNS）：
1. **点分十进制子网掩码**：`(<IPV4>)\s+(255\.(?:255|254|252|248|240|224|192|128|0)\.(?:255|254|252|248|240|224|192|128|0)\.0)` -> 由 `is_subnet_mask` 校验并计算 `prefix_len`。
2. **CIDR 写法**：`(<IPV4>)/(\d{1,2})(?![0-9])`。
3. **华为/华三前缀长度语法**：`(?i)\b(?:ip\s+address|ip\s+route-static)\s+(<IPV4>)\s+(\d{1,2})\b`。
4. **反掩码语法（ACL / OSPF）**：`(<IPV4>)\s+(0\.0\.(?:1|3|7|15)\.255)` -> 校验 `is_wildcard_mask` 并换算 `prefix_len`（如 `0.0.1.255` -> `/23`，`0.0.3.255` -> `/22`，`0.0.7.255` -> `/21`，`0.0.15.255` -> `/20`）。

### 6.2 对齐块分配算法

仅对 `20 <= prefix_len <= 23` 的超网执行块对齐（避免 `/16`、`/8` 汇总路由耗尽私网池）：
1. 收集本次文本中所有合法 `(a, b, orig_base_c, prefix_len)`，其中 `block_size = 1 << (24 - prefix_len)`、`orig_base_c = c & ~(block_size - 1)`。
2. 按 `prefix_len` **升序**（最宽的块先分配：`/20` -> `/21` -> `/22` -> `/23`）逐块处理：
   - 计算该块包含的全部原 `/24` 键集合：`orig_keys = [f"{a}.{b}.{orig_base_c + i}" for i in range(block_size)]`。
   - **向后兼容保护**：如果 `orig_keys` 中**已有任意一个**存在于 `self.subnet_buckets`（例如历史 V1 映射表已分配过），则跳过该超网的整块重分配，绝不覆盖旧映射。
   - **寻找对齐连续空块**：在对应地址类候选池（A 类 `10.<pool_b>`、B 类 `172.<pool_b>`、C 类 `192.168`、CGNAT `100.<pool_b>`、公网回退段 `198.18/19`）中，遍历满足 `m_base_c % block_size == 0` 且 `m_base_c + block_size <= 255` 的起始值（私网 C 类优先 `>= 200` 且对齐，如 `/23` 从 `200, 202, 204...` 开始；A/B/CGNAT 类从 `block_size` 开始，如 `/23` 用 `2, 4, 6...`，避开 `.0` 段），检查 `[m_base_c, m_base_c + block_size - 1]` 内所有 `(ma, mb, mc)` 均不在 `self.original_prefixes` 与 `self.allocated_prefixes` 中。
   - 找到后，一次性写入全部 `block_size` 个 `/24` 映射：
     `self.subnet_buckets[f"{a}.{b}.{orig_base_c + i}"] = [ma, mb, m_base_c + i]`
     并全部加入 `self.allocated_prefixes`。
3. 后续普通 `/24` IPv4 走原有 `_allocate_ipv4_bucket()` 时，因 `self.allocated_prefixes` 已锁定整个超网块，绝不会分配到超网内部或与超网边界碰撞。

### 6.3 效果示例（仿真验证）
- 输入：`Vlan500` = `10.88.71.4 255.255.255.0`（`/24`），`Vlan100` = `10.88.68.4 255.255.254.0`（`/23`）。
- 预扫描先将 `10.88.68.0/23` 整块对齐分配为 `10.200.2.0/23`（锁定 `10.88.68 -> 10.200.2` 与 `10.88.69 -> 10.200.3`）。
- `Vlan500`（`10.88.71.4`）随后分配到 `10.200.1.4`（或 `10.200.4.4`），与 `10.200.2.0/23` **完全不重叠**。
- AI 基于 `10.200.2.4/23` 推算出的 `10.200.2.0/23` 与 `10.200.3.254`，在阶段一的两级反向还原中均可精确还原为 `10.88.68.0/23` 与 `10.88.69.254`。

---

## 7. Phase 4 规格：HTTP API、Web 界面与 CLI 批量入口

### 7.1 HTTP API 契约（`server/app.py`）

沿用回环 `Host`/`Origin` 校验与 20 MB JSON 请求体上限，新增两个接口：

| Method | Path | 请求体（JSON） | 响应体（JSON） |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/mask/xlsx` | `{project_id, filename, content_base64, vendors?, ip_mode?, mask_description?, one_way_secrets?, omit_cert_chain?}` | `{filename, content_base64, summary, sheet_stats, suspects}` |
| `POST` | `/api/restore/xlsx` | `{project_id, filename, content_base64}` | `{filename, content_base64, restored_count, bucket_restored_count, sheet_stats, residual_warnings}` |

说明：
- 输出文件名规则：取安全 basename 去扩展名后分别拼接 `_masked.xlsx` / `_restored.xlsx`（防止路径字符注入）。
- `POST /api/mask/xlsx` 执行后自动保存项目映射表；若 `suspects` 非空，自动追加一条 `event="mask_xlsx"` 审计日志至 `local_data/audit/<project_id>.audit.json`。
- `POST /api/restore/xlsx` 若存在 `residual_warnings`，可选记录 `event="restore_xlsx"` 审计日志便于回溯。

### 7.2 Web 前端交互（`web/index.html`、`web/app.js`、`web/styles.css`）

1. 在顶部或输入栏操作区增加 `.xlsx` 文件处理按钮（使用隐藏 `<input type="file" accept=".xlsx">`）：
   - `脱敏 (Mask)` 模式下显示：`导入 .xlsx 脱敏`；
   - `还原 (Restore)` 模式下显示：`导入 .xlsx 还原导回`。
2. 选择文件后，前端用 `FileReader` 读取为 Base64 并调用对应接口：
   - 自动触发浏览器下载返回的 `.xlsx`（`Blob` + `URL.createObjectURL`，100% 离线）；
   - 在状态栏（`#summaryStats`）展示文件处理摘要，例如：`Excel 还原完成：精确 38 处 · 网段反推 14 处 · 残余待核查 2 处`；
   - `脱敏` 模式下将 `suspects` 渲染到 `审计与风险提醒` 面板并刷新 `替换对照表`；
   - `还原` 模式下若有 `residual_warnings`，直接渲染到 `审计与风险提醒` 面板（清晰显示 `Sheet!Cell · 残余片段 · 原因`，区别于脱敏告警，不误导用户点“设为 ORG”）。

### 7.3 CLI 命令行入口（`run.py`）

保持无子命令时的全部 V1 参数兼容（`python run.py [--port PORT] [--no-browser]` 启动本地 Web 服务），新增两个子命令：

```powershell
# 批量脱敏 Excel
python run.py mask-xlsx <file1.xlsx> [file2.xlsx ...] --project <project_id> [--output-dir <dir>] [--vendors huawei,h3c,cisco] [--ip-mode subnet_preserve|placeholder] [--mask-description] [--one-way-secrets] [--omit-cert-chain]

# 批量还原导回 Excel
python run.py restore-xlsx <file1.xlsx> [file2.xlsx ...] --project <project_id> [--output-dir <dir>]
```

CLI 行为契约：
- 支持 Windows PowerShell 下直接传通配符路径（后端用 `glob.glob` 兜底展开，避免 Windows shell 不自动展开通配符的问题）。
- 输出文件默认写入与源文件同目录（若指定 `--output-dir` 则自动创建目录并写入），命名为 `<stem>_masked.xlsx` / `<stem>_restored.xlsx`，**永不原地覆盖源文件**。
- 逐文件打印处理摘要（各 Sheet 替换统计）以及全部 `Sheet!Cell` 残余核查清单。
- 任一文件处理失败时打印明确错误到 `stderr`，继续处理其余文件并在全部结束后返回非零退出码（`1`）。

---

## 8. Orchestrator 分阶段执行顺序与验收标准（Definition of Done）

Orchestrator 应严格按以下 4 个阶段串行推进，每完成一阶段即运行 `python -m unittest discover -s tests -v` 确认全绿后再进入下一阶段：

1. **Stage 1（Phase 1）**：实现 `core/models.py` 与 `core/mapper.py` 的两级反向还原与残余扫描 -> 先写并跑通 `tests/test_supernet_mapper.py` 中的还原与残余用例。
2. **Stage 2（Phase 3）**：实现 `core/mapper.py` 与 `core/entity_rules.py` 的 `/20`~`/23` 超网预扫描与自然边界块分配 -> 补全并跑通 `tests/test_supernet_mapper.py` 全部超网冲突用例。
3. **Stage 3（Phase 2）**：实现 `adapters/xlsx_adapter.py` -> 编写并跑通 `tests/test_xlsx_adapter.py` 的核心单元测试（样式保留、富文本拆分、公式保护、多 Sheet 坐标、ZIP 炸弹/路径穿越拦截）。
4. **Stage 4（Phase 4）**：接入 `server/app.py`、`web/*`、`run.py` -> 补全 API 与 CLI 端到端测试，跑通全量测试并确认 `.gitignore` 隔离无回归。

### 硬性验收标准（Definition of Done）

1. **零依赖与测试全绿**：仅使用 Python 3.10+ 标准库，执行 `python -m unittest discover -s tests -v` 时所有既有 18 项测试与 V2 新增测试 100% 通过（0 failed / 0 error）。
2. **超网零假重叠**：仿真用例包含 `/23`（如 `10.88.68.4/23`）与相邻 `/24`（如 `10.88.71.4/24`）时，脱敏后两网段严格无交集，且 AI 推算出的 `.0/23`、`.1`、`.254`、`.x` 100% 精确还原。
3. **`.xlsx` 样式无损与精准定位**：
   - 使用标准库构造的 4-Sheet 测试工作簿（含合并单元格 `A1:H1`、填充色、`autoFilter`、`freezePanes`、富文本拆分占位符 `[DESC_`+`22]`、公式单元格），经 `mask_xlsx_bytes` 与 `restore_xlsx_bytes` 处理后，ZIP 内 `xl/styles.xml`、合并/冻结/筛选/公式节点 100% 完整保留，且不新增多余 Sheet；
   - 单元格中 `6.69`、`~0004` 等省略前段缩写不被误改，且 `residual_warnings` 精确报出对应的 `Sheet!Cell`。
4. **双入口可用**：Web 端 `/api/mask/xlsx`、`/api/restore/xlsx`（含非回环 Origin/Host 403 拦截）与 CLI `mask-xlsx` / `restore-xlsx` 批量处理均通过自动化测试。
5. **Git 敏感数据零泄露**：全流程运行后执行 `git status`，不得出现任何 `local_data/projects/`、`local_data/mappings/`、`local_data/audit/` 文件。
