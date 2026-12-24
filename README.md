# Net-Desensitizer

系统集成行业本地离线脱敏与还原工具（V2）。仅依赖 Python 3.10+ 标准库与原生 HTML/CSS/JS，零外部网络请求、零第三方依赖。

## 启动与使用方式

### 1. Web 图形界面
- Windows：双击 `start.bat`
- 命令行：
  ```bash
  python run.py
  ```
  服务仅绑定 `127.0.0.1`（默认端口 `18765`，被占用时自动顺延），启动后自动打开默认浏览器。可选参数：`--port <PORT>`、`--no-browser`。
- 支持文本与 `.xlsx` 两种输入：
  - 文本模式：提供「编辑-脱敏」与「脱敏后文本对照」（左右同行对齐）双视图，支持从替换对照表点击原值直接跳转定位。
  - Excel 模式：在「脱敏 / 还原」模式下分别支持导入 `.xlsx` 脱敏与 AI 巡检表还原导回（保留原样式、合并单元格、冻结窗格、筛选器与公式），并在审计面板输出 `Sheet!Cell` 残余核查清单。

### 2. CLI 批量处理 `.xlsx`
支持单文件、多文件及通配符，自动输出 `<原名>_masked.xlsx` 或 `<原名>_restored.xlsx`，绝不覆盖源文件：

```bash
# 批量脱敏 Excel
python run.py mask-xlsx *.xlsx --project default [--output-dir out] [--vendors huawei,h3c,cisco] [--ip-mode subnet_preserve|placeholder] [--mask-description] [--one-way-secrets] [--omit-cert-chain]

# 批量还原导回 Excel
python run.py restore-xlsx *_masked.xlsx --project default [--output-dir out]
```

## 跨机同步与敏感数据隔离

代码与内置规则可自由 `git clone` / `git pull`；真实客户词典、映射表与审计日志由 `.gitignore` 严格隔离：

- `local_data/projects/`（已忽略）
- `local_data/mappings/`（已忽略）
- `local_data/audit/`（已忽略）

推荐启用防误提交钩子：

```bash
git config core.hooksPath .githooks
```

> 若从 V1 升级且旧项目曾包含 `/23` 等宽掩码配置，建议新建项目或清空旧映射表后重新脱敏一次，以启用 V2 超网对齐分桶。

## 核心能力与流水线

1. **Pass 0（白名单与掩码保护）**：子网掩码、反掩码、组播 `224.0.0.0/24`、公共 DNS、软件版本号、项目额外白名单。
2. **Pass 1（项目自定义词典）**：最长匹配优先。
3. **Pass 2（厂商配置规则）**：华为 VRP、华三 Comware 及思科 IOS/IOS-XE（含 SNMPv3、TACACS/RADIUS、VTY、NTP、FHRP、可选 `略过证书链` 为 `! [certificate omitted]`），自动提取 `sysname`/`hostname` 并全局联动。
4. **Pass 3（网络与实体规则）**：`/20`~`/23` 超网自然边界整块对齐、IPv4 保网段一致映射与碰撞避让、IPv6、MAC 保风格、BGP ASN、SN/专线号、手机号、邮箱、身份证、内网域名。
5. **Pass 4（两级单轮可逆还原与残余扫描）**：第一级精确查表还原，第二级基于 `subnet_buckets` 反推衍生网络号、边界 IP 与 `.x` 简写；只读扫描省略前缀缩写（如 `6.69`、`~0004`）及公式引用并输出 `Sheet!Cell` / `L<行号>` 核查清单。
6. **Pass 5（审计扫描与日志持久化）**：提示可疑未脱敏组织词、残余凭证关键字、高熵长串及 `description` 提醒，所有告警与忽略操作保存至 `local_data/audit/` 并支持网页端撤销误点。
7. **OOXML 适配器（`adapters/xlsx_adapter.py`）**：纯标准库原地读写 `xl/sharedStrings.xml` 与 `inlineStr`，处理富文本 `<r>` 拆分并拦截旧版 `.xls`/加密文件、路径穿越与 ZIP 炸弹。

## 规格文档与测试

- 设计规格：[SPEC.md](SPEC.md)（V1 基线）、[SPEC_V2.md](SPEC_V2.md)（V2 规格）
- 运行全部单元测试：
  ```bash
  python -m unittest discover -s tests -v
  ```
