# Net-Desensitizer

系统集成行业本地离线脱敏工具（V1 MVP）。仅依赖 Python 3.10+ 标准库与原生 HTML/CSS/JS，零外部网络请求、零第三方依赖。

## 启动方式

- Windows：双击 `start.bat`
- 命令行：
  ```bash
  python run.py
  ```
  服务仅绑定 `127.0.0.1`（默认端口 `18765`，被占用时自动顺延），启动后自动打开默认浏览器。可选参数：`--port <PORT>`、`--no-browser`。

## 跨机同步与敏感数据隔离

代码与内置规则可自由 `git clone` / `git pull`；真实客户词典和映射表由 `.gitignore` 严格隔离：

- `local_data/projects/`（已忽略）
- `local_data/mappings/`（已忽略）
- `local_data/audit/`（已忽略）

推荐启用防误提交钩子：

```bash
git config core.hooksPath .githooks
```

## 核心流程

1. **Pass 0**：白名单与掩码保护（子网掩码、反掩码、组播 `224.0.0.0/24`、公共 DNS、软件版本号、项目额外白名单）。
2. **Pass 1**：项目自定义词典（最长匹配优先）。
3. **Pass 2**：厂商配置上下文规则（默认开启华为 VRP、华三 Comware；思科 IOS/NX-OS 可选开关），自动提取 `sysname`/`hostname` 并全局联动。
4. **Pass 3**：实体规则（IPv4 保网段一致映射与碰撞避让、IPv6、MAC 保风格、BGP ASN、SN/专线号、手机号、邮箱、身份证、内网域名）。
5. **Pass 4**：基于当前项目映射表的单轮最长匹配可逆还原。
6. **Pass 5**：审计扫描，提示可疑未脱敏组织词、残余凭证关键字、高熵长串及 `description` 提醒，支持一键加入项目词典并重跑。

## 运行测试

```bash
python -m unittest discover -s tests -v
```
