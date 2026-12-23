# local_data 目录说明

本目录用于存放本地项目配置与脱敏映射表，并由根目录 `.gitignore` 强制隔离：

- `project.example.json`：项目词典模板（仅含假数据，**进 Git**）。
- `projects/`：真实客户项目配置与词典 `<project_id>.json`（**Git 忽略**）。
- `mappings/`：真实脱敏映射表 `<project_id>.mapping.json`（**Git 忽略**）。
- `audit/`：本地审计导出目录（**Git 忽略**）。

请勿使用 `git add -f` 强制提交上述忽略目录中的任何文件。推荐启用防误提交钩子：

```bash
git config core.hooksPath .githooks
```
