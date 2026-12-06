# 参与贡献

感谢参与 Sealward。提交改动前请先创建 Issue，说明问题和预期行为；安全漏洞请遵循 `SECURITY.md`，不要创建公开 Issue。

## 开发环境

需要 Python 3.10 或更高版本：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-gui.txt
```

只修改命令行功能时，也可以仅安装 `requirements.txt`。

## 提交前检查

请在本地运行完整测试：

```bash
python -m unittest -v
QT_QPA_PLATFORM=offscreen python -m unittest -v test_gui
```

修改依赖或发布相关文件时，请同时运行：

```bash
python -m pip install pip-audit
python -m pip_audit -r requirements.txt --progress-spinner off
```

涉及文件格式、密钥派生、输出路径、临时文件或源文件删除的改动，必须包含成功路径和失败路径测试。

## 提交要求

- 每个提交聚焦一个明确改动；
- 不提交虚拟环境、密钥、密码、真实加密文件或个人信息；
- 新增功能需要同步更新 README；
- 修复安全问题时，在漏洞公开前避免在 PR 标题和描述中披露可直接利用的细节。
