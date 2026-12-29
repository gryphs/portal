# 参与改进 Portal

## 反馈与安全

- [故障反馈](https://github.com/gryphs/portal/issues/new?template=bug_report.yml)请说明版本、环境、复现步骤、预期与实际结果。
- [功能建议](https://github.com/gryphs/portal/issues/new?template=feature_request.yml)请描述谁在什么情况下遇到了困难，以及如何判断改进有效。
- [文档纠错](https://github.com/gryphs/portal/issues/new?template=documentation.md)请附上章节链接和对应版本。`main` 上的指南可能比发布时的离线手册更新。
- 涉及越权、凭据暴露或其他安全问题，请按[安全报告说明](SECURITY.md)私下联系维护者。普通工单、提交记录和 PR 附件中只使用脱敏的测试数据。

## 本地开发

先阅读[开发准则](AGENTS.md)和[代码职责](docs/ARCHITECTURE.md#代码职责)。使用有仓库权限的账号获取默认分支。在 Linux 开发机上按[构建手册](docs/BUILD.md)准备工具链。

```sh
gh repo clone gryphs/portal
cd portal
make build
./bin/portal version
```

`make build` 生成内嵌资源和依赖清单。首次构建后按改动范围选择检查，可以合并多次相关修改再做跨层验证。

| 改动 | 建议验证 |
| --- | --- |
| 文档和截图 | 核对版本、命令帮助、链接和图片。检查手机换行和敏感信息。用 `git diff --check` 检查空白问题。 |
| React 与 TypeScript | `npm --prefix web run check`。涉及交互时检查桌面、窄屏、键盘、加载与失败状态。 |
| Go 模块 | 对相关包执行测试，例如 `go test ./internal/remote`。涉及并发、会话或生命周期时增加竞态检查。 |
| 跨层行为 | 使用隔离测试环境执行 `make e2e`。已构建当前改动时可使用 `make e2e-only`，确保本机回环端口 11888 空闲。 |
| 发布准备 | 按[验收记录](docs/VERIFICATION.md)和[构建手册](docs/BUILD.md)核查竞态、前端类型、打包、浏览器、静态依赖及安装生命周期。 |

使用临时目录、测试凭据和受控 SSH 端。服务安装、卸载、主密钥与恢复演练请在一次性虚拟机中完成。不要用生产实例或真实节点进行破坏性测试。

## 提交修改

按目的拆分提交。在 [docs/CHANGELOG.md](docs/CHANGELOG.md) 追加修改内容、验证结果、已知局限和下一步。PR 概述使用者能看到的变化，说明未覆盖的场景。涉及登录、凭据、服务或数据格式时，说明升级影响和回退办法。界面改动可附脱敏前后对比。
