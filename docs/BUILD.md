# 从源码构建和核查发行物

运行发行版只需单个 Linux 可执行文件。以下工具仅用于开发、测试和打包。

## 构建

- 在 Linux 构建机安装 GNU Make、Go 1.26.5 或更高版本、Node.js 24 LTS 或更新版本及 npm。实际验证版本见交付验证记录。
- `go.mod`、`go.sum` 和 `web/package-lock.json` 固定依赖。首次构建需能读取模块和 npm 仓库，或事先提供受信缓存。前端生产资源不使用 CDN。
- 在项目根目录执行以下命令。`VERSION` 使用简短的发布标识，由字母、数字、点、横线、下划线和加号组成。省略时使用当前 Git 描述。`ARCH` 默认使用构建主机的 Go 架构。

```sh
make build VERSION=1.4.0 ARCH=amd64
bin/portal version
bin/portal sbom > portal.cdx.json
bin/portal notices > THIRD_PARTY_NOTICES.txt
sha256sum bin/portal
```

`make build` 依次执行锁文件安装、生成本地字体子集、类型检查、Vite 打包、脚本样式预压缩、构建依赖清单及 Go 静态编译。已执行 `make web-deps` 的开发目录中，前端变更后运行 `make frontend`，再用 `make binary` 嵌入当前资源。仅修改后端时可以跳过前端构建。`OUT` 可指定目标文件。多个架构应在各自工作目录构建或依次构建，以免同时写入生成的清单。不要把本机的密钥、数据库或其他文件放入嵌入资源目录。

## 验证

```sh
go mod verify
make check
make race
cd web
npm audit
cd ..
govulncheck ./...
govulncheck -mode=binary bin/portal
```

请使用与项目 Go 编译器匹配的 `govulncheck`。如果默认 `go` 通过 `GOTOOLCHAIN` 切换到新版本而分析工具仍使用旧版标准库路径，先在当前 shell 中将工具链路径对齐，再做源码扫描。

```sh
export GOROOT="$(go env GOROOT)"
export PATH="$GOROOT/bin:$PATH"
export GOTOOLCHAIN=local
CGO_ENABLED=0 govulncheck ./...
```

需要跨层验证时，在构建机安装 Playwright 对应的 Chromium 和浏览器系统依赖，确保测试机的 127.0.0.1:11888 空闲。执行 `make e2e-only` 验证已构建的版本，或 `make e2e` 先重建再验证。测试启动六个隔离的 SSH 协议替身、一份临时数据库和打包好的 HTTPS 服务，以临时证书公钥固定浏览器连接。命令由测试替身处理。真实 OpenSSH、systemd 安装及主密钥演练应另在一次性虚拟机中进行，避免触碰生产服务。

## 材料清单

`portal sbom` 输出 [CycloneDX 1.6 JSON](https://cyclonedx.org/docs/1.6/json/) 文件。管理员可在「平台设置」下载相同文件和第三方许可。清单不含构建目录和本机凭据，不依赖网络请求。

- Go 运行时及使用的标准库内置模块取自当前工具链，应用导入的模块按 `go list -deps` 收集，附加 Go 模块校验值。工具链自带模块版本与应用直接使用的版本可以不同。
- 前端按 npm 生产依赖锁文件保守列出，包含可能经 tree shaking 移除的组件。SHA-512 对应 npm 分发归档。用于测试、字体子集生成和编译的开发依赖在完整锁文件中另行管理。
- 第三方声明来自实际模块和包的许可文件。`@uiw/react-codemirror` 和 `@uiw/codemirror-extensions-basic-setup` 4.25.19 的 npm 归档缺少许可正文，使用同一 gitHead 关联的 [上游 MIT 许可](https://github.com/uiwjs/react-codemirror/blob/c810d0d7065f66d21a185b34d4bc9fe41e21873c/LICENSE) 并核对散列。另收录 hash-wasm 的 SHA-256、Argon2 和 BLAKE2b C 实现、zstddec 内嵌 Zstandard 解码器和 Go Zstandard 编码器所用 xxhash 的声明。Portal SC 是从 Noto Sans SC 生成的本地字体子集，沿用 SIL OFL 1.1。
- 清单外的 `SHA256SUMS` 描述最终交付文件的实际字节。通过可信渠道校验，避免同时信任从未知位置取得的二进制和散列文件。清单没有提供独立的发布者签名。

## 嵌入目录保护

`make binary` 在编译前检查 `web/static` 和 `internal/provenance/release` 的目录、文件名和类型。意外放入的隐藏文件、源代码映射、数据库、密钥、链接和非预期文件会使构建失败。前端必须包含入口、样式、图标、终端、终端解压 Worker、文件校验 Worker、登录验证 Worker 和登录字体。`make check` 包含相应负面测试。单独调用 `go build` 不执行这些发布检查。

SBOM 根组件属性中 `portal:frontend:files` 表示前端文件数。`portal:frontend:sha256` 对内嵌资源中排序的路径和字节摘要清单进行 SHA-256。生成规则见 `web/scripts/embedded.mjs`，预压缩的资源按实际嵌入字节统计。目录检查只约束允许嵌入的文件类别，不能识别合法文件中人为写入的秘密。建议始终使用干净的源码树和锁文件构建。

## 检查本机发行程序

在完成一次可信的原生 Linux 构建后，用相同工具链、构建目录、版本和目标路径执行以下命令。此步骤需要 GNU binutils 的 `readelf`。它会运行给定的程序，**只对自己刚刚构建或已经确认可信的文件使用**。不要用它试运行来源未知的二进制。

```sh
make verify-binary VERSION=1.4.0 OUT=bin/portal
```

检查 ELF 解释器与动态段、不可执行栈、目录和文件类型、Go 入口及编译选项、版本、SBOM、第三方声明、Go 依赖校验值、前端摘要以及两个锁文件摘要。输出 SHA-256。此检查不代替签名验证、漏洞扫描、依赖审查或浏览器功能测试。

复现时使用两个独立的干净 Git 工作树、相同工具版本和构建参数，在两个目录中分别执行 `make build` 及 `make verify-binary`，最后用 `cmp` 比较二进制。避免把 `node_modules` 链接到项目目录之外，资源解析路径可能影响 Vite 分块。
