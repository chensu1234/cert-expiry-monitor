# cert-watcher

🔔 SSL/TLS Certificate Expiry Monitor — 跨平台证书监控与告警工具

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8?logo=go)](https://golang.org)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20macOS%20%7C%20Windows-blue?logo=windows)](https://github.com)
[![Build Status](https://img.shields.io/github/actions/workflow/status/cert-watcher/ci.yml?branch=main&logo=github)](https://github.com/cert-watcher/cert-watcher/actions)

**cert-watcher** 是一款轻量、实用的 SSL/TLS 证书监控工具，支持监控多个域名的证书到期时间，自动发送到期提醒，避免因证书过期导致的业务中断。

## ✨ 特性

- 🔍 **全协议支持** — 支持 HTTPS、SMTP、IMAPS、POP3S、FTPS 等任意基于 TLS 的服务
- ⏰ **智能监控** — 支持单次检查、定时轮询、cron 表达式三种模式
- 📊 **健康度评分** — 自动计算证书健康度（0-100分），直观了解证书状态
- 📨 **多通道告警** — 支持 Email、Webhook、Slack、Telegram、企业微信多种通知渠道
- 📈 **历史追踪** — SQLite 本地存储，每次检查结果可追溯
- 🕒 **时区感知** — 完整 UTC/本地时区支持，告警时间精准
- 📦 **开箱即用** — 零依赖部署，二进制下载即用
- 🔄 **自动发现** — 支持从配置文件、环境变量、命令行多途径配置
- 🌐 **IPv6 支持** — 完整支持 IPv6 环境下的证书检查

## 🏃 快速开始

### 安装

**macOS / Linux:**
```bash
# 使用 Homebrew
brew install cert-watcher

# 或下载二进制
curl -L https://github.com/cert-watcher/cert-watcher/releases/latest/download/cert-watcher-$(uname -s)-$(uname -m).tar.gz | tar -xz
sudo mv cert-watcher /usr/local/bin/
```

**Windows:**
```powershell
# 使用 Scoop
scoop bucket add extras
scoop install cert-watcher

# 或手动下载
# 访问 https://github.com/cert-watcher/cert-watcher/releases
```

**从源码构建:**
```bash
git clone https://github.com/cert-watcher/cert-watcher.git
cd cert-watcher
go build -o cert-watcher ./cmd/cert-watcher
```

### 快速使用

```bash
# 检查单个域名（默认端口 443）
cert-watcher check example.com

# 指定端口和超时时间
cert-watcher check mail.google.com:993 --timeout 10s

# 监控模式：每 24 小时检查一次
cert-watcher monitor --every 24h --config config.yaml

# 启动 Web 仪表板（默认 8080 端口）
cert-watcher serve --port 8080
```

## ⚙️ 配置说明

### 配置文件（YAML）

```yaml
# config.yaml
app:
  log_level: info           # 日志级别: debug, info, warn, error
  log_file: ./log/app.log   # 日志文件路径（留空则输出到 stdout）
  db_path: ./data/certs.db  # SQLite 数据库路径

monitor:
  timeout: 10s              # 每次检查的超时时间
  interval: 24h             # 自动监控间隔（monitor 模式）
  workers: 5                # 并发检查的协程数

notifiers:
  - type: email
    enabled: true
    recipients:
      - ops@example.com
    smtp:
      host: smtp.example.com
      port: 587
      username: alerts@example.com
      password: your-smtp-password
      from: cert-watcher@example.com

  - type: webhook
    enabled: true
    url: https://hooks.example.com/cert-alerts
    method: POST
    headers:
      Authorization: "Bearer your-token"

  - type: slack
    enabled: false
    webhook_url: https://hooks.slack.com/services/YOUR/WEBHOOK/URL
    channel: "#ops-alerts"

targets:
  - host: example.com
    port: 443
    alert_before: 30        # 提前 30 天发出告警
    tags:
      - production
      - frontend

  - host: mail.example.com
    port: 993
    alert_before: 14
    tags:
      - mail
```

### 环境变量

| 环境变量 | 说明 | 默认值 |
|---------|------|--------|
| `CERT_WATCHER_LOG_LEVEL` | 日志级别 | `info` |
| `CERT_WATCHER_DB_PATH` | 数据库路径 | `./data/certs.db` |
| `CERT_WATCHER_CONFIG` | 配置文件路径 | `config.yaml` |
| `CERT_WATCHER_NOTIFY_EMAIL` | 通知邮箱地址 | - |
| `CERT_WATCHER_SMTP_HOST` | SMTP 服务器 | - |
| `CERT_WATCHER_WEBHOOK_URL` | Webhook 地址 | - |

## 📋 命令行选项

| 选项 | 短选项 | 说明 | 默认值 |
|------|--------|------|--------|
| `check <host:port>` | - | 检查单个目标证书 | - |
| `--config <path>` | `-c` | 指定配置文件 | `config.yaml` |
| `--monitor` | `-m` | 启动定时监控模式 | `false` |
| `--serve` | `-s` | 启动 Web UI 服务 | `false` |
| `--port <port>` | `-p` | Web 服务端口 | `8080` |
| `--timeout <duration>` | `-t` | 检查超时时间 | `10s` |
| `--every <duration>` | `-e` | 监控检查间隔 | `24h` |
| `--cron <expr>` | | 使用 cron 表达式 | - |
| `--format <json|table|json>` | `-f` | 输出格式 | `table` |
| `--alert-before <days>` | `-a` | 提前告警天数 | `30` |
| `--verbose` | `-v` | 详细输出 | `false` |
| `--version` | | 显示版本号 | - |
| `--help` | `-h` | 显示帮助 | - |

## 📁 项目结构

```
cert-watcher/
├── bin/                      # 编译输出目录
│   └── .gitkeep
├── cmd/
│   └── cert-watcher/
│       └── main.go           # 程序入口
├── config/
│   ├── config.yaml           # 配置文件示例
│   └── config.go             # 配置加载逻辑
├── docs/
│   └── architecture.md       # 架构文档
├── log/                      # 日志目录
│   └── .gitkeep
├── pkg/
│   ├── checker/
│   │   └── checker.go        # 证书检查核心逻辑
│   ├── config/
│   │   └── config.go         # 配置解析
│   ├── models/
│   │   └── models.go         # 数据结构定义
│   ├── notifier/
│   │   └── notifier.go       # 通知模块（Email/Webhook等）
│   └── certdb/
│       └── certdb.go         # SQLite 数据库操作
├── src/                      # 辅助源码（占位）
├── tests/
│   └── checker_test.go       # 单元测试
├── .gitignore
├── LICENSE
├── README.md
├── go.mod
└── go.sum
```

## 🔧 使用示例

### 基础检查

```bash
# 检查单个域名
cert-watcher check example.com

# 检查多个端口
cert-watcher check example.com:443
cert-watcher check imap.example.com:993

# JSON 格式输出（便于集成）
cert-watcher check example.com --format json
```

### 配置文件监控

```bash
# 创建配置文件
cat > config.yaml << 'EOF'
targets:
  - host: example.com
    port: 443
    alert_before: 30
  - host: gitlab.example.com
    port: 443
    alert_before: 14
EOF

# 启动监控（每小时检查一次）
cert-watcher monitor --config config.yaml --every 1h

# 使用 cron 表达式（每天早上9点检查）
cert-watcher monitor --config config.yaml --cron "0 9 * * *"
```

### Web 仪表板

```bash
# 启动 Web UI
cert-watcher serve --port 8080

# 访问 http://localhost:8080 查看证书仪表板
```

### CI/CD 集成

```bash
# 在 CI 流水线中检查证书
EXPIRES=$(cert-watcher check example.com --format json | jq -r '.days_until_expiry')
if [ "$EXPIRES" -lt 30 ]; then
  echo "Certificate expires in $EXPIRES days!"
  exit 1
fi
```

## 📝 CHANGELOG

### [1.0.0] - 2026-05-14

#### ✨ 新增
- 初始版本发布
- 支持 HTTPS/SMTPS/IMAPS/POP3S/FTPS 等 TLS 协议证书检查
- 三种运行模式：单次检查、定时监控、Cron 表达式
- 多通道通知支持：Email、Webhook、Slack、Telegram、企业微信
- SQLite 本地存储检查历史
- Web 仪表板（证书列表、健康度评分、到期日历）
- 证书健康度评分算法（0-100分）
- 配置文件、环境变量、命令行三层配置
- 完整的单元测试覆盖

#### 🔧 改进
- 并发检查优化（可配置 worker 数量）
- 超时控制优化
- 日志分级输出

## 📄 许可证

MIT License - 详见 [LICENSE](LICENSE) 文件