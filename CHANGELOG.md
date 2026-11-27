# 更新日志

## 2026-11-27 — 开源 6.3 正式版

把 6.3 正式版主程序与打包脚本纳入版本库。6.3 的安装包此前已于 2026-08-20 发布在 Releases（`liangdun6.3setup.exe`，210,962,784 字节，SHA-256 `c421df35fc20e5feea1986f9bfa8cdb47a9f5376fbd0750eb93da6e2a1fda3d7`），本次补齐源码，并把 `6.3` 标签移到包含 6.3 源码的提交，使该发行版的源码包与安装包同源。

### 新增源码

| 仓库路径 | 内部版本 | 来源（本地路径） | 说明 |
|----------|----------|------------------|------|
| `src/current/6.3.py` | v6.3.0 | `6.3\main.py` | 6.3 正式版主程序（14,853 行） |

### 新增打包资源

| 仓库路径 | 说明 |
|----------|------|
| `installer/6.3.iss` | 6.3 的 Inno Setup 打包脚本 |

### 6.3 相对 6.2 的主要变化

- **隔离箱加密** — 样本落盘前用 AES-GCM 加密（`_QuarantineCipher`），主密钥经 DPAPI + 机器 GUID 派生；缺少 `cryptography` 时直接拒绝隔离（fail-closed）
- **隔离区防篡改** — `meta.json` 的原始路径 / 威胁名 / 时间 / qid 参与 HMAC，被改动则拒绝恢复
- **恢复路径加固** — 禁止恢复到系统目录，先解密到临时文件再原子 rename，避免半截文件
- **样本导出** — 逐个解密后写入 ZIP 条目，qid 作为 AAD 校验
- **文件 ACL 收紧** — `_win_set_file_acl_allow_only_user()` 让隔离文件只授权当前用户
- **UI 重构** — 语义设计令牌（`T` / `get_theme_tokens()`）、圆角 `Card` 容器、`IconKit` 矢量图标

### 依赖订正

- `requirements.txt` 补上 `cryptography>=41.0`：6.3 起它是**硬依赖**，缺失会导致隔离功能不可用

### 未收录的文件

| 本地路径 | 原因 |
|----------|------|
| `6.3\LiangDunSecurity.exe`、`6.3\liangdun6.3setup.exe` | 构建产物，改由 GitHub Releases 分发 |
| `6.3\clamav\`（248 MB） | ClamAV 引擎与病毒库，GPL v2，体积过大，请从官方渠道获取 |
| `6.3\iMonitor\`、`6.3\iMonitorSDK\`、`6.3\iSDK\`（合计 66 MB） | 第三方闭源内核驱动，6.2 的对应版本已归档在 `sdk/6.2/` |
| `6.3\SHA256结果20260820200117.txt` | 构建校验记录，非源码 |

### 许可与使用说明（同日补充）

- 确认本仓库与 6.3 主程序源码以 **MIT** 发布（见 `LICENSE`）。本地 `6.3\pyproject.toml` 的 `license` 字段原为 `GPL-2.0-only`，已更正为 `MIT`（该文件不入库）。
- README 新增《怎么用》，面向普通用户：下载安装包 → 安装 → 打开即可扫描；安装包自带 ClamAV 引擎与病毒库快照，无需安装 Python，联网后点「病毒库更新」即可升级。
- 原《快速开始》改名《源码运行（开发者）》，并明确 ClamAV 引擎、YARA 规则集、恶意样本哈希库都需要使用者自行下载（仓库不收录，原因是体积与授权）。
- README《安全说明》订正：6.3 起隔离区用 AES-GCM 加密存放样本并带 HMAC 防篡改；"仅做文件移动"只适用于 6.2 及更早版本。

---

## 2026-09-25 — 开源 6.1 Pro 与 6.2

把本地两个此前未开源的版本补齐进仓库，并同步整理目录。

### 新增源码

| 仓库路径 | 内部版本 | 来源（本地路径） | 说明 |
|----------|----------|------------------|------|
| `src/current/6.1pro.py` | v6.1.0 | `6.1pro\main_fixed.py` | 6.1 Pro 主程序 |
| `src/current/6.2.py` | v6.2.0 | `6.2\main.py` | 6.2 正式版主程序 |

> 两个目录中的备用文件 `6.1pro\main2fix.py`（内部 v6.0.0）与 `6.2\main_fixed.py`（内部 v6.1.0）均为历史中间态，**未收录**。

### 新增第三方 SDK

| 仓库路径 | 内容 |
|----------|------|
| `sdk/6.1pro/iSDK/bin/` | iSword.dll / iSword.sys / iSword64.dll / iSword64.sys |
| `sdk/6.2/iSDK/` | README.md + inc/ 头文件 + bin/ 二进制 |
| `sdk/6.2/iMonitor/` | inc/ 头文件 + bin/ 二进制（含 iMonitor.rule / iMonitor.scer） |

> 这些是第三方**闭源内核驱动**，随源码归档但不在本项目 MIT 许可范围内，详见 README 的《许可证》一节。

### 新增打包资源

| 仓库路径 | 说明 |
|----------|------|
| `installer/6.2.iss` | 6.2 的 Inno Setup 打包脚本 |
| `installer/app.ico` | 安装包图标 |

### 未收录的文件

| 本地路径 | 原因 |
|----------|------|
| `6.1pro\pfx\cs.pfx`、`generatedDigital.pfx`、`cer.cer` | **代码签名私钥**，仓库 `.gitignore` 已明确严禁提交 `*.pfx` |
| `6.2\liangdun.pfx` | 同上 |
| `6.1pro\clamav\`、`6.2\iMonitor`（引擎部分） | ClamAV 引擎与病毒库体积过大且为 GPL v2，请从官方渠道获取 |
| `6.1pro\Output\ld6.1prosetup.exe`、`6.2\Output\ld6.2.exe` | 构建产物，改由 GitHub Releases 分发 |

### 文档订正

- **下载章节** — 新增 Releases 入口，标注 6.4 为最新版
- **版本谱系** — 补入 `6.1pro.py`（v6.1.0）与 `6.2.py`（v6.2.0）
- **目录结构** — 补入 `sdk/`、`installer/` 两个新目录
- **许可证** — 补充 iSwordSDK / iMonitorSDK 的第三方闭源声明

---

## 2026-09-19 — 仓库结构整理

对仓库做了一次结构整理：按文件类型归类到 `src/`、`data/`、`releases/`、`docs/`，补上缺失的许可证与忽略规则，并订正文档中过时的版本信息。

**重要：仓库目录只是归档方式，不是程序运行目录。** 程序运行时要求 `clamav/` 与主程序 `.py` 同级，详见 [README](README.md) 的《真实运行目录》一节。

### 文件移动对照表

| 原路径 | 新路径 | 说明 |
|--------|--------|------|
| `6.1.py` | `src/current/6.1.py` | 当前版本主程序 |
| `v1.py` | `src/legacy/v1.py` | |
| `v4.py` | `src/legacy/v4.py` | |
| `v4_plus.py` | `src/legacy/v4_plus.py` | |
| `5.5.py` | `src/legacy/5.5.py` | |
| `6.0.py` | `src/legacy/6.0.py` | |
| `git5.4/liangdun.py` | `src/legacy/5.4-liangdun.py` | 内部版本串为 v5.2.4 |
| `00001–00011.md5.txt` | `data/md5-signatures/` | MD5 特征库分片 |
| `webshells_index.zip` | `data/yara/webshells_index.zip` | YARA 规则集 |
| `liangdunv2.zip` | `releases/liangdunv2.zip` | |
| `-5.0open.zip` | `releases/5.0-open.zip` | 去掉文件名开头的连字符 |
| `-5.2plus.zip` | `releases/5.2-plus.zip` | 去掉文件名开头的连字符 |
| `doc/*.png` | `docs/images/screenshot-01–08.png` | 改为 ASCII 文件名 |
| `fi'l` | `docs/intro-article.md` | 原文件名疑似误敲 |
| `git5.4/clamav/README_YARA.txt` | `docs/clamav-yara.md` | |
| `git5.4/clamav/大小原因请自行前往官方网站下载.txt` | *已删除* | 空文件，内容并入 `src/current/clamav/README.md` |

### 新增文件

| 文件 | 说明 |
|------|------|
| `LICENSE` | MIT 许可证（README 原先声明 MIT 但仓库中无此文件） |
| `CHANGELOG.md` | 本文件 |
| `.gitignore` | 忽略运行数据、构建产物、ClamAV 二进制，并**显式忽略证书与密钥**（`*.pfx`、`*.key`、`*.pem`、`secret.key` 等） |
| `src/current/clamav/README.md` | 说明 ClamAV 引擎的放置方式与获取途径 |
| `src/legacy/requirements.txt` | 历史版本（CustomTkinter 时代）的依赖 |

### 文档订正

- **版本谱系补全** — 原 README 只记录到 `v4_plus.py`，遗漏了 `5.4`、`5.5`、`6.0`、`6.1` 四个版本，现已补全
- **依赖订正** — 原 `requirements.txt` 只有 3 项，与实际导入不符。现已按技术代际拆分：
  - `v1`/`v4`/`v4_plus` 使用 **CustomTkinter**，依赖 `customtkinter`、`pystray`、`Pillow`、`requests`
  - `5.4` 之后改用**原生 tkinter**，核心依赖仅 `psutil`，另有若干可选增强
- **移除 `pywin32`** — 原文档要求安装 `pywin32`，但代码中的注册表操作使用标准库 `winreg`，实际并不需要
- **版本号说明** — 文件名中的编号是修订序号，与代码内部 `APP_VERSION` 不一致：`6.0.py` 与 `6.1.py` 内部都声明 `v6.0.0`，`git5.4/liangdun.py` 内部声明 `v5.2.4`

---

## 历史版本

### 2026-04-05
- 修复部分进程误报
- 优化启动速度，降低资源占用
- 界面细节优化

### 2026-04-01
- 新增文件清理功能
- 修复闪退问题

### 2026-03-28
- 首个版本发布，基础进程监控 + 文件扫描
