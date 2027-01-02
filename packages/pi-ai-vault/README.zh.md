# pi-ai-vault

[English](README.md)

ai-vault 的 pi 扩展——**omp 也能直接装同一个包**（omp 是 pi 的兼容分支，清单和工具 API 一致；差别只在 `src/host.ts` 的运行时探测里）。

它把本地加密密码库交给 [`ai-vault`](https://www.npmjs.com/package/@xiaolikt/ai-vault) 这个 Rust CLI：一台电脑一个库（`~/.ai-vault`），所有 agent 共用。插件本身不做加解密，只持有会话令牌。

## 安装

```bash
pi install npm:pi-ai-vault        # pi，自动带上 ai-vault CLI
omp plugin install npm:pi-ai-vault  # omp，同一个包
```

然后在该宿主的会话里：

```
/vault init
```

（弹窗设主密码，两次。有桌面就开 zenity，没有就退回宿主自己的输入框。）

插件自己开的提示（Bitwarden 主密码、新条目的名称、注入前的确认）有窗口也走窗口：Linux 是 zenity，Windows 是 CLI 的 dialog.exe；macOS 和没有桌面的机器退回宿主自己的输入框。取消不会再问第二遍；调用被取消时窗口跟着关。

不想用 npm 也可以从仓库装：`pi install git:github.com/xiaolikt/ai-vault`。

## 工具

| 工具 | 作用 | 结果含密钥？ |
|---|---|---|
| `vault_list` | 本地库条目元数据 | 否 |
| `vault_get` | 读一条的元数据：**先本地库，再 Bitwarden**；Bitwarden 命中按 `bitwarden.import` 处理（问 / 导入） | 否 |
| `vault_run` | 用本地条目的密钥（`$VAULT_SECRET`）跑一条命令，输出擦洗 | 否 |
| `vault_fill` | 把本地或 Bitwarden 登录密码填入 OpenCode Browse MCP 标签页，不提交 | 否 |
| `vault_add` | 新建或更新本地条目，登录密码可直接传入或手动输入 | 否 |
| `vault_import` | 确认后将匹配的 Bitwarden 条目导入本地库 | 否 |
| `bw_save` | 把本地单条条目复制回 Bitwarden（先确认） | 否 |
| `vault_export` | 把本地条目批量复制回 Bitwarden，整批一次确认 | 否 |
| `bw_list` / `bw_run` / `bw_clipboard` / `bw_reveal` | 在线 Bitwarden（`bw` CLI） | 否，`bw_reveal` 除外 |
| `bw_create` | 在 Bitwarden 新建条目，可直接传入登录密码 | 否 |
| `bw_edit` | 原地修改一个 Bitwarden 条目：只改点名的，先弹窗列出全部改动 | 否 |
| `bw_delete` | 删除一个 Bitwarden 条目；默认进回收站，`permanent: true` 彻底删除（每次都确认） | 否 |
| `bw_inject` | 注入 bash 环境（**仅 pi**，omp 不注册） | 否 |
| `ente_list` | Ente Auth 条目元数据 | 否 |
| `ente_code` | 当前 TOTP/Steam 验证码（默认每次确认） | 是，除非 `ente.confirm` 关闭 |

### 保存 Agent 已有的登录密码

Agent 已获取或生成登录密码时，可通过 `vault_add`、`bw_create` 或 `bw_edit` 的顶层参数 `password` 直接保存。密码通过标准输入传给 CLI，写入仍遵循已有的确认设置。工具结果不回显密码，但宿主可能在会话记录或日志中保留工具参数。请勿让用户把密码发到聊天里。

省略 `password` 时，新建登录条目会弹窗询问密码，更新条目则保留原密码。如需手工修改 Bitwarden 登录密码，改用 `secrets: ["password"]`。请勿把密码放进 `fields` 或 `notes`。此参数不能解锁保险库或修改主密码。


`bw_list` 每次都会重新读取 Bitwarden CLI 的本地列表。用 `search: "sshKey"` 可以列出 SSH 密钥及其指纹，也可以按名称、用户名、任一 URI 或指纹搜索。若缺少刚更新的条目，带上 `sync: true` 重试即可先同步服务器。在当前解锁会话仍有效时，无需再次输入主密码。

使用 SSH 密钥时，把 `bw_list` 返回的条目 ID 和 `field: "privateKey"` 传给 `bw_run`（单次命令）或 `bw_inject`（Pi 会话）。扩展会统一换行符并补齐末尾换行，保留原有的操作确认。无需在命令中再次执行 `bw unlock`。此字段不支持复制到剪贴板或明文显示。

## 命令

```
/vault init | unlock | lock | status | list | add | remove
/vault grant <名称> [分钟] | revoke <名称|all> | audit [n]
/vault import <bitwarden.json> | import-bw [搜索词]
/bw status|unlock|lock|clear
```

先运行 `bw login`，再用 `/bw unlock`。优先复用有效会话，否则按正常读取权限使用已解锁的
本地库中的登录条目 `bw-cli`（可用 `AI_VAULT_BW_ENTRY` 指定其他名称）。没有可用的本地会话
或没有该条目时，在密码窗口直接输入 Bitwarden 主密码，不会自动保存为登录条目。不要在聊天中输入主密码。

## 解锁模式

本地库什么时候要主密码，由这台机器的模式决定（`/vault mode`，切换要主密码）：

| 模式 | 行为 |
|---|---|
| `time`（默认，4 小时） | 问一次，之后机器上所有 pi/omp 进程共用这次解锁 N 小时 |
| `every` | 每次调用都问；不留任何能打开库的东西 |
| `never` | 永远不问，读取也不弹确认窗——「agent 可以自由使用」的那批密码 |

默认（`time`）读取同样不弹窗：解锁会话的主密码就是授权，每次读取仍记审计。`/vault confirm on` 让每次读取都弹窗。

`vault_get` 只返回元数据，不返回密钥。找不到本地条目时会去 Bitwarden 搜；命中后按 `bitwarden.import` 处理：

| `bitwarden.import` | 行为 |
|---|---|
| `ask`（默认） | 给你看元数据 → 问「导入 ai-vault 吗？」 |
| `always` | 命中直接导入并返回元数据，不开窗口 |
| `never` | 只返回元数据，永不写入本地库 |

要用密钥：本地条目用 `vault_run`，Bitwarden 条目用 `bw_run` / `bw_inject` / `bw_clipboard`；值都不会进入对话。

**OpenCode Browse MCP**：先用 `snapshot()` 获取密码框引用，再调用 `vault_fill`，例如 `{"name":"Example","tab":123,"ref":"e12","origin":"https://login.example.com"}`。使用在线 Bitwarden 时加 `"source":"bitwarden"`，`name` 填条目 ID。插件直接用标准输入调用 `~/.local/bin/browse`（其他安装位置请把 `AI_VAULT_BROWSE_BIN` 设为可信 CLI 的绝对路径），需要和 MCP 共用可信中继。无需额外技能、剪贴板或 `vault_run`。只填顶层页面可见的密码框，要求 HTTPS（本机回环地址除外），实际来源必须匹配保存的网址；无网址时每次另行确认。密码会经过中继到达目标网页，不要在不可信页面或录制过程中使用。

在 omp 的浏览器 eval prelude 里，`tab.fillSecret(selector, { name, field?, reason? })` 可以直接用本地 ai-vault 条目填页面字段：扩展注册 `ai-vault` 密钥源，浏览器宿主解析条目（确认窗会显示标签页、URL 和选择器）并在宿主侧填入页面。值不经过 eval 单元格、工具结果或对话记录；拒绝则填入失败。（上游 pi 没有浏览器 prelude，因此不会注册。）

`bitwarden.import = always` 不会关掉 `bw_run` / `bw_inject` / `bw_clipboard`
每次使用前的 `Allow`。要关这个窗口，用 `/vault settings bitwarden.confirm false`
（需要主密码）；`bw_reveal` 仍然每次确认。本地库锁着、读不到策略时也会继续弹窗。

所以默认情况下 **只有你同意导入的密码才会进 ai-vault**。Bitwarden 自己的主密码请求频率也有单独设置（`bitwarden.unlock`：`never` / `time`），用 `/vault settings` 查看和修改。

## Ente

`ente` CLI 自己登录一次（`ente account login --app auth`），插件只是它的客户端：`ente_list` 只给元数据，`ente_code` 默认每次弹窗确认。可用 `/vault settings ente.confirm false` 关闭（需要主密码）；本地库锁着、读不到策略时仍会弹窗。

想完全免钥匙串：`ente vault key generate` → `/vault settings ente.unlock never` → 用 `/vault ente-key` 粘贴密钥。密钥由 ai-vault 加密封存。详见仓库 README。

## 安全边界（一句话版）

模型的 `bash` 能找到会话令牌、能 `list`，但**签不出读取确认**（签名密钥只在插件进程内存里）、**改不了令牌文件**（带 HMAC，改了就作废）、**免费拿不到 `grant`**（要主密码）。详见仓库 README「安全」一节。

## 隔离

每个会话、每个子代理各自 `ai-vault unlock`，拿自己的令牌和读授权；父会话的解锁子代理继承不到。空闲 10 分钟自动失效，`/new`、`/fork`、退出会清掉本绑定的令牌。

完整说明（CLI 参数、退出码契约、Bitwarden 擦洗、审计、安全模型）见仓库 README：https://github.com/xiaolikt/ai-vault

MIT
