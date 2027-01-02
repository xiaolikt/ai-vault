# ai-vault

[English](README.md)

一台电脑一个加密密码库。`ai-vault` 是一个 Rust 写的 CLI，库文件、加解密、桌面弹窗全在它里面；pi / omp 的插件只是它的客户端，不再各存一份。

```
~/.ai-vault/store.json      ChaCha20-Poly1305 + scrypt，0600
~/.ai-vault/audit.log       谁在什么时候读了什么，从不记值
~/.ai-vault/store.lock      多进程读改写时的文件锁
$XDG_RUNTIME_DIR/ai-vault/sessions/<token>.json   解锁令牌（0600，tmpfs）
%TEMP%\ai-vault\sessions\<token>.json             Windows：同样的内容，用户目录下的普通文件
```

因为位置是固定的、由 CLI 独占的，所以同一台机器上 pi、omp、脚本、别的 agent 拿到的都是同一批已导入的密码，不会再出现「这个 agent 导过、那个没导过」。

## 为什么是 CLI + 插件

- **加密只有一份实现**（Rust），插件里没有密钥、没有 crypto 代码，也没有第二份库。
- **会话不在 agent 进程里**：`ai-vault unlock` 派生 key 后写一个短命令牌文件，插件只持有令牌 id。agent 崩了、被 reload、换会话，key 都跟着令牌一起过期。
- **弹窗只有一份逻辑**：密码窗口都由 CLI 进程拥有——终端用户走 CLI 自己的弹窗，插件走受监督的 `prompt-password`（插件关掉管道即可取消）。开不了窗口时返回退出码 `3`，插件才用自己的输入框，绝不出现两个窗口抢输入。
- **换宿主很容易**：任何语言写的新 agent 只要会跑 `ai-vault get <名字> --json` 就能用同一个库。

## 语言

文档默认是英文，[README.zh.md](README.zh.md) 是中文版。CLI 和插件的弹窗、提示、消息默认英文，
设置 `AI_VAULT_LANG=zh`（或 locale 为 `zh_*`）后变中文；插件会把语言传给 CLI，两边一致。宿主
要解析的文本——退出码、`needs-ui:`、错误模式——永远不变。

## 安装

### npm

三个包：

| 包 | 内容 | 谁装 |
|---|---|---|
| `@xiaolikt/ai-vault` | `bin/ai-vault.cjs` 转发器 + Rust 源码 | 想只要 CLI 的人 |
| `@xiaolikt/ai-vault-linux-x64` | 预编译二进制，`os/cpu` 限定 | 被上一条自动拉下来 |
| **`pi-ai-vault`** | pi/omp 插件（`vault_*` + `bw_*` 工具） | pi 或 omp，依赖上一条 |

```bash
npm i -g @xiaolikt/ai-vault      # 只要 CLI
pi install npm:pi-ai-vault       # 插件（自动带上 CLI）
omp plugin install npm:pi-ai-vault
```

插件本身就是 pi 的扩展清单，omp 是 pi 的兼容分支，**同一个包在两个宿主里都能用**：omp 上会自动注册 `bw_run`、pi 上还会多一个 `bw_inject`，差别只在 `src/host.ts` 的运行时探测里。

npm 上的裸名 `ai-vault` 已被别人占用（3.5.1），所以 CLI 用 scope。主包里的 `bin/ai-vault.cjs` 只是个转发器：找到 `@xiaolikt/ai-vault-<os>-<arch>` 里的真二进制，把 argv、stdio 和**退出码**（3/4/5 是宿主契约，不能改）原样交出去。

发布（需要 `npm login`）：

```bash
./scripts/stage-npm.sh                  # 编译并staging到 npm/linux-x64
npm publish npm/linux-x64 --access public
npm publish --access public
```

邮箱 OTP 2FA 的账号不能直接用 `--otp` 发布（npm 会回 `E403 ... granular access token with bypass 2fa enabled is required`）。做法：网页 Settings → Access Tokens → **Granular Access Token**，勾上 *Bypass 2FA*、权限 *Read and write (publish and stage)*，把令牌写进 `~/.npmrc`：

```bash
printf '//registry.npmjs.org/:_authToken=%s\n' "<token>" > ~/.npmrc && chmod 600 ~/.npmrc
```

这类令牌 npm 会在 2027 年 1 月起逐步作废，届时改用 trusted publishing 或 TOTP 2FA。

别的平台要有自己的二进制包：`./scripts/stage-npm.sh darwin-arm64 --from <交叉编译产物>`。darwin 的两个包已经列在 `optionalDependencies` 里，还没发布时 npm 会跳过 optional 依赖，所以列表可以先于包存在。没有匹配的平台包时，shim 会明确报错并提示 `cargo install --path crates/ai-vault`。`--from` 会拒绝早于上一次改版本号的二进制；能在本机运行的二进制，还必须自报正在发布的版本。

### 平台

| 平台 | 状态 |
|---|---|
| Linux x64 / arm64 | ✅ 已发布（`@xiaolikt/ai-vault-linux-x64` / `-linux-arm64`） |
| Windows x64 | ✅ 已发布（`@xiaolikt/ai-vault-win32-x64`），对话框走系统自带的 Windows PowerShell + WinForms |
| macOS arm64 / x64 | ✅ 已发布（`@xiaolikt/ai-vault-darwin-arm64` / `-darwin-x64`），由 `.github/workflows/build.yml` 在 macOS runner 上构建——Apple SDK 别处拿不到 |

跨平台的部分：
- **加密/存储**：纯 Rust（chacha20poly1305、scrypt、hmac、sha2、base64、zeroize）
- **文件锁**：`fs4`（Linux/macOS 用 flock，Windows 用 LockFileEx）
- **权限**：Unix 设 0600/0700；Windows 没有位权限，靠 `%USERPROFILE%\.ai-vault` 的 ACL
- **会话目录**：Linux `$XDG_RUNTIME_DIR`、macOS `$TMPDIR`、Windows `%TEMP%`，都是每人一份；Linux 上是 tmpfs，Windows 上是普通目录，过期的令牌由下一次 `ai-vault` 运行清掉
- **弹窗**：Linux zenity / macOS osascript / Windows PowerShell+WinForms，同一套 `Answer` 契约（`NoUi` 才回退到宿主输入框）

自己交叉编译（不需要 Mac/Windows 机器）：

```bash
cargo install cargo-zigbuild
rustup target add aarch64-unknown-linux-gnu x86_64-pc-windows-gnu
cargo zigbuild --release --target aarch64-unknown-linux-gnu
cargo zigbuild --release --target x86_64-pc-windows-gnu
./scripts/stage-npm.sh linux-arm64 --from target/aarch64-unknown-linux-gnu/release/ai-vault
./scripts/stage-npm.sh win32-x64  --from target/x86_64-pc-windows-gnu/release/ai-vault.exe
```

`stage-npm.sh` 两种写法都收：npm 平台名（`darwin-arm64`）或 Rust triple（`aarch64-apple-darwin`）。macOS 的二进制只能用 Apple SDK 链，所以留给 CI（tag push 时自动构建 + 发布）。

### Windows

- **插件直接启动 `ai-vault.exe`。** Node 不带 shell 跑不了 npm 的 `.cmd`/`.ps1` 包装器，所以插件直接解析 `@xiaolikt/ai-vault-win32-x64` 里的二进制；只有包装器时，读出它指向的目标，用自己的 Node 启动。
- **弹窗需要交互式会话。** 服务、"用户未登录也运行"的计划任务、sshd 会话里没有可见桌面，CLI 会返回退出码 3（`needs-ui`），改用宿主输入框。没人应答的窗口和 Linux 一样在 600 秒后关闭，按取消处理。
- **弹窗里输入的内容一律是 UTF-8**，不管控制台代码页是什么（中文 Windows 是 936）。打不开的窗口报成 `needs-ui`，不会被当成取消。
- **任何文字都能输入。** Windows 会在密码编辑控件里关掉输入法（免得候选窗露出输入内容），中文主密码此前根本打不进去。现在输入框是普通文本框，只用颜色把文字藏起来：上面画着每个字符一个圆点和光标，另有一个「显示」勾选框可以看明文。
- **窗口跟随屏幕和主题**，就像 zenity 跟随 GTK 主题：按显示比例排版（缩放高于 100% 时启用 DPI 感知），系统应用是深色时窗口和标题栏也是深色，唯一的肯定按钮用系统强调色、放在最右边（和 GNOME 对话框一样），「取消」只是文字。字体用 Microsoft YaHei UI 或 Segoe UI，图标是系统的盾牌。确认框里「拒绝」和「允许」等权重，回车是「拒绝」。
- **弹窗出来就在前台，直接能打字。** Windows 只把前台给当前在前台的进程、它启动的进程或最后收到按键的进程；agent 的 CLI 在终端宿主（herdr、VS Code）下面隔了好几层进程，弹出来的窗口只在最上面却不激活，密码得先点一下窗口才能输。现在窗口先照常请求前台，不行就借一下前台线程的输入、再不行敲一下 Alt；前面的菜单正好关着之类的原因拒了，就过一会儿再试；都不行（比如前面的窗口是提权的）任务栏按钮一直闪，直到用户过来。窗口一开，别处敲的字就进这个窗口；确认框里乱按的回车是「拒绝」。
- **确认框文字多了会变高。** 保存条目的那段话（条目、字段、URI、备注）以前会压到按钮上，把「允许」「拒绝」盖住：文字画在按钮前面。现在按钮排在文字下面，几行都一样。
- **插件自己的提示也走同一个窗口。** Bitwarden 主密码、新条目的名称、注入前的确认：Linux 上本来就是 zenity 窗口，macOS 和 Windows 上以前退回宿主自己的输入框（终端里 pi 的输入行）。Windows 上现在同样是 CLI 的 dialog.exe，规则一样：没有桌面就用宿主输入框；取消不会被当成要再问一次。调用被取消时窗口跟着关，不会在终端里留一个没人等的输入框。`AI_VAULT_DIALOG` 可以指定另一个说同一套 stdin/stdout JSON 的程序。
- **npm 装的 `bw` 可用**（`bw.cmd` 同样被拆开启动）。`bw_run` 需要 Git for Windows：在 PATH 上 `git.exe` 的旁边找 `bash.exe`。剪贴板走 Windows PowerShell，值以 UTF-8 走 stdin/stdout。
- 库在 `%USERPROFILE%\.ai-vault`，靠用户目录的 ACL 保护。

### 从源码 / git

```bash
# 1. 编译 CLI 并放进 PATH（~/.local/bin/ai-vault）
./install.sh

# 2. 插件（仓库根也有 pi 清单，指向 packages/pi-ai-vault，所以 git 装法依旧可用）
pi install git:github.com/xiaolikt/ai-vault
omp plugin install git+ssh://git@github.com/xiaolikt/ai-vault.git

# 3. 建库（弹窗设主密码，两次）
/vault init
```

要求：Rust（`cargo`）编译期用；运行时需要 `zenity` 才弹窗，没有就退回宿主的输入框。

**不要同时安装 `omp-vault` 或 `pi-bitwarden` 和 `ai-vault`**：它们注册同一批 `vault_*` / `bw_*` 工具，会重复。两者都已归档，见上面的「迁移」。

### 迁移

- **从 `omp-vault`**（TypeScript 前身）：第一次运行 `ai-vault` 时，如果 `~/.ai-vault/store.json` 不存在而 `~/.omp/vault/store.json` 存在，CLI 会**复制**（不删除）库和审计日志过去，主密码不变——文件格式没变，只是位置变了。旧文件留着，想回退随时可以。
- **从 `pi-bitwarden`**（已归档）：它原来的工具这里全都有，名字不变。先 `pi remove git:github.com/xiaolikt/pi-bitwarden`，再装 `pi-ai-vault`。

## CLI

```text
ai-vault [--dir DIR] [--json] <命令>
```

| 命令 | 作用 |
|---|---|
| `path` | 打印库、会话目录的位置 |
| `doctor` | 路径、是否初始化、有没有桌面和 zenity、KDF、版本 |
| `init [--password-stdin]` | 建库（弹窗两次设密码），成功后直接给一个令牌 |
| `unlock [--password-stdin] [--requester ID]` | 按当前模式解锁，stdout 一个令牌 |
| `mode [get]` / `mode set every\|time\|never [--hours N]` | 查看/切换解锁模式（往 `never` 走要主密码；`--password-stdin`，宿主用 `AI_VAULT_PASSWORD`） |
| `settings [键] [值]` | 全部设置：`vault.*` `bitwarden.*` `ente.*` |
| `bw-session get\|put\|clear` | Bitwarden 会话密钥的落盘副本（加密封存） |
| `ente-session get\|put\|clear` | Ente 的 `ENTE_CLI_VAULT_KEY`（同样加密封存） |
| `rekey` | 把旧库的 scrypt 参数升到当前默认（要主密码） |
| `status [--token T] [--requester ID]` | 条目数、过期时间、有效的读授权。不传令牌时，指定 `--requester` 可从共享的 `time` 解锁状态创建独立会话；否则只查询，不创建会话 |
| `lock --token T \| --all` | 丢掉令牌（`--all` 清空本机所有会话） |
| `list --token T` | 条目元数据（名称/用户名/URI），没有密码 |
| `get <名字> [--reason R] [--answer-stdin]` | 读一条；没有授权时先弹确认窗 |
| `add --name N [--type TYPE] [--field NAME[=VALUE]]… [--username U] [--uri U] [--notes N] [--password-stdin 或 --secrets-stdin] [--yes]` | 通过弹窗或标准输入新建或更新条目 |
| `save --yes [--file F]` | 从 stdin 读一组条目 JSON，批量写入（导入用） |
| `remove <名字> [--yes]` | 删除（带空格的名称加引号） |
| `grant <名字> [--minutes N]` / `revoke <名字\|--all>` | 手动给/撤读授权（默认 5 分钟，上限 60）；`grant` 要主密码 |
| `audit [n]` | 最近 n 条审计（默认 30） |
| `import <bitwarden.json> [--yes]` | 从 Bitwarden 未加密导出导入 |

令牌也可以走环境变量：`AI_VAULT_TOKEN`。库目录：`--dir` / `AI_VAULT_DIR` / `~/.ai-vault`。`AI_VAULT_NO_UI=1` 让所有弹窗直接回 `needs-ui`，不开窗口（供自动化和宿主自己的 UI 使用）。

### 退出码（宿主集成契约）

| 码 | 含义 | 宿主该做什么 |
|---|---|---|
| 0 | 成功 | stdout 是结果（`--json` 时是 JSON） |
| 1 | 出错 | 把 stderr 第一行给用户看 |
| 2 | 参数/用法错误 | 同上 |
| 3 | 需要界面 | stderr 有 `needs-ui: password\|text\|confirm`；宿主自己弹框，把值经 stdin 送回并加对应开关 |
| 4 | 用户拒绝/取消 | **不要重试**，问用户 |
| 5 | 未解锁 / 密码错 | 重新 `unlock`，或提示主密码错误 |

所以「没有桌面的机器」也能用：`unlock --password-stdin`、`add --password-stdin --yes`、`save --yes` 就是无界面路径。

**转发确认是宿主特权**，需要三样东西同时成立：

```bash
AI_VAULT_HOST=1 \
AI_VAULT_HOST_SECRET=<unlock 时返回的 hostSecret> \
ai-vault get <条目> --token <T> --answer-stdin --approval <hex> <<< 'y'
# approval = HMAC-SHA256(hostSecret, "allow:<T>:<条目小写>:y")
```

`unlock`/`init` 只在 `AI_VAULT_HOST=1` 时返回 `hostSecret`；它只存在于宿主进程内存里，CLI 用它给会话文件签名、用它核对转发。少了任何一样，`--answer-stdin` 都是退出码 2。这就是为什么模型的 `bash` 即使拿到令牌也签不出「允许」。

## 插件里的工具

| 工具 | 作用 | 等级 | 结果含密钥？ |
|---|---|---|---|
| `vault_list` | 本地库元数据 | read | 否 |
| `vault_get` | 读一条的元数据：**先本地库，再 Bitwarden**；命中后按 `bitwarden.import` 处理 | read | 否 |
| `vault_run` | 用本地条目的密钥（`$VAULT_SECRET`）跑一条命令，输出擦洗 | exec | 否 |
| `vault_fill` | 把本地或 Bitwarden 登录密码填入 OpenCode Browse MCP 标签页，不提交 | exec | 否 |
| `vault_add` | 新建或更新本地条目，登录密码可直接传入或手动输入 | write | 否 |
| `vault_import` | 把 Bitwarden 每种类型的条目按字段抄进本地库（先确认） | write | 否 |
| `bw_save` | 把本地单条条目复制到 Bitwarden；有来源 ID 时更新原条目（先确认） | write | 否 |
| `vault_export` | 把本地条目批量复制到 Bitwarden，整批一个确认窗；有来源的更新，其余新建并关联 | write | 否 |
| `bw_list` | 查在线 Bitwarden 元数据 | read | 否 |
| `bw_create` | 在 Bitwarden 新建条目，可直接传入登录密码 | write | 否 |
| `bw_edit` | 原地修改一个 Bitwarden 条目：只改你点名的，其余保持原样；默认先弹窗列出改动 | write | 否 |
| `bw_delete` | 删除一个 Bitwarden 条目：默认进回收站（30 天内可恢复），`permanent: true` 则彻底删除；每次都确认 | write | 否 |
| `bw_run` | 用 `$VAULT_SECRET` 跑一条命令，输出擦洗 | exec | 否 |
| `bw_inject` | 注入 bash 环境（**仅 pi**） | exec | 否 |
| `bw_clipboard` | 复制到剪贴板，到时清除 | write | 否 |
| `bw_reveal` | 明文返回（默认关闭，每次确认） | exec | 是，用户当场允许 |
| `ente_list` | Ente Auth 条目元数据（名称/签发方/账号/类型） | read | 否 |
| `ente_code` | 读一条当前 TOTP/Steam 验证码，默认每次弹窗确认 | write | 是，除非 `ente.confirm` 关闭 |

Ente 的会话由 `ente` 自己管（登录一次）；`ente.unlock` 只决定那把 `ENTE_CLI_VAULT_KEY` 要不要由 ai-vault 加密封存。

字段选择：`password`（默认）· `totp`（种子）· `code`（动态验证码）· `notes` · `field:<自定义字段名>`。

### 条目类型

ai-vault 存的和 Bitwarden 一样的条目类型、一样的字段名，所以导入就是复制，手动录入也是同一个形状：

| 类型 | `--type` | 自己的字段（`data`） | 秘密字段 |
|---|---|---|---|
| 登录 | `login`（默认） | `username`、`password`、`totp` + `uris` | `password` |
| 安全笔记 | `note` | 没有——内容就是 `notes` | — |
| 银行卡 | `card` | `cardholderName`、`brand`、`number`、`expMonth`、`expYear`、`code` | `number`、`code` |
| 身份 | `identity` | `title`、`firstName`、`middleName`、`lastName`、`address1–3`、`city`、`state`、`postalCode`、`country`、`company`、`email`、`phone`、`ssn`、`username`、`passportNumber`、`licenseNumber` | `ssn`、证件号 |
| SSH 密钥 | `sshkey` | `privateKey`、`publicKey`、`keyFingerprint` | `privateKey` |
| 银行账户 | `bankaccount` | `bankName`、`nameOnAccount`、`accountType`、`accountNumber`、`routingNumber`、`branchNumber`、`pin`、`swiftCode`、`iban`、`bankContactPhone` | `accountNumber`、`routingNumber`、`pin` |
| 驾照 | `driverslicense` | `firstName`、`middleName`、`lastName`、`dateOfBirth`、`licenseNumber`、`issuingCountry`、`issuingState`、`issueDate`、`expirationDate`、`issuingAuthority`、`licenseClass` | `licenseNumber` |
| 护照 | `passport` | `surname`、`givenName`、`dateOfBirth`、`sex`、`birthPlace`、`nationality`、`issuingCountry`、`passportNumber`、`passportType`、`nationalIdentificationNumber`、`issuingAuthority`、`issueDate`、`expirationDate` | `passportNumber`、`nationalIdentificationNumber` |

后三种在 Bitwarden 的「新条目类型」开关后面，CLI 一视同仁地存。每种类型都还带 `notes` 和自定义 `fields[]`（`type`：0 文本 · 1 隐藏 · 2 布尔 · 3 链接，和 Bitwarden 一致）。隐藏的自定义字段在所有地方都按秘密处理。

```bash
# 手动录入：非秘密字段写在命令行，秘密在弹窗里输
ai-vault add --name Visa --type card --field cardholderName="李军" --field brand=Visa --field expYear=2029
ai-vault add --name Wifi --type note --notes "访客网络：…"
ai-vault add --name server --type sshkey --field publicKey="ssh-ed25519 AAAA"   # 私钥弹窗输
```

`list` 显示类型和非秘密字段（持卡人、品牌、有效期、人名、密钥指纹……）；绝不显示密码、卡号和 CVV、私钥、PIN、账号和证件号、隐藏的自定义字段、TOTP 种子、安全笔记的正文。`get` 返回整条。

### 保存 Agent 已有的登录密码

Agent 已获取或生成登录密码时，可通过 `vault_add`、`bw_create` 或 `bw_edit` 的顶层参数 `password` 直接保存。密码通过标准输入传给 CLI，写入仍遵循已有的确认设置。工具结果不回显密码，但宿主可能在会话记录或日志中保留工具参数。请勿让用户把密码发到聊天里。

省略 `password` 时，新建登录条目会弹窗询问密码，更新条目则保留原密码。如需手工修改 Bitwarden 登录密码，改用 `secrets: ["password"]`。请勿把密码放进 `fields` 或 `notes`。此参数不能解锁保险库或修改主密码。

命令行调用 `ai-vault add --name Example --password-stdin` 可从标准输入读取一行密码，新建和更新都适用。多行密码或多个隐藏字段可用 `--secrets-stdin` 读取 JSON 对象。请勿把密码写进命令行参数。

`bw_create` 支持在 `customFields` 中传入明文自定义字段。在 `customSecrets` 中指定隐藏自定义字段名，或在 `secrets` 中指定 TOTP 种子等其他密钥字段，由用户在窗口中输入。

`bw_edit` 原地修改一个 Bitwarden 条目，不经过本地库。你点名要改什么——字段、名称、备注、URI、自定义字段——没点到的保持原样，包括只有 Bitwarden 才有的：集合、收藏、附件、密码历史、URI 的匹配规则。字段给 `""` 即清空。手动输入时，在 `secrets` 里点名，由用户在窗口输入；在那之前先弹一个窗，按 `字段: 原值 → 新值` 列出全部改动，密钥两边都显示为圆点。条目没有的自定义字段会被添加；`removeCustomFields` 删除一个；`folder` 把条目移到已有文件夹。没有任何改动的请求不弹窗直接拒绝，点名了该类型没有的密钥也一样。类型不能改：那是另一个条目了。

`bw_delete` 删除一个 Bitwarden 条目（`bw delete item`）。确认窗显示真正匹配到的那一条（名称和用户名），并且不管 `bitwarden.confirm` 怎么设，每次调用都会弹窗：删除永远不会被放行。不带 `permanent: true` 时条目进入 Bitwarden 回收站，30 天内可恢复；带上则窗口明说，条目彻底删除。引用匹配不到、或匹配到多条时，什么也不删。本地库里从该条目导入的那一份是独立的副本，不受影响。

`bw_save` 把本地单条条目复制到 Bitwarden；`vault_export`（或 `/vault export [搜索词]`）批量复制，整批只弹一个确认窗。每条以 JSON 经 stdin 交给 `bw create item` / `bw edit item`——不进 argv、不进对话——只返回 Bitwarden ID。记录了来源的条目更新原条目，内容没有变化时跳过；其余条目新建后即关联到新条目，下次复制会更新它而不是再建一条；若关联的条目已在 Bitwarden 里被删，则新建一条并把关联挪过去。更新时保留只有 Bitwarden 才有的信息（文件夹、集合、收藏、密码历史、附件、URI 匹配规则），本地这一份覆盖名称、类型字段、URI、备注和自定义字段。可选的 `folder` 是已有 Bitwarden 文件夹的确切名称，不会自动建文件夹。组织、附件、密码历史不存本地，所以全新建的条目不带这些。

### 查询顺序：本地优先，Bitwarden 兜底

`vault_get` 先问 `ai-vault`（这台机器共用的库），只有本地没有才去搜 Bitwarden。它只返回元数据，永不返回密钥：

```
vault_get "github"
  └─ ai-vault 有 → 元数据（名称、类型、用户名、URI、非秘密字段）
  └─ ai-vault 没有 → Bitwarden 搜索
       ├─ 没命中 → 报「本地没有、Bitwarden 也没有」
       └─ 命中 → 默认只返回元数据；仅 bitwarden.import=ask 时询问是否导入
```

本地条目用 `vault_run`，Bitwarden 条目用 `bw_run` / `bw_inject` / `bw_clipboard`。输出脱敏不限制命令本身能做什么。只给可信命令所需的条目免确认权限。

### 解锁模式

`ai-vault` 什么时候要主密码，由这台机器的设置决定（`ai-vault settings vault.unlock …`，`/vault mode …`）。三个诚实的模式——旧的 `session`（「每进程一次」）在多 tab 的宿主里从来不是谁想要的：每个 tab、每个子代理、每次 `/new` 都是新进程，所以每次都问。旧设置里写 `session` 的一律按 `time` 读。

| 模式 | 行为 | 适合 |
|---|---|---|
| `time`（**默认**，4 小时） | 问一次，之后机器上任何 pi/omp 进程——另一个 herdr tab、子代理、`/fork`、`--restore`——都用这次解锁，直到 N 小时后（`--hours`，1–2160） | 日常：一段工作只输一次 |
| `every` | **每次调用**都需要主密码，不写入会话令牌。主密码可以通过提示框、标准输入或 `AI_VAULT_PASSWORD` 提供，不作为命令行参数传递 | 最严的一端：共享的机器，或你希望每次都被问的密码 |
| `never` | 永远不问。密钥写在 `~/.ai-vault/agent.session.json`（0600），**读取也不再弹确认窗** | 把一批「随便用」的密码交给 agent |

```bash
ai-vault mode                      # 看当前
ai-vault mode set every            # 更严：切换不要密码
ai-vault mode set time --hours 8
ai-vault mode set never            # 降低保护：要主密码
```
插件里：`/vault mode`、`/vault mode time 8`。从 `every`/`time` 往 `never` 走要主密码；往 `every` 走不需要。切到 `every` 会使现有令牌失效，并删除当前可访问的会话文件。即使之后离开 `every`，切换前的令牌也不会恢复有效。

**一个库一次只开一个密码窗口。** 窗口可能开着十分钟等人输密码，所以同一分钟里第二个 agent 会被告诉「已经有一个窗口开着」，而不是再开一个（库旁边的 `prompt.lock`；文件系统没有 advisory lock 时，也只是像以前那样可以开两个）。

**为什么一次解锁所有 tab 都能用。** 机器上所有 pi/omp 进程共用一个库级 host secret（`~/.ai-vault/.host`，0600）。一个不带令牌的调用会去找这个库**活着的、它用这个 secret 能验证的**会话，在 `time` 模式下**接管这次解锁**：它拿到一个自己的会话（同一把 key，自己的令牌，没有授权）——所以只要还有任何 tab 处于解锁，就不会再要密码；而子代理读自己的条目仍要自己点允许，`/vault lock` 仍只锁运行它的那个 tab。没有 secret 的进程——捡到的令牌、别的用户——被拒；终端里的人（wrap key）也接管不了 host 的会话。这个 secret 和库、和 wrap key 受同一种保护（你的 home 目录）。

`every` 模式下没有可接管的：每次调用自带密码。

**`every` 和那个明文标记。** 设置存在密文里，但 CLI 得先知道「要不要问」才能读到它。所以文件头带一个明文位 `askEvery`。它只表示「问」：放不放行仍由密文里的设置决定。把它清掉，CLI 找不到令牌就拒绝；在一个真实模式不是 `every` 的库上把它置上，CLI 会多问一次本来不会问的密码，然后照样拒绝。两个方向都降低不了任何保护。

### 每次读取的确认窗

| 设置 | 含义 |
|---|---|
| `vault.confirm` | 会话解锁期间，每次读取是否**再弹一次确认窗**（默认**关**）。打开会话的主密码就是授权——那个窗口模型替你答不了——每次读取仍逐条写审计。`on` 是每次读取都再弹一次；关要主密码，开回去免费 |

`every` 模式下没有第二个窗口：为这次调用刚输的密码就是授权。

### Bitwarden 和 Ente 的密钥有自己的开关

| 设置 | 值 | 行为 |
|---|---|---|
| `bitwarden.unlock` / `ente.unlock` | `time`（默认） | 落盘，用库的 wrap key 封存，`bitwarden.hours` / `ente.hours` 后失效 |
| | `never` | 落盘，用库的 wrap key 封存（`~/.ai-vault/bitwarden.session.json` / `ente.session.json`，0600），不过期 |
| `bitwarden.import` | `never`（默认）/ `ask` / `always` | 本地没命中、Bitwarden 命中时：只返回元数据、问是否导入、直接导入 |
| `bitwarden.allowIds` | 逗号分隔的条目 UUID，`none` 清空 | `bitwarden.confirm=true` 时，只有真实 ID 命中的条目免直接使用确认 |
| `vault.confirmCreate` / `vault.confirmEdit` | 默认均为 `true` | 本地新增、更新分别确认；替换条目类型仍需确认 |
| `bitwarden.confirmCreate` / `bitwarden.confirmEdit` | 默认均为 `true` | 分别控制 `bw_create` 和 `bw_edit` 的确认，不影响密钥输入框 |
| `bitwarden.confirm` | `true`（默认）/ `false` | 每次直接用 `bw_run`、`bw_inject`、`bw_clipboard` 前的 `Allow` 窗口。关闭要主密码；`bw_reveal` 因为会把明文送进模型上下文，仍然每次确认 |
| `ente.confirm` | `true`（默认）/ `false` | 每次 `ente_code` 前的 `Allow` 窗口。关闭要主密码 |

`bitwarden.import = always` 只控制本地没命中时的导入提议，**不会**关闭
Bitwarden 工具每次使用前的 `Allow`。要关的是
`bitwarden.confirm = false`。如果本地库锁着、读不到这条策略，Bitwarden
会保守地继续弹确认。

Provider 密钥是机器级的，所以只有 `time` 和 `never`：没有按进程/对话生效的 `session`，也没有每次调用都要密码的 `every`。降到 `never` 要主密码。

### 按操作授权与排查弹窗

`unlock=never` 控制解锁，不等于允许写入。已有库保留已保存的 `ask`；要关闭导入询问又不复制密码，用 `ai-vault settings bitwarden.import never`。这不禁止搜索 Bitwarden，也不替代首次解锁。

```bash
ai-vault settings bitwarden.confirm true
ai-vault settings bitwarden.allowIds '条目UUID1,条目UUID2'
ai-vault settings bitwarden.allowIds none
```

列表每次整体替换，只匹配解析后的完整 ID，不匹配名称。`bitwarden.confirm=false` 仍允许所有条目免确认，不能用列表缩小范围。新增免确认 ID、关闭写入确认或延长有效期均需主密码。插件删除、手动导入导出和明文展示仍需确认，明文展示默认禁用。验证码独立受 `ente.confirm` 控制。

本地决策见 `ai-vault audit`，插件决策见 `~/.bw/pi-extension/audit.log` 的 `approval` 记录。`decision=ask` 表示请求确认，不表示用户已同意。`rule=settings-unavailable` 表示没有读到策略，此时仅返回匹配元数据，直接使用和写入则要求确认。新开关需要同步更新 CLI 与插件。

### 插件自己的开关

| 设置 | 含义 |
|---|---|
| `extension.autoLockMinutes` | 闲置多少分钟后锁掉 Bitwarden 会话和注入的变量（默认 **0**：整个会话有效）。窗口更长或设为 0 要主密码 |
| `extension.keepOnResume` | `/resume` 后是否保留解锁（默认**开**）；`/new`、`/fork` 始终锁定。打开要主密码 |
| `extension.clipboardClearSeconds` | `bw_clipboard` 复制的内容几秒后清除（默认 **30**，`0` = 不清）。更长或 0 要主密码 |
| `extension.allowReveal` | 是否允许 `bw_reveal`（明文给模型，每次确认；默认**关**）。打开要主密码 |
| `extension.maxInjectedEnv` | `bw_inject` 最多同时保留多少个变量（默认 **12**）；调大要主密码 |

这些原来是插件自己的 `~/.bw/pi-extension/config.json`。现在存在库里，pi 和 omp 看到的是同一份，也没有明文文件可改。旧版留下的文件会在下次解锁时带进来——但 `allowReveal` 保持关闭、剪贴板保持默认，因为那个文件可能被 agent 改过。

### 设置存在哪里

不在文件里。设置在 `store.json` 里面，和密码用同一把 key 封在一起，所以读写设置都需要库的 key——主密码，或一个用它打开的会话。磁盘上没有东西可改：动 `store.json` 一个字节就是篡改，整个库会被拒。旧版留下的明文 `config.json` 会在下次解锁时带进去，但只带无害的键；`confirm = false` 和 `unlock = never` 不会从文件里来，所以趁文件还是明文时做的改动什么都换不到。

## 插件里的命令

```
/vault init                        创建本地库（弹窗设主密码）
/vault add card:Visa brand=Visa code   类型:名称，字段写在行里，只写字段名的弹窗输
/vault unlock | lock               解锁 / 锁定本会话
/vault mode [every|time|never]   查看/切换解锁模式（往 never 走要主密码）
/vault settings [键 值]            查看/修改设置（bitwarden.* 也在这里）
/vault ente-key                    保存 ente 的 ENTE_CLI_VAULT_KEY（免钥匙串/免登录）
/vault status                      状态、过期时间、授权剩余
/vault list                        条目元数据
/vault add [名称]                  新增（用户名、密码在弹窗里输入）
/vault remove <名称>               删除（"GitHub (2)" 这种要加引号）
/vault grant <名称> [分钟]         手动授权读取（要主密码）
/vault revoke <名称|all>           撤销授权
/vault audit [n]                   最近 n 条审计
/vault import <bitwarden.json>     从未加密导出导入
/vault import-bw [搜索词]          直接从 bw 导入登录项
/vault export [--folder 名称] [搜索词]  把本地条目复制到 Bitwarden（先弹窗确认）
/bw status|unlock|lock|clear       在线 Bitwarden 会话
```

## 会话与隔离

- 每个绑定（一个会话，或一个子代理）在第一次用到库时各自 `ai-vault unlock`，拿到**自己的令牌**。父会话的解锁和授权子代理继承不到；确认窗口里会写「请求方: 子代理 0-Explore」。
- 令牌寿命由解锁模式决定（见上）：`time` 到 N 小时、`never` 不过期；`every` 根本没有令牌。`/new`、`/fork`、退出会让插件把自己的令牌删掉；`/resume` 保留。失效、被改、属于旧库的令牌文件在**每次** CLI 调用时都会被清掉。
- 读授权存在令牌里，所以天然按请求方隔离；`/vault grant`、`/vault revoke` 改的就是它。
- 库文件本身共享：读改写有 `flock`，两个 agent 同时写不会丢更新（旧版是后写覆盖先写）。

## Bitwarden

先运行 `bw login`。在 Pi、omp 或 OpenCode 中用 `/bw unlock`，也可以在终端运行
`ai-vault bw-unlock`（`bw` 需在 PATH 上）。终端命令要创建新会话，需先解锁本地库。
命令只输出状态，不返回会话密钥，也不会在当前 Shell 设置 `BW_SESSION`。

显式解锁先复用有效会话，否则只查找本地登录条目 `bw-cli`，遵守原有的读取审批。
可用 `AI_VAULT_BW_ENTRY` 指定其他条目名，终端命令也支持 `--entry 名称`。
没有该条目时，在密码窗口直接输入 Bitwarden 主密码即可；插件在本地库没有可用会话时
也会提示手动输入。取消后不重试。终端可用 `--bw-password-stdin` 从受信管道读取一行，
代替已保存的条目。手动输入不会自动保存为登录条目，只按 `bitwarden.unlock` 和
`bitwarden.hours` 封存会话。

保存的主密码与其他本地登录条目适用相同的读取权限。不想保存时，直接使用手动输入。
`/bw lock` 后，后台工具不会自动用该条目重新解锁。

- 要跑一条命令、又不想让密码进对话：`bw_run`。值在子进程环境里，命令结束就没了；stdout/stderr 里出现原值、base64/base64url/URL/hex 形式（包括 `base64` 的 76 列换行和 `xxd` 的空格 hex）都会被替换成 `[BW_SCRUBBED:VAR]`。输出最多保留 8 MiB，超出部分丢弃并标注。
- pi 上还可以 `bw_inject` 注入 bash 环境，后续多条命令都能用。
- `bw_clipboard` 复制的值也会登记到擦洗列表：之后用 `pbpaste` / `xclip -o` / `wl-paste` 读回剪贴板，结果同样会被擦洗。
- 确认窗口里显示的是**实际命中的条目**（名称+用户名），不是模型给的引用。
- `/bw lock` 丢弃当前绑定的会话密钥和落盘的密封副本，下一次普通工具调用会重新要主密码。仅当这条命令释放了当前进程的最后一把密钥时，才执行全局 `bw lock`。这也会影响共用同一 CLI 配置的其他进程。
- 会话结束（`/new`、`/fork`、子代理跑完、退出）或空闲超过 `extension.autoLockMinutes`，只锁它自己那个绑定。密封的密钥属于整台机器，会留给下一个会话：`time` 到期自己失效，只有 `/bw lock` 会提前拿走它。
- Bitwarden 会话密钥只在 agent 进程内存里，不进 bash 环境；只有 `bitwarden.unlock` 是 `never`/`time` 时才密封落盘（见*安全*）。
- 多个 pi / omp 进程共用同一个库时，会按顺序解锁 Bitwarden。等待的进程会先验证刚保存的密钥。主动锁定会等已经发出的保存操作结束，再清除密钥。保存失败时，本次解锁仍可用，插件会显示警告。锁定失败时请重试 `/bw lock`。审计中可查 `save-failed`、`clear-failed` 和 `bw-lock-failed`。
- 弹主密码窗口之前，审计（`~/.bw/pi-extension/audit.log`）会先写明为什么没复用密封的密钥：`unlock … sealed-key-miss` 后面跟 `get-failed exit=5`（没有保存：`/bw lock` 之后，或 `time` 到期）、`get-failed exit=1`（保存了但打不开）、`saved-key-locked`（Bitwarden 不认）或 `verify-failed`（`bw status` 自己失败）。

## Ente（Auth 验证码）

`ente` 是 Ente 官方的终端客户端（0.4+）。它**自己登录一次**：

```bash
ente account login --app auth        # 邮箱 + 密码（+ 2FA 验证码）
ente auth code list                  # 之后每次都不再问密码
```

会话存在 `$XDG_DATA_HOME/ente-cli`（Linux 默认 `~/.local/share/ente-cli`），数据库密钥默认放系统钥匙串；无桌面/无人值守时用

```bash
ente vault key generate              # 打印一个 key
export ENTE_CLI_VAULT_KEY=<那个 key> # 之后连钥匙串都不用
```

所以在 `time` 这种日常形态下，**每次查看不会再要你的密码**，封存的密钥到期前会直接复用。

想连钥匙串都不要（无人值守）：

```bash
ente vault key generate                  # 打印一个 key，拿一次就固定
/vault settings ente.unlock never        # 允许封存密钥
/vault ente-key                          # 在弹窗里粘进去，ai-vault 把它加密封存
```
`ente.unlock` 和 `bitwarden.unlock` 一样只有机器级的 `never`/`time` 两档，`ente-session get|put|clear` 是它的 CLI 入口；密钥用库目录的 wrap key 封存（0600），单独拷走 `ente.session.json` 解不开。插件永远不会把你 shell 里导出的 `ENTE_CLI_VAULT_KEY` 传给子进程——只有它自己封存的那把会。

升级后先运行一次 `ai-vault unlock`，让 CLI 按各自的策略检查旧版保存的 Ente 和 Bitwarden 密钥。迁移或收紧策略可能缩短已保存密钥的有效期，但不会延长。

v0.16 之前的 CLI 无法读取迁移后的密钥文件（v0.16.0 可以）。若回滚到更早的版本，请用那个版本重新解锁 Bitwarden，或重新生成并保存 Ente 密钥。已有会话撤销代号的加密库会在首次用密码解锁或写入时升级为格式 2，包括 v0.16.0 在内的旧版都无法打开。密钥策略切换若被崩溃打断，下次打开库时会按日志把它完成或回滚——只有本版会恢复这个日志，回滚前请先让本版运行一次。如果需要保留回滚能力，请在升级前备份加密库。恢复备份也会恢复当时的设置和条目。

pi-ai-vault 只是这套 CLI 的客户端，本身不保存 Ente 的任何密钥：

| 工具 | 作用 |
|---|---|
| `ente_list` | 列出条目（name / issuer / accountName / type），**不含验证码** |
| `ente_code <名字>` | 弹窗显示实际命中的条目，允许后返回当前验证码和过期时间 |

`ente.confirm = false` 可关闭每次读码窗口。本地库锁着、读不到策略时，Ente 会保守地继续弹窗。

安全上和 `bw_*` 一套规则：列表只给元数据；读码按 `ente.confirm`（默认开）；拒绝后不重试；允许/拒绝都写审计（`~/.bw/pi-extension/audit.log`，`ente.code` 事件，不含码本身）；条目名/签发方进窗口前会被压成一行，防伪造。

插件启动的 bash 会剔除 `ENTE_CLI_VAULT_KEY` / `ENTE_CLI_PASSWORD`，避免你 shell 里导出的免密 key 漏进模型自己的命令环境。**注意**：`ente` 二进制本身也在 PATH 上，模型直接跑 `ente auth code view` 仍能绕过这个扩展的确认窗——要收紧要靠 `ENTE_CLI_VAULT_KEY` + 把模型的 `ENTE_CLI_HOME` 指到别处，或者干脆不让 agent 有 shell。

## 安全

### 威胁模型：谁能做什么

所有东西都跑在**你的用户**下，所以边界不是「用户 vs 别人」，而是**你（人）vs 跑在你账号下的 agent**。设计目标是：agent 可以*用*密码，但不能*绕过你*去拿。

| 角色 | 能 | 不能 |
|---|---|---|
| **你**（终端里手敲 `ai-vault`） | 一切 | — |
| **宿主**（pi/omp 扩展进程，持 `AI_VAULT_HOST=1` + 内存里的 host secret） | 替你转发确认（要签名）、改设置 | 不知道主密码（除非你输了） |
| **agent**（模型的 `bash`，同一用户，能读 `~/.ai-vault`） | 读到会话令牌文件（但插件开的会话没有 secret，一用就被拒） | **伪造一次读取确认、给令牌加授权、改确认窗里的请求方、`list` 插件会话、拿到 Bitwarden 主密码、靠改文件改任何设置** |
| **别的用户 / 离线拿到文件的人** | 读到密文 | 解密（scrypt + ChaCha20-Poly1305） |

### 怎么做到的

- **确认窗不能被绕过。** 读取密钥（`vault_run`、`vault_export` 等）的确认要么是 CLI 自己开的 zenity 窗口，要么是宿主转发的答案。转发的答案必须带 `--approval`：用**宿主进程内存里的 secret** 对 `allow:<token>:<条目>:<y|n>` 做 HMAC。模型的 bash 能找到令牌文件，但没有 secret，签不出来；拿别的条目的签名重放、把 `n` 改成 `y`，都会对不上。
- **令牌文件不能改。** 每个会话文件带 HMAC（宿主会话用 host secret，手敲 CLI 的会话用库目录的 wrap key）。改了 `grants`、改了 `requester`、哪怕只改一个字节，CLI 都报 `session file was modified outside ai-vault` 并删掉文件。
- **`grant` 不再是免费的。** 给一条条目「N 分钟免确认」是一次长期授权，现在要主密码（和切模式同一级别）。
- **`never` 模式是明确放弃上面这些。** 密钥写在 `~/.ai-vault/agent.session.json`，读取不再有任何窗口。它的意义是把「可以让 AI 随便用」和「每次都要问我」分开；开了它，就等于信任 agent 的输出渠道，不只是 agent。
- **Bitwarden 会话密钥加密封存。** `bitwarden.unlock = never|time` 时，`bw` 的会话密钥用 ChaCha20-Poly1305 封在 `~/.ai-vault/bitwarden.session.json` 下，密钥是 `~/.ai-vault/.wrap`（0600）。单独拷走那个文件什么都打不开。`bw unlock --raw` 的会话密钥等价于**整个** Bitwarden 保险库的读权限，所以这个文件的敏感度 ≥ 库本身。
- **确认窗里的字不是模型写的。** 条目名、原因、用户名、URI 进窗口前都压成一行、去掉控制字符、截到 80–120 字符，模型没法在名字里塞换行伪造第二条「已授权」。
- **KDF。** 新库 scrypt `N=2^17`（128 MiB）；文件头记着参数，旧库（`N=2^15`）照常打开，`ai-vault rekey` 升级。低于 `2^15` 的参数一律拒收（防降级）。
- **会话解锁期间，密钥就在会话文件里**，位于 `$XDG_RUNTIME_DIR`（Linux）、`$TMPDIR`（macOS）或 `%TEMP%`（Windows）。Linux 上是 tmpfs，登出即消失；Windows 上是普通文件夹，**没过期的密钥可能跨重启还在**。每次调用都会清扫过期令牌（不管它指向哪个库），库不存在时全部清掉。
- **主密码**只经过弹窗或宿主输入框；`unlock` 派生的 key 只写进令牌文件（0600，优先 tmpfs；Windows 上是 `%TEMP%` 下的普通文件，靠用户目录的 ACL 保护，重启后仍在，过期后由下一次 `ai-vault` 运行删除）。`BW_*` 在所有子进程环境里剔除。
- **审计**：`~/.ai-vault/audit.log` 记录会话、条目、允许/拒绝/原因、以及 `unsigned-relay`、`bad-approval`、`modified-outside` 这类尝试，从不记值；1 MiB 轮转。
- **原子写 + flock**：临时文件（0600）→ fsync → rename → 目录 fsync；多进程读改写有文件锁。失效/被改/旧库的令牌文件每次调用都会被清掉。
- `bw_reveal` 默认关闭；擦洗只在值长度 ≥ 6 时生效，防不住网络外传和单向哈希——`bw_run` / `bw_inject` 的价值是值不进对话，不是防住被注入的 agent。
- `notes` 只在 `get`（授权之后）里出现，`list` 不输出它。

- **令牌绑定签名者，重签也只用原来的签名者。** 会话文件记着它是用宿主 secret 还是库 key 签的，只用那把 key 校验；换一种方式出示的令牌会被拒绝，但不会被删掉。之后的调用也绝不会用调用方的 key 重签它：一个人在终端开的会话被 pi 进程用过一次，仍然是那个人的。

### 已知边界

- `session` 模式下，模型的 bash **能**读到令牌文件，但拿到也没用：插件开的会话用宿主内存里的 secret 签名，bash 没有 secret，第一次用就会被判「文件被改」而作废（连 `list` 都做不了，还会把那个文件删掉）。只有**你在终端手敲** `ai-vault unlock` 开出来的会话（用 wrap key 签名）才能被同用户进程 `list`——那种会话本来就没有窗口可以绕，这是「同一用户」的固有暴露面。真正收紧要靠不同的用户或容器。
- 一个 `AI_VAULT_HOST=1` 但没带 secret 的调用方，会被当成普通用户对待：拿不到 secret、签不了转发。
- `bitwarden.import = always` + `bitwarden.unlock = never` 等于「Bitwarden 里任何一条被问到就自动进免费库」。README 不建议，但它能开。
- zenity 窗口的标题栏属于窗口管理器；全屏伪造窗口不在防护范围内。

## 开发

在仓库根目录运行 `npm install` 会链接并编译本地 `@xiaolikt/ai-vault-sdk`。
修改 `packages/sdk/src` 后运行 `npm run build:sdk`，pi 和 OpenCode 都从 SDK 导入公共功能。
发布时先发布 SDK，再更新两个插件的依赖和版本。CLI 和平台二进制包仍按各自的发布流程管理。

把 `opencode-ai-vault` 检出到相邻目录并安装依赖后，可以运行 `npm run test:hosts`。
测试需要 Bun，会在临时目录中安装三个 npm 包，用模拟 Bitwarden 验证 OpenCode 和 pi 交替退出、启动时只请求一次密码。

```bash
cargo test                  # Rust 单元测试（存储、加密格式、导入映射）
npm test                    # 先把 CLI 编译出来，再跑插件测试（真实 CLI + mock zenity）
npm run test:npm            # 打 tarball、临时 prefix 全局安装、跑 shim 与退出码
npm run test:cli            # 只测二进制：无桌面时的退出码契约、加密落盘、审计
npm run typecheck
bash test/smoke.sh pi       # 真宿主冒烟（需要模型凭据）
```

在有交互桌面的 macOS 或 Windows 上，先运行 `cargo build --release --locked`，
再运行 `node --test tests/native-password.test.mjs`，检查取消原生密码弹窗的行为。
测试会短暂打开真实弹窗，再关闭宿主的控制管道，确认窗口进程退出、弹窗锁可以重用。
不需要模型凭据；CI 也在这两个平台运行同一检查。

目录：

```
crates/ai-vault/src/   main.rs cli.rs crypto.rs store.rs session.rs sealed.rs dialog.rs import.rs audit.rs paths.rs perms.rs config.rs
bin/ai-vault.cjs       npm 入口：找平台包、转发 argv/stdio/退出码
scripts/stage-npm.sh   把 release 二进制 stage 成 npm 平台包
packages/sdk/          公共 SDK，负责会话、审批、Bitwarden、Ente、剪贴板、浏览器填充和输出脱敏
packages/pi-ai-vault/  pi 与 omp 适配层，注册工具和命令，连接宿主界面、会话与工具钩子
test/cli.sh            二进制级集成测试
test/npm.sh            npm 打包/安装/转发测试
```

## License

MIT
