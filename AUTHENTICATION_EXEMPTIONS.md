# Authentication exemptions (personal fork)

Secretive settings provide per-operation Git rules, a repository whitelist,
short-lived repository authorizations, and an authorization audit log. All
exemptions start disabled/empty. Access notifications remain enabled.

The Git rules only apply to keys created with **App-managed authentication**.
Existing Touch ID keys and smart cards keep their hardware authentication
requirements and are never exempted by these rules.

## GitHub / Git authorization

Open **Settings → GitHub** to configure:

- **Operations requiring authentication** – checkboxes for push, fetch, pull,
  clone, ls-remote and commit signing. Everything is checked by default, so the
  feature changes nothing until you uncheck an operation. Unchecking fetch and
  pull matches the read-only workflow: reads are silent, while `git push` and
  commit signing still prompt. `checkout` is a local operation and never
  contacts GitHub, so Secretive does not authenticate it.
- **Trusted repositories** – `github.com/owner/repo` entries that never require
  authentication, including for pushes. Only add repositories whose contents
  are not important.
- **Temporary authorizations** – repository grants created from the
  authorization window, with a chosen duration (5, 10, 30 or 60 minutes). They
  expire automatically and can be revoked at any time.
- **Authorization prompt** – the default duration shown in the authorization
  window. Choose **Ask every time** or a duration; you can still change it per
  request.

The authorization window appears before the system password/Touch ID prompt for
an app-managed request that needs a decision, including non-Git SSH requests.
It shows the repository and operation when they can be verified, and offers a
duration picker plus:

- **Authorize** – authenticate once. With **Ask every time**, only these pending
  requests are authorized; with a duration, the grant below is also created.
- **Always allow this repository** – visible only when the repository was
  verified. Authenticate, then add the repository to the whitelist.
- **Deny** – fail the pending request.

The duration is repository-scoped when the repository was verified. If the
client cannot be verified (for example a non-OpenSSH agent client or an unknown
repository), the same picker is still shown, but the duration is scoped to the
key and kept in SecretAgent memory until it expires. This is what lets clients
such as cmux still skip repeated prompts for a short period without weakening
repository rules or the whitelist.

Choosing a duration, or adding a whitelist entry, still requires one
authentication. The grant is written after that authentication succeeds.
The pre-existing notification actions that persist authentication for 1 minute,
5 minutes, 1 hour or 24 hours remain secret-scoped, not repository-scoped, and
keep their previous behavior.

Repository identity is taken from the verified `ssh` process that connected to
the agent. Secretive parses the server-side command
(`git-receive-pack`, `git-upload-pack` or `git-upload-archive`) and the
repository path from that argv, then resolves the host through `known_hosts`
when possible. The local Git argv is used only to distinguish fetch, pull,
clone, ls-remote and similar operations. If the host or repository cannot be
identified, repository whitelist and temporary-grant matches never apply;
operation rules and the default "require authentication" behavior still do.
`git push` is always treated as a write even if a nested command claims to be a
read.

## Audit log

Every signing decision is appended to
`~/Library/Application Support/Secretive/AuthorizationAudit.jsonl` (mode 0600,
rotated at 10 MB). Each JSON line records the time, repository, operation, key
name, key fingerprint (SHA-256 of the public key blob), requesting application,
decision and reason. Signatures, payloads and private key material are never
recorded. **Settings → Audit log** shows the newest 250 entries and can reveal
the file in Finder. Grant creation, revocation and policy changes are recorded
as well.

The host app and SecretAgent are sandboxed with separate containers, so local
builds include a sandbox temporary-exception entitlement limited to
`/Library/Application Support/Secretive/`. This lets both processes share the
audit file without disabling the sandbox. It is a local-development
configuration, not an App Store configuration.

## App-managed keys and program trust

Create a **new key** and choose **App-managed authentication**, then register its
public key with your Git service or SSH server. The key stays non-exportable in
the Secure Enclave. Authentication for this mode is enforced by SecretAgent,
instead of by hardware user-presence access control. Existing keys cannot be
converted to this mode. The default key creation option remains
hardware-enforced authentication.

The per-operation rules exempt direct SSH authentication for the unchecked
operations, including `git fetch` and `git pull`. Push and unknown Git
operations still require authentication unless the repository is whitelisted or
has an active temporary grant. Commit signing has no remote repository identity,
so it is controlled only by its checkbox. Ordinary `git status` does not use
SSH.

Repository identity and read/write classification come from the verified
`/usr/bin/ssh` process and its server-side command, so any Git client that uses
that system ssh can use the rules. The local Git argv is additionally used to
label pull, clone and ls-remote precisely; a client that cannot be labelled is
treated as a fetch for `git-upload-pack`, which is still read-only. You can
explicitly trust another executable using the program list; doing so exempts
**all** of its requests, including push and signing, rather than only the
configured operations.

Add applications or signed executables with **Add Program…**. Both their
canonical executable path and code-signing requirement must match at runtime.
Unsigned programs cannot be added. Moving a program, or replacing an ad hoc
signed build, can require adding it again. Removing an entry applies to the
next request. Trusting a terminal or IDE also trusts commands and helpers
descended from that application. A native program that intentionally proxies
requests is trusted to proxy those requests; its remote callers cannot be
identified independently.

SSH exemptions additionally require a verified, direct OpenSSH session binding
matching the signed authentication payload. Forwarded, missing, invalid,
unsupported or repeated bindings require authentication. Unsupported host key
types (including RSA), certificate authentication and SSH connection multiplexing
that hides the invoking Git operation may still prompt. Standard `publickey`
authentication is matched through the bound session ID; host-bound authentication
also matches the complete host key.

Settings are saved in the existing shared Keychain. A save error is displayed;
unreadable or invalid settings require authentication. The policy is re-read for
every request, so a removed whitelist entry or revoked grant takes effect
immediately. Within the current boot, temporary grants additionally check a
monotonic deadline, so moving the system clock backwards does not extend them;
after a reboot the wall-clock expiry applies. A grant is scoped to one repository
and never grants access to another repository.

The previous `allowGitReads` switch is migrated automatically when the new
settings are absent: fetch and pull become unchecked, while push and signing
remain checked.


Older Secretive versions do not recognize the new key mode. Keep your existing
hardware-protected key and its server registration available when trying the fork
or rolling back. Signing identity and bundle ID must remain consistent with your
installation to preserve Keychain access.

## macOS verification

The current upstream project requires Xcode 27 / Swift 6.4 for its JSON project
format and internal packages. With that toolchain selected, run from the repository root:

```sh
./scripts/build-macos.sh
```

The script checks the selected Xcode and Swift versions, runs the package test plan
and root package tests, then compiles an unsigned Debug application. It stops on the
first failure and prints a temporary output directory containing logs, the test
result bundle, and the built app. It does not install or launch the application.

An unsigned build verifies compilation only. Use your normal development signing
configuration to run the application and check Keychain and Secure Enclave access.

## Signed local application

Use an **Apple Development** identity listed by `security find-identity -v -p codesigning`:

```sh
./scripts/build-signed-macos.sh CERTIFICATE_SHA1
```

The script looks up the selected public certificate by its SHA-1 fingerprint and
reads its actual Team ID from the subject OU field. It builds a Debug application
with automatic development signing for that Team and a separate bundle prefix,
`TEAM_ID.com.example.Secretive`. Xcode must be signed in to an account with access
to that Team so it can manage provisioning profiles. No private key is exported.

The main app, agent and XPC helpers receive the same Team and bundle prefix.
XPC connections use the identifiers of the helpers embedded in the running app,
so changing the bundle prefix does not leave connections pointing at upstream IDs.
Release signing requirements remain unchanged; this command is for local Debug use.

The script verifies the built app's signature and Team, then prints its path and
an `open` command. It does not install or launch the app. Keep the same Team and
bundle identifiers on later builds to retain Keychain access. An existing official
installation uses a different signing identity and may not expose its keys here.

After launching, enable the agent in the setup flow, create an app-managed key,
register its public key with your SSH server, and apply **Integrations → SSH** using
the socket path displayed by this build. Configure the Git rules and program list
in **Settings**. A Debug build uses a different socket filename from a Release build.

With an app-managed test key registered on a test server, verify the following:

| Configuration / operation | Expected authentication |
| --- | --- |
| Default settings, fetch | Required |
| Fetch/pull unchecked, pull/fetch with supported Git and SSH | Exempt |
| Fetch/pull unchecked, push or commit signing | Required |
| Repository whitelisted, push and fetch | Exempt |
| Whitelist entry removed; next request | Required |
| Authorization window → Allow 10 minutes, push twice | First password prompt, second exempt |
| Temporary grant expired or revoked | Required |
| Authorization window denied/closed | Request fails |
| Audit log after each decision | Entries include repository and operation |
| Trusted native app or descendant, including signing | Exempt |
| Remove trusted app; next request | Required |
| Agent forwarding or unverified SSH binding | Required |
| Existing hardware-protected key, with exemptions enabled | Required |
| Non-system ssh or unknown repository, write | Window opens; duration is key-scoped |
| Default duration set to 10 minutes, first request | Picker starts at 10 minutes |
| Default duration set to Ask every time | Picker starts at Ask every time |
| Decline authentication for a non-exempt request | Request fails |

Source-only Linux checks do not validate macOS framework types, UI behavior,
Keychain sharing, code-signing validation or real Secure Enclave authentication.

## 中文说明

在新建密钥时选择“由应用控制验证”，把新公钥登记到 Git 服务或 SSH 服务器。
密钥仍在 Secure Enclave 中且不可导出，但验证由 SecretAgent 执行，硬件不强制用户在场。
已有 Touch ID 密钥和智能卡保留原来的验证要求，不能原地转换。

**设置 → GitHub** 中可以按操作勾选“需要验证”：push、fetch、pull、clone、
ls-remote 和提交签名。默认全部勾选，因此在手动取消勾选前行为不变。
取消 fetch / pull 后，读操作免验证，`push` 与提交签名仍然验证；
提交签名没有远程仓库身份，因此只受“提交签名”复选框控制；
`checkout` 是本地操作，不连接 GitHub，Secretive 不会对它验证。
“白名单仓库”按 `github.com/owner/repo` 添加，命中后包括 push 在内全部免验证，
只应添加不重要的仓库。“临时授权”由授权窗口创建，可选 5、10、30、60 分钟，
到期自动失效，也可在设置中立即撤销。

需要验证、由应用控制验证的请求会先显示 Secretive 授权窗口（包括非 Git 的 SSH 请求），
能验证时列出仓库和操作；窗口中有时长选择器和“授权”按钮，可选择“每次询问”或
5 / 10 / 30 / 60 分钟。设置 → GitHub 的“授权提示”里可以设置默认时长，
每次仍可在窗口中临时改选。“始终允许此仓库”只在仓库已验证时出现。
选择时长或加入白名单仍需先完成一次密码 / Touch ID 验证，成功后才写入授权。
原有的通知“保持验证 1 分钟 / 5 分钟 / 1 小时 / 24 小时”仍按密钥生效，不按仓库生效，行为不变。
仓库和操作来自已验证的 `ssh` 进程参数（`git-receive-pack` / `git-upload-pack` /
`git-upload-archive` 及仓库路径），主机名优先通过 `known_hosts` 解析；
无法识别仓库时不会命中白名单或仓库临时授权；授权窗口仍会显示，此时时长按密钥生效，
仅在 SecretAgent 内存中保持到期，适合 cmux 等非 OpenSSH 客户端。
只要 Git 客户端使用经过验证的系统 `/usr/bin/ssh`，就可以使用这些规则；
本地 Git 参数只用于细分 pull / clone / ls-remote，无法识别时按 fetch 处理（仍为只读）。
即使嵌套命令伪装成读操作，`git push` 也始终按写操作处理。

每次签名决策都会追加写入
`~/Library/Application Support/Secretive/AuthorizationAudit.jsonl`（权限 0600，
超过 10 MB 轮转）。记录时间、仓库、操作、密钥名称、公钥 SHA-256 指纹、发起应用、
结果和原因；不记录签名、报文或私钥内容。授权创建、撤销和策略修改也会记录。
**设置 → 审计日志** 显示最近 250 条，并可在 Finder 中定位文件。
主程序与 SecretAgent 处于不同沙盒容器，因此本地构建为二者添加了仅限
`/Library/Application Support/Secretive/` 的沙盒临时例外，以便共享审计文件，
无需关闭沙盒。这是本地开发配置，不适用于 App Store 分发。

程序白名单按路径和代码签名匹配，支持添加与移除。将终端或 IDE 加入白名单，
也会信任其中运行的子进程和签名请求。SSH 转发、无效连接绑定和无法识别的来源仍需验证。
原生程序若主动代理请求，白名单意味着信任该程序代理的请求。
移动程序或替换临时签名版本后可能需要重新添加。保存失败会显示错误。
策略在每次请求时重新读取，因此删除白名单或撤销临时授权会立即生效；
临时授权在当前启动周期内还会检查单调时钟截止时间，回拨系统时间不会延长授权；
重启后以墙上时钟到期时间为准。
旧的 `allowGitReads` 开关会在缺少新设置时自动迁移为“取消勾选 fetch / pull”。

Mac 上在仓库根目录运行 `./scripts/build-macos.sh`，无需单独下载脚本。
脚本会检查工具链版本、运行测试并编译应用，日志与构建结果保存在启动时显示的临时目录中。
实际使用前仍需在签名安装的应用中验证
Keychain 与 Secure Enclave 行为。保留已有硬件保护密钥及其服务器登记，方便回退。

实际运行时，使用 `security find-identity -v -p codesigning` 列出的 Apple Development
证书 SHA-1，执行 `./scripts/build-signed-macos.sh 证书SHA1`。脚本从证书 OU 读取真正的
Team ID，统一主程序和 helper 的签名配置，构建后校验签名并显示打开 App 的命令。
Xcode 需登录有权使用该 Team 的账户。后续构建保持相同的 Team 与 Bundle ID。
