# Privacy

English | [中文](#中文)

This repository is public, and so is every commit in its history. Keep these out of commits, commit messages and issues:

- IP and MAC addresses, host names and private service addresses
- emails, user names and home-directory paths; use placeholders such as `example_artist` in examples
- API keys, tokens, cookies and passwords
- downloaded or generated images, datasets and logs
- health or personal details about anyone

## Before your first commit

Turn on the hooks once per clone and install Betterleaks:

```bash
git config core.hooksPath .githooks
brew install betterleaks
```

Without Homebrew, take Betterleaks from its [releases page](https://github.com/betterleaks/betterleaks/releases). The hooks check each commit, commit message and push for private data and secrets, and refuse to run without it. CI runs the same checks. Commit with your GitHub noreply address; any other address is refused.

To check all files and the whole history by hand:

```bash
python3 -B tools/privacy_scan.py --tracked --history
sh tools/secret_scan.sh history
```

A clean result does not replace reading your diff. The scanners know shapes such as addresses and keys, not a real person's name.

## Second scan: Betterleaks

`tools/privacy_scan.py` looks for addresses, paths and emails. Betterleaks looks for keys and tokens. If Betterleaks reports something harmless:

- put `betterleaks:allow` in a comment on the same line, or
- add `path:rule:line` from the report to `.betterleaksignore` and stage that file with your change.

Neither works in a binary file; change the file instead. An exception added in a pull request does not count in that pull request's CI until it is on the main branch.

## If something leaks

Revoke or replace the secret first; assume that it was copied. Then remove it from the files, and ask the repository owner whether the history needs rewriting.

---

## 中文

这个仓库是公开的，历史里的每个提交也都公开。下面这些不要放进提交、提交信息和 issue：

- IP 和 MAC 地址、主机名、私有服务的地址
- 邮箱、用户名、用户目录路径；示例里用 `example_artist` 这样的占位名
- API key、token、cookie 和密码
- 下载或生成的图片、数据集和日志
- 任何人的健康或个人信息

### 第一次提交之前

每个克隆打开一次钩子，并装好 Betterleaks：

```bash
git config core.hooksPath .githooks
brew install betterleaks
```

不用 Homebrew 的，到它的[发布页](https://github.com/betterleaks/betterleaks/releases)下载。钩子会在每次提交、写提交信息和推送时检查有没有私人信息和密钥，没装 Betterleaks 就不放行。CI 会跑同样的检查。提交时请用 GitHub 的 noreply 邮箱，其他地址会被拒绝。

手动检查所有文件和整段历史：

```bash
python3 -B tools/privacy_scan.py --tracked --history
sh tools/secret_scan.sh history
```

扫描通过了，也要自己看一遍 diff。扫描器认得地址、密钥这类形状，认不出真人的名字。

### 第二道扫描：Betterleaks

`tools/privacy_scan.py` 查地址、路径和邮箱，Betterleaks 查密钥和令牌。如果 Betterleaks 报了无害的内容：

- 在同一行的注释里写 `betterleaks:allow`；或者
- 把报告里的 `路径:规则:行号` 写进 `.betterleaksignore`，和你的改动一起暂存。

二进制文件里这两种办法都没用，只能改文件。pull request 里新加的例外，要进了主分支才在 CI 里生效。

### 万一泄露了

先吊销或更换密钥，默认它已经被人拷走。再从文件里删掉，然后问仓库主人要不要改写历史。
