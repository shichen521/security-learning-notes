# 从 stripped 二进制到符号恢复：6 个可复现逆向实验

这组实验的公开仓在 [shichen521/re-labs](https://github.com/shichen521/re-labs)。仓库里只有合成目标、源码和验证脚本，不包含真实商业二进制或恶意样本。

每个 lab 都遵循同一条路径：**先给出可复现的输入和判据，再展示结果，最后写清楚这个结果不能证明什么**。

| Lab | 问题 | 结果 | 复现入口 |
|---|---|---|---|
| lab02-crackme | stripped 二进制里还能找到什么 | 静态表 `byte ^ 0x5a` 还原 8 字节口令 | `gcc -O0 -s -o /tmp/crackme crackme.c` |
| lab03-hook | 如何在动态执行时只看 I/O | `LD_PRELOAD` 挂钩 `fread/fwrite/read/write`，观察到 `base64` 的 `abc`→`YWJj` | `bash run.sh` |
| lab04-keygen | 6 字符口令如何避免硬爆破 | meet-in-the-middle 命中 `h = h * 33 + c` 目标 `0x5A3C1E7B` | `bash run.sh` |
| lab05-patchdiff | 同一个输入在两个 zlib 版本中的差异 | 1.2.11 在 ASan 下崩溃，1.2.12 正常退出；函数/ABI 差异可定位到符号 | `bash run.sh && bash funcdiff.sh && bash abidiff.sh` |
| lab06-go-strip | Go 程序 strip 后函数名去哪了 | 解析 `.gopclntab` 恢复 1798 个函数名 | `bash run.sh` |
| lab07-stripped-crackme | 没有符号的 crackme 如何静态还原 | 从 `.data` 的 XOR 表还原 `Secret` | `bash run.sh` |

## 两个关键细节

**lab03 的 hook 不是只记录结果。** `hook.c` 同时截获输入和输出，所以可以直接对照 `base64` 的 stdin 和 stdout 字节；这比“猜它做了编码”更可靠。

**lab05 的差异要分三层看。** ASan 报告说明 1.2.11 的越界读；`funcdiff.sh` 比较函数大小与指令数；`abidiff.sh` 看导出 ABI 的变化。三者说明的是“这个补丁改了什么”，而不是“所有依赖方都会受影响”。

## 校验与边界

在 WSL 对公开仓 staging 做了冒烟：

- `bash -n` 全部脚本通过；
- lab03：`HOOK_LAB03: PASS`；
- lab04：`KEY: #vrfxr`，`RESULT: PASS`；
- lab07：`LAB07_CRACKME: PASS`（`derived_key = Secret`）。

不能证明什么：

1. 这些实验不能证明对真实商用程序的绕过能力；所有目标都是合成样本。
2. lab06 的符号恢复依赖 Go 的 `.gopclntab` 格式，不代表任意语言 stripped 二进制都能恢复函数名。
3. lab05 只能说明这两个版本在给定输入和工具链下的表现差异，不能替代完整的漏洞影响范围评估。

仓库：<https://github.com/shichen521/re-labs>（MIT License，提交 `fcd5e03ba5d167be5b64115a957c4100e9d01a70`）
