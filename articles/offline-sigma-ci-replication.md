# 没有 CI 权限时，怎样离线复现 SigmaHQ 的规则校验

> 2026-12-09 夜。本文记录一次真实经历：给 SigmaHQ 提交规则 PR 后，CI 因为「首次贡献者需维护者批准」一直挂起，于是把 CI 跑的校验在本地复现了一遍，用它来证明规则本身没有格式/规范问题。命令与坑都是本机实测。

## 一、问题长什么样

SigmaHQ 的 PR 检查由 GitHub Actions 跑 `sigma check`（外加 yamllint 等）。第一次给仓库提 PR 时，workflow 会停在 `action_required`，需要维护者点批准才会执行。在等待期间，你能拿到的唯一信号就是「没信号」。如果规则确实有错，白白等几个小时；如果规则没错，也没法证明。

2026-12-09，我的三个 K8s 规则 PR（#6732 / #6736 / #6739）都停在这个状态，其中 #6732 首轮 CI 确实报过 11 条 issue（tag 拼写、tactics 缺失、status 过高），修完第二轮又卡在批准上。为了不再靠猜，我把 CI 的校验搬到了本地。

## 二、SigmaHQ CI 实际跑什么

看 `.github/workflows/sigma-test.yml` 就能拆出来，大致三层：

1. **规则级校验**：`sigma check --fail-on-error --fail-on-issues`。它检查语法、字段、tag、logsource、ATT&CK 映射等；`--fail-on-issues` 意味着连「建议级」问题也当失败。
2. **配置开关**：CI 用一份 `tests/sigma_cli_conf.yml` 决定启用哪些校验器（例如 sigmahq 系的字段名校验、sysmon eventid 校验），以及 `--min-rule-version`、排除项。
3. **周边检查**：yamllint 严格模式（`.yamllint` 配置），以及规则测试（`tests/test_rules.py`、`test_logsource.py`）。

所以「本地复现」= 装 sigma-cli、抄一份 CI 配置、把 sigmahq 数据喂进去、然后逐项跑。

## 三、最小可用的复现步骤

### 3.1 装工具

```bash
pip install sigma-cli
```

版本要跟 CI 接近（我用的是 sigma-cli 4.1.2 / sigma 0.21.0）；版本差太多时，校验器行为会变，结论不可比。

### 3.2 抄 CI 配置，剪掉依赖外网的校验器

把 `tests/sigma_cli_conf.yml` 复制到本地，然后删掉这几类：

- `tlptag` / `tlpv1_tag`：取决于 PR 标签，本地没有。
- `sigmahq_fieldname_cast`、`sigmahq_logsource_unknown`、`sigmahq_ofselection_condition`、`sigmahq_sysmon_missing_eventid`：要拉 sigmahq 的远程 JSON 数据。

剩下的校验器（语法、tag、status、ATT&CK、字段名基础校验）已经能覆盖绝大多数会挂 CI 的问题。

### 3.3 把 sigmahq 数据本地化

`sigma check` 里 sigmahq 系校验器需要四份 JSON（fieldname mapping、taxonomy、windows eventid、windows provider）。CI 从 `raw.githubusercontent.com` 拉；本机大概率拿不到（实测被阻断），但 GitHub API 可用，于是下载到本地，再用一个小的 Python 包装脚本把加载器指过去：

```python
# patched-sigma.py（节选）
import os
from sigma.validators.sigmahq import SigmahqDataLoader

class LocalLoader(SigmahqDataLoader):
    def _fetch_json(self, name):
        path = os.path.join(DATA_DIR, name)
        with open(path, encoding="utf-8") as f:
            return json.load(f)
```

注意 sigmahq 校验器内部会缓存到 `~/.cache/pysigma/sigmahq`，在 Windows 上这个目录可能没有写权限（实测 `PermissionError`），包装脚本里把缓存目录一起改到本地可写路径。

### 3.4 ATT&CK 映射：不需要完整数据集

`attacktag` 校验器要读 ATT&CK 数据。完整企业版 JSON 有几十 MB，其实只需要「id → 名称」映射，用技术列表的 ID 集合做最小化预载即可。我构造了一个只含用到的 tactic/technique 的迷你数据集，校验器就能正常判断 tag 是否存在。

### 3.5 yamllint 与测试

```bash
yamllint -c .yamllint rules/
python tests/test_rules.py
python tests/test_logsource.py
```

`tests/test_rules.py` 会解析全部规则并检查 logsource 结构，`test_logsource.py` 校验 logsource 是否在允许列表内。

## 四、结果

三份 PR 规则（实际是四个文件）跑下来：

- `sigma check --fail-on-error --fail-on-issues`：**0 errors / 0 condition errors / 0 issues**。
- yamllint strict：exit 0。
- 规则测试与 logsource 测试：全部通过。
- 重复 ID 扫描（对整个规则树递归，3165 个 yml）：没有与上游冲突的 ID。

这些数字后来写进了 PR 评论，维护者批 CI 后能直接对照。

## 五、坑

1. **`raw.githubusercontent.com` 不可达**：用 GitHub API 拿文件（`/repos/.../contents/...` 返回 base64）。
2. **PowerShell 写文件带 BOM**：`Set-Content`/`Out-File` 默认加 BOM，`sigma check` 读 YAML 时可能报怪错。用 `[IO.File]::WriteAllText(path, text, UTF8Encoding($false))`。
3. **缓存目录权限**：`~/.cache/pysigma/sigmahq` 在 Windows 上可能不可写，包装脚本里换路径。
4. **版本差异**：sigma-cli 小版本之间校验器集合会变，结论只对同版本成立。
5. **本地通过 ≠ CI 通过**：CI 还可能跑规则测试、文档检查、PR 模板检查；本地复现覆盖的是「规则本身」。

## 六、边界

这套方法解决的是「规则内容是否正确」；它不能替代维护者评审，也不能让 CI 真的跑起来。它的价值是把等待从「几小时盲等」变成「几分钟自证」，并让 PR 评论里的结论有据可查。

如果哪天你也在等首次贡献者批准，推荐先跑一遍本地复现，把结果贴到 PR 里——这比「求 review」有效得多。
