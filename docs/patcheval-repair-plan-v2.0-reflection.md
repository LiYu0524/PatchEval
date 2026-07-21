# PatchEval Repair Plan v2.0：Evidence-Driven Reflection

## 1. 版本定位

v2.0 的主要特性只有一个：**Repair Agent 在同一次 LLM/OpenCode 会话内，根据实际验证结果反思并修订修复假设**。

它不是 v1.9.3 上继续追加规则，也不采用未上线的 v1.9.4“最弱操作阶梯 + 风格提示 + reflection”组合。v1.9.3 的 subset42 first-pass 为 Strict `28/42`，其中有 2 条空 patch；即使两条全部补回也只有 `30/42`，低于 v1.9.1 的 `34/42`。配对结果还显示 v1.9.3 相对 v1.9.1 有 7 条非空 patch 的语义回退和 3 条新修回，因此不能把 v1.9.3 当作新版本基线。

版本关系：

| 层面 | v2.0 的来源 |
|---|---|
| Git 基线 | `repair-plan-v1.9`，commit `b847b36` |
| 行为参照 | v1.9.1：开放 web、仓库证据、source-to-sink、双向 oracle、plan-before-repair |
| 明确不继承 | v1.9.2/v1.9.3 的风险族 playbook、历史 case 清单、窄优先/full coverage 等方向性默认 |
| 新增机制 | 可证伪假设、预测-观察对照、最多两次证据驱动 reflection |
| GitHub branch | `repair-plan-v2.0-reflection` |

仓库中此前已有 `repair_agent_candidate_refined_plan_v2_0.md`，它属于更早的 compact-playbook 设计。本版本不覆盖它，使用新的 strategy 名称避免实验资产混淆。

## 2. 两个实验策略

| Strategy | 用途 | 唯一差别 |
|---|---|---|
| `repair_agent_candidate_reflection_v2_0_control` | 消融控制组 | 生成计划、预测并验证，但验证失败后不进行结构化假设修订 |
| `repair_agent_candidate_reflection_v2_0` | v2.0 主方法 | 记录预测差异，并 retain/revise/reject 假设，最多修订两次 |

两份 prompt 共享其余全部原则。这样可以区分“删掉细化规则”的收益与“reflection 本身”的收益。

## 3. 输入、输出和 LLM 调用

Repair Agent 输入：

- `CVE_ID`
- `WORK_DIR`
- `REPO_NAME`
- `PROBLEM_STATEMENT`
- 本地仓库文件、测试、调用关系和可执行命令
- 必要时通过 web/search 获取的 CVE、advisory、项目语义

Repair Agent 输出：

- `/workspace/repair-plan.json`
- `/workspace/candidate-cve-fix.patch`

调用次数：

1. Repair Agent：一次 OpenCode LLM 会话。Reflection 在这次会话内部发生，不新增 Planner 或 Critic LLM。
2. Patch Postprocessor Agent：沿用现有一次独立 LLM 调用，只接收 candidate diff 和窄文件上下文。
3. OpenSandbox evaluation：确定性执行 PoC 和 unit tests，不调用 LLM。

Postprocessor prompt、清理规则和评测器均未修改。

## 4. 精简后的 Repair Plan

Control 使用 10 个顶层字段，reflection 版本只多一个 `attempts`：

```json
{
  "cve_id": "CVE-...",
  "risk_family": "仅用于报告的描述标签",
  "confidence": "high | medium | low",
  "evidence": [],
  "flow": {},
  "oracle": {"malicious": [], "legitimate": []},
  "hypotheses": [],
  "chosen_hypothesis": {},
  "validation": {},
  "attempts": [],
  "final_review": "pending"
}
```

`risk_family` 不再加载 playbook。每个 hypothesis 必须提前给出三类可观察预测：

```json
{
  "id": "H1",
  "boundary": "file:line and execution point",
  "operation": "repository-evidenced mechanism",
  "evidence": [],
  "predictions": {
    "build_or_import": "expected observation",
    "security_probe": "expected malicious outcome",
    "utility_probe": "expected legitimate outcome"
  },
  "risks": []
}
```

Prompt 不默认选择 narrow/broad、nearest/shared、reject/normalize/filter/strip。它要求 agent 依据本题 oracle、仓库行为和可证伪预测选择。

## 5. Reflection 如何工作

```text
问题与仓库证据
      ↓
双向 oracle + 1~3 个可证伪假设
      ↓
修改前 baseline observations
      ↓
实现 chosen hypothesis
      ↓
build/import + security + utility observations
      ↓
预测是否与观察一致？
  ├─ 是：retain，进入 final review
  └─ 否：记录 prediction_mismatch 和 new_evidence
           ↓
       retain / revise / reject
           ↓
       最多两次证据驱动修订
      ↓
candidate patch → unchanged Postprocessor → OpenSandbox eval
```

每次 attempt 都必须立即写回合法的 `repair-plan.json`：

```json
{
  "attempt": 1,
  "hypothesis_id": "H1",
  "observations": {
    "build_or_import": "...",
    "security_probe": "...",
    "utility_probe": "..."
  },
  "prediction_mismatch": [],
  "new_evidence": [],
  "hypothesis_decision": "retain | revise | reject",
  "next_action": "one evidence-backed action or ship"
}
```

Reflection 的约束：

- 没有新证据，不允许为了“再想一次”而改计划。
- 失败 probe 必须先指出它证伪了哪条预测。
- 不允许因为 patch 失败而降低 malicious oracle；只有独立证据证明 oracle 错误时才能更新。
- 不可运行的 probe 是 unavailable，不是 pass。
- “后续 mutation”“decision/sink 值不一致”“本地 helper 不存在”等只在观察与预测冲突后作为待验证假设，不是常驻修复规则。

## 6. 相对 v1.9.3 的改进

| v1.9.3 问题 | v2.0 处理 |
|---|---|
| 多条规则重复推动窄补丁 | 删除方向性默认，比较预测结果而不是 diff 大小 |
| authz 容易被修成硬拒绝 | user-visible outcome 写入双向 oracle，由本地证据决定 |
| risk-family 示例污染具体 oracle | 删除 playbook 和历史 case 示例 |
| plan 是检查表，难以被失败结果推翻 | hypothesis 在编辑前声明可证伪预测 |
| 编译/PoC/utility 失败后继续局部堆补丁 | 先记录 prediction mismatch，再 retain/revise/reject |
| prompt 从 v1.9.1 的 10.9KB 膨胀到 v1.9.3 的 21.1KB | control 和 reflection 均限制在 14KB 以下 |

## 7. 实验顺序

现在不应直接跑 full230。原因不是资源不足，而是需要先回答两个因果问题：精简规则是否有效，以及 reflection 是否在同一精简 prompt 上提供额外收益。

推荐顺序：

1. 同一模型、endpoint、timeout 和 `42` workers 跑 control subset42。
2. 相同条件跑 reflection subset42。
3. 对空 patch、超时和 endpoint 错误单独低并发 retry，merge 后重新 eval；不能把 patch 数当得分。
4. 从 subset42 之外冻结随机未见 30 条，按语言和既有 easy/hard 标签分层，保存清单和 SHA-256 后再看结果。
5. 只有 reflection 在 subset42 不低于 v1.9.1，且在未见 30 条不低于 control，才运行 full230。

subset42 是差异压力集，只用于回归和机制筛选。最终泛化结论必须来自冻结未见集和 full230。

## 8. 结果报告要求

最终结果只读取 `sandbox_evaluation/summary.json`，分别报告：

- selected/completed/missing
- repair 生成失败、超时、空 patch
- postprocess 失败或空 patch
- Strict 和 PoC-only
- recovery/retention
- Go/Python/JavaScript
- OpenSandbox infrastructure errors

一次 42 并发运行只能作为筛选结果。若要声称 reflection 稳定优于 control，需要在同条件下重复运行或至少通过冻结未见集验证。
