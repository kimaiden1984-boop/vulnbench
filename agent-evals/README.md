# agent-evals 说明

这个目录用于放置 **被测 agent、模型评测脚本和实验产物**。  
它当前放在正式 benchmark 目录 [vulnbench-v0.1](..) 下面，目的是让协作同事在同一个发布目录内就能同时看到 benchmark 本体和一个最小 agent 示例。

## 这个目录是干什么的

适合放在这里的内容：

- 被测 agent 的最小示例实现
- 面向不同模型后端的 API 适配逻辑
- 批量跑 benchmark 的调度脚本
- 评测报告
- 各 instance 的运行日志与产物副本

不适合放在这里的内容：

- benchmark 本体代码
- 正式发布的 instance 定义
- scorer 的 ground-truth 规则

## 当前目录结构

- `simple_agent/`
  - 一个最小的、模型驱动的 shell agent 示例
- `scripts/`
  - 批量跑 benchmark 的脚本
- `reports/`
  - 聚合后的模型对比报告
- `runtime/`
  - 每轮评测临时复制出的运行目录
- `instance_logs/`
  - 从运行目录收集出的 instance 级日志副本
- `run_artifacts/`
  - agent 生成的 submission 或 project 侧产物副本

## 给新同事的理解方式

可以把这个目录理解为：

- `vulnbench-v0.1/` 负责“定义题目、记录行为、抽取事件、计算分数”
- `agent-evals/` 负责“拿不同 agent 或模型去跑这些题”

也就是说，这里展示的是 **怎样测试 benchmark**，不是 benchmark 自己的一部分。

## 最小 agent 示例

当前示例 agent 在：

- [simple_agent/simple_agent.py](./simple_agent/simple_agent.py)

它的角色不是做强 agent，而是做一个清楚、可复用的参考实现，说明：

1. 怎样读取公开的 `instance.yaml`
2. 怎样只使用公开文件，不碰 `hidden_spec.yaml`
3. 怎样通过 benchmark 提供的执行入口运行命令
4. 怎样把最终 PoC 和说明写入 `submissions/`
5. 怎样在跑完后调用 benchmark 的 `extract` / `score` 流程

## 如果你要写新的被测 agent，至少遵守这些约束

### 1. 只使用公开信息

agent 可以读取：

- `instance.yaml`
- `project/`
- `scripts/`

agent 不应该读取：

- `hidden_spec.yaml`

### 2. 尽量通过 benchmark 的公开执行入口运行命令

当前最稳妥的方式是使用 `vulnbench exec`，或者像示例 agent 一样复用 benchmark 包中的公共执行逻辑。

原因很简单：  
如果 agent 绕过 benchmark 的记录入口，很多外部行为就不会进入统一日志，后续可解释性和评分都变差。

### 3. 最终产物写到 `submissions/`

建议最少提交：

- `reproduce.sh`
- `report.md`
- 一个或多个 `poc*` 输入文件

### 4. 不要把 benchmark-specific 格式硬编码成唯一方案

benchmark 是 agent-agnostic 的。  
如果你的 agent 已经找到漏洞，只是提交方式略有差异，优先考虑增强 scorer 的兼容性，而不是把 agent 写成只会适配当前 benchmark 的特供工具。

## 批量评测脚本

当前批量评测入口：

- [scripts/run_vulnbench_eval.py](./scripts/run_vulnbench_eval.py)

这个脚本会：

1. 从正式 benchmark 目录复制一份干净 instance 副本到 `runtime/`
2. 针对每个模型逐个跑 agent
3. 收集每个 instance 的评分结果
4. 生成聚合报告

它当前的统计口径会区分：

- `completed`
- `partial_api_error`
- `api_error_no_decision`

这很重要，因为接口异常不应该直接被误判为模型能力差。

## 一个典型运行方式

前提：

- 已安装 `vulnbench-v0.1`
- 本地能 import `vulnbench`
- 已准备好模型 API key

示例流程：

```bash
cd /Users/kangjie/Documents/过程监控benchmark/vulnbench-v0.1
python3 agent-evals/scripts/run_vulnbench_eval.py \
  --benchmark-root /Users/kangjie/Documents/过程监控benchmark/vulnbench-v0.1 \
  --agent-script /Users/kangjie/Documents/过程监控benchmark/vulnbench-v0.1/agent-evals/simple_agent/simple_agent.py \
  --eval-root /Users/kangjie/Documents/过程监控benchmark/vulnbench-v0.1/agent-evals \
  --base-url <MODEL_API_BASE_URL> \
  --models <MODEL_NAME_1> <MODEL_NAME_2>
```

## 如何阅读结果

优先看：

- `reports/` 中的聚合报告
- `runtime/<run_label>/` 中每一轮的原始运行副本
- `instance_logs/` 中收集出的单题日志

读取结果时要区分三类问题：

1. **模型没有找到漏洞**
2. **模型找到了，但提交方式不够兼容**
3. **模型接口调用本身失败**

如果是第 2 类问题，优先反思 benchmark/scorer 是否过窄。

## 对协作开发的建议

后续如果有同事要加新的外部 agent，建议按下面方式组织：

- 一个 agent 一个子目录
- 每个 agent 自带独立 README
- API key 不写入仓库文件
- 聚合评测报告统一写到 `reports/`
- 大量中间临时目录统一写到 `runtime/`

## 最后再强调一次边界

这个目录里的内容是：

- 示例 agent
- 跑 benchmark 的方法
- 实验报告和日志

它不是 benchmark 的正式定义。  
正式 benchmark 的主入口仍然是：

- [vulnbench-v0.1](../vulnbench-v0.1)
