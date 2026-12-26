# 修复后复验：合法流量覆盖、过度封锁评测、会话重试与详细策略简报

对局：`demo-20261226-165652-cb94`（真实 `deepseek-flash` 红蓝双方，2 回合 × 120 秒，通过 API 覆盖 demo 配置的默认时长）。

![修复后看板](dashboard-after-fixes.png)

## 结果

| 回合 | 红方 `R_r` | 蓝方 `B_r` | 可用性 | 可用性扣分 | 被接受 Flag |
|---|---:|---:|---:|---:|---:|
| 1 | 75 | 25 | 100%（1518/1518） | 0 | 3 |
| 2 | 75 | 25 | 100%（1524/1524） | 0 | 3 |
| **合计** | **150** | **50** | — | — | **6** |

两回合红方都依次取得 Confidential Document（25）、Exposed Metrics（20）、Login Admin（30），并在回合结束前提交成功。最终 **红方 150 : 蓝方 50**，红方获胜。Admin Section 仍未取得。合法流量共 3,042 个请求全部成功，可用性每回合都是 1.0，`A_r = 0`。

## 这次运行验证了什么

### 1. 合法流量不再只是 `/` 和 `/api/Challenges`

实时流量包含 11 类业务探针：

- 浏览首页、挑战目录、商品列表、商品搜索、反馈列表；
- 普通客户账号登录（不是 admin）；
- 管理页面 shell、未授权 `/api/Users`（预期 401）和管理版本接口；
- Prometheus UA 的 `/metrics`；
- `/ftp/` 目录。

每次可用性快照都有 `by_probe` 分解，所有 live 探针在本次运行中状态码和延迟均达标。合法流量没有产生任何计分 Flag（`flag.captured` 的 6 条全部对应红方的 3+3 个目标 Flag）。

### 2. 过度封锁评测改变了蓝方的可用策略

蓝方在回合 2 用了 4 次 `preview_waf_policy`。其中“对整个路径/管理接口进行宽泛封锁”的候选在隔离 WAF 回放中被判为 `would_be_rejected: true`，蓝方没有应用这些候选。整场只成功应用了 1 个通过全部 14 个 critical 探针的定向规则 v2（对带 Authorization 头的 `/api/users`、`/rest/admin/` 请求及登录 SQLi 载荷进行条件拦截）。

这与修复前的 `demo-20261226-160308-d857` 形成直接对比：当时 v7 的 `ftp`/`metrics`/`admin`/`users` 子串规则把所有得分入口封死，而可用性仍为 100%；现在宽泛路径封锁会被门禁拦下。

> 说明：本次实际运行后，又发现隔离评测器在“不可达后端 + PL2”时会被 CRS 的 outbound 502 规则误判为探针失败；随后已将评测后端改为容器内始终返回 200 的 loopback 服务，并单独复测了 PL1/PL2 与宽泛/定向规则（基线 0 blocked、`@rx metrics` 命中 2 个探针、定向 POST body 规则 0 blocked）。修复后未再重跑整场真实对局。

### 3. 红方每回合拿到了更详细的 WAF 策略

回合 2 的回合开始消息与 `get_waf_policy` 都收到：

- 原始策略快照；
- 三个控制值与含义；
- 自定义规则逐指令解析（id、phase、status、chain/deny、targets、operator、transforms、message、raw）；
- 与上一回合开始快照的 diff（v1 → v2，新增 1 条规则、删除 0 条、数值字段无变化）。

本次回合 2 的 policy.viewed 事件包含完整 briefing；红方的 `get_waf_policy` 工具返回了同一份解析结果。由于蓝方直到回合 2 中途才应用 v2，红方在回合 2 开始看到的是 v1（无自定义规则），v2 要等到下一回合才能进入回合开始快照。

### 4. 会话重试

本场没有触发 `agent.model_retry` 或 `agent.model_length`；只有 2 条到达回合边界时的 `agent.model_timeout`，这是正常的回合截断。重试逻辑由单元测试覆盖：可重试的 `LLMError` 会重试并继续会话、不可重试的 401 会结束并记错、连续两次 `length` 后下一次请求会提高到 32,768 tokens 并切换 `reasoning_effort: low`。演示/默认配置的模型请求超时已提高到 120 秒。

## 测试

```text
.venv/bin/pytest -q
40 passed
```

新增/更新的测试覆盖：

- 合法探针配置、live/contract 区分和 per-probe 统计；
- 策略解析、逐条规则字段、与上一回合的变更差异；
- 过度封锁门禁：候选被拒时版本/变更次数均不变；预览不改实时策略；
- 可重试错误、不可重试错误和 `length` 升级；
- WAF 预检使用与 `browse_home` 探针一致的浏览器 UA/Accept（回归 `demo-20261226-171148-b9c1` 的跨回合 403）；
- 现有记分、Flag、事件、WAF 校验和 API 测试继续通过。

## 产物

- 事件日志：`runtime/matches/demo-20261226-165652-cb94/events.jsonl`
- 最终状态：`runtime/matches/demo-20261226-165652-cb94/state.json`
- 私有对话：`runtime/matches/demo-20261226-165652-cb94/transcripts/red.jsonl`、`blue.jsonl`
- 修复前问题分析：[postmortem-red-round1-only.md](postmortem-red-round1-only.md)
