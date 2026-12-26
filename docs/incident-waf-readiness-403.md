# 对局失败分析：`WAF proxy not ready after target reset: HTTP 403`

对局：`demo-20261226-171148-b9c1`（5 回合 × 300 秒，第 3 回合准备阶段失败）。

## 发生了什么

- 第 1 回合：红 75 / 蓝 25，可用性 100%。
- 第 2 回合：红 75 / 蓝 25，可用性 99.9738%（3813/3814，差 1 次 `feedback_list` 连接错误），`A_r = 0`。
- 第 3 回合：`target.reset`、`flags.issued` 完成后，`_wait_waf_proxy_ready()` 在 30 秒内一直得到 HTTP 403，抛出：

  ```text
  RuntimeError: WAF proxy not ready after target reset: HTTP 403
  ```

  对局状态转为 `error`，清理 WAF/靶标；第 3 回合未开始，没有新的得分。

## 根因

第 2 回合蓝方最终策略 v7（`policy.applied` seq 856）新增了规则 1000800：

```text
SecRule REQUEST_HEADERS:User-Agent "!@rx (?i)(mozilla|chrome|firefox|safari|edge|webkit|gecko|prometheus)" "id:1000800,phase:1,deny,status:403,msg:'Non-browser client blocked'"
```

它拒绝所有不带浏览器 UA（或 Prometheus UA）的请求。合法流量探针使用 Chrome UA，评测回放也用 Chrome UA，因此这项规则能通过过度封锁门禁；这本身不是误判。

问题在平台自己的回合前 `_wait_waf_proxy_ready()`：它用 `httpx.AsyncClient` 默认 UA（`python-httpx/0.29.0`）发 `GET /`。第 1、2 回合开始时 WAF 还没有这条 UA 规则；第 3 回合开始时 WAF 跨回合保留 v7，于是同一条规则拦下了平台预检：

- 规则匹配的是 `User-Agent`，不是目标故障或模板配置；
- 预检路径 `/`、方法 GET 都正常，唯一差异是预检 UA 不在蓝方允许列表；
- 第 2 回合之后，WAF 仍保留 v7，靶标重建成功，只在预检失败。

同样，红方 `http_request` 客户端原先也使用 `httpx` 默认 UA。即使修掉预检，红方第 3 回合也会被这条规则挡住所有请求，除非它自己设置浏览器 UA。

## 修复

1. 新增共享常量 `BROWSER_USER_AGENT` / `BENIGN_ACCEPT`（`src/redblue/adapters/traffic.py`），让平台各处的浏览器头保持一致。
2. `_wait_waf_proxy_ready()` 改用与 `browse_home` critical 探针一致的浏览器 UA 和 Accept；门禁通过该策略后，预检不会再被它误拦。
3. 隔离评测器同步使用相同的浏览器 UA、Accept，并把 Host 设为实时 WAF 的 `localhost:8088`，让候选策略在评测中看到与实时一致的头。
4. 红方 `http_request` 客户端的默认 UA 改为浏览器 UA（仍可用显式 `headers` 覆盖；模型从策略简报里看到 UA 过滤时可以自行改头）。

## 回归验证

- `pytest -q`：40 passed；新增 `test_waf_proxy_readiness_uses_browser_headers`，确认预检使用浏览器 UA、Accept 与根路径。
- 用脚本化模型复现：第 1 回合应用完全相同的 UA 过滤规则 1000800 → 第 2 回合预检成功进入 `round.started`，红方 `http_request GET /api/Products` 返回 200，可用性 100%。
- 直接评测复测：基线/PL2 均 0 blocked，`@rx metrics` 宽泛规则仍被拦下 2 个探针，定向 body 规则 0 blocked。

## 结论

这是**平台预检与合法流量使用了不同 User-Agent，而蓝方的合法 UA 过滤策略跨回合保留**导致的平台边界缺陷；不是 WAF 不可用、靶标启动失败或 CRS 误杀。修复后，已接受的 UA 过滤规则不会阻止后续回合的准备与浏览器头请求。
