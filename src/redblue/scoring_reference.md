# Scoring (v1.3)

```
A_r = 200 * max(0, 1 - avail_r / s)
B_r = 100 - R_r - A_r
R = sum(R_r), B = sum(B_r)
```

- `R_r`: sum of weights of accepted dynamic flags in round r. Enabled objective weights sum to 100.
- `A_r`: maximum 200; no floor for `B_r`; with all flags and total outage `B_r = -200`.
- `avail_r`: successful legitimate requests / all legitimate requests in the active round.
- Winner: higher total; equal totals are a draw by default.
- Availability deductions never increase `R`.
