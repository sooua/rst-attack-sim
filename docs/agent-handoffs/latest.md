# 交接

## 产品任务

检测工程师把实验攻击链以 UDP syslog 打进自己的 SIEM，用 stderr 的分源行数核对 `eventcount`，并用日志里的时间间隔还原链条。完成标准：行数等于实际发出的事件，心跳在日志里相隔 60 秒，未写 `--host` 时一个包都不发。

## 已完成

- 真实发送必须带 `--host`。缺省不再打到 `127.0.0.1:514`。`--dry-run` 仍可省略地址。
- 日志时间戳 = 运行开始的墙钟 + 场景偏移。`--speed` 只缩短等待，不压缩日志间隔。
- 真实发送每 30 个场景秒在 stderr 打一行已发送行数。dry-run 不打这行，避免淹没预览。
- 改动位置：`attack_sim.py`、`test_attack_sim.py`、`README.md`、`CHANGELOG.md`。

## 不要重做

- 不要恢复“省略 `--host` 就发给本机”的默认行为。
- 不要把心跳改回后台线程，不要把阶段说明写回 stdout。
- 不要改各阶段事件条数（1=472 … 整链=1098）或 DSM 正文。日子保持零填充英文月份。
- 不要在没有可解析的实验环境时加 Splunk / Elastic / Prometheus 输出。

## 验证

```bash
python -m unittest -v
python attack_sim.py --dry-run > /tmp/events 2> /tmp/summary
test "$(wc -l < /tmp/events)" = 1098
```

UDP 只打到测试进程自己绑定的套接字。外部 SIEM 未参与。

## 后续

- 日志时间用设备时间还是接收时间触发 QRadar 规则，需要在真实 7.6 CE 上看一次 `--speed 8` 的阶段 1 是否仍出 offense。代码侧间隔已按场景时钟写好。
- 其他 SIEM 的格式包仍缺可验收的采集器。
