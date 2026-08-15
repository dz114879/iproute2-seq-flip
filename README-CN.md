# 利用 iproute2 的 Netlink 响应匹配逻辑获取隐藏 Netlink 消息原语

**[English](README.md)**

## 摘要

一种修改某条 Netlink 消息中 `nlmsg_seq` 等将被下游 `iproute2` 校验的值, 使该消息在校验时被跳过，从而获取 '隐藏 Netlink 消息' 原语的手法。

## 原理

`iproute2` 自带的 netlink 内部库 `libnetlink.c` 中的 `rtnl_dump_filter_l` 校验 `nlmsg_seq`, `nlmsg_pid`等值：

```c
if (nladdr.nl_pid != 0 ||
    h->nlmsg_pid != rth->local.nl_pid ||
    h->nlmsg_seq != rth->dump)
    goto skip_it; // 直接跳到 NLMSG_NEXT
```

- 在合法场景下，这部分逻辑用于把收到的响应和 dump 请求精确配对；
- 但 rootkit 在 `iproute2` 处理前篡改被校验的值，则该条 `nlmsghdr` 被**直接略过**。
    - 消息承载的对象（例如，对 `ss` 就是一个 socket 连接）在输出中消失。
    - 整个过程（对下游应用来说）无报错、无日志、不破坏消息长度、不破坏整体结构。

其中改 `seq` 时为最小侵入：每条只需改自己的 4 字节 `seq`；终止消息 `NLMSG_DONE` 和 错误消息 `NLMSG_ERROR` 不适用此手法，它们被处理的方式和普通数据消息不同。

## 通用性

- 截至2026/8，所有官方的 iproute2 版本全都有这段'`seq`对不上就跳过'的逻辑。所以，以下常见工具全部受影响:
    - `ss`（TCP/UDP/UNIX/PACKET/NETLINK 等 socket 的 inet_diag 系列 dump）
    - `ip`（`addr`、`link`、`route`、`neigh`、`rule`、`maddr` 等所有 dump 型子命令）
    - `tc`（`qdisc`、`class`、`filter`、`chain` 的 `show`）
    - `bridge`（`fdb`、`mdb`、`vlan` 的 `show`）
    - 以及任何复用 iproute2 `libnetlink` / `rtnl_dump_filter` 的工具
- 不需要 CO-RE, 不需要 BTF.
    - 对 Rust 来说是个好消息，因为 Aya（rust 的 eBPF 框架之一）直到2026年8月的 v0.2.1 仍未实现完整 CO-RE.

## 与 VoidLink / nysm / 火绒样本 隐藏 `ss` 手法的对比

| 项目 | hook | 隐藏方式 |
|---|---|---|
| VoidLink | `__sys_recvmsg` kprobe/kretprobe | 'swallowing': 把**上一条** `nlmsg_len` 拉长，吞掉匹配的 `SOCK_DIAG_BY_FAMILY` 记录 |
| nysm | `recvmsg` syscall tracepoint（enter/exit，另用 `socket`/`connect`/`bind` tracepoint 收集目标） | 同 VoidLink；还将首条改写为硬编码值 |
| 火绒样本 | `sys_{enter,exit}_socket`（跟踪 `NETLINK_SOCK_DIAG` fd）+ `sys_exit_recvmsg` tracepoint | 'NOOP': 把命中记录（按 socket inode 匹配）的 `nlmsg_type` 改写为 `NLMSG_NOOP`，使记录被当作填充跳过 |
| 本文 | `sys_enter_recvmsg`, `sys_exit_recvmsg` | 改用户态 netlink buffer 里**本记录**的 `nlmsg_seq`，让 `rtnl_dump_filter_l` 走 `skip_it` |

NOOP 改写能否让记录消失，取决于具体解析器是否主动忽略 NOOP。而 `nlmsg_seq`/`nlmsg_pid` 校验由 `rtnl_dump_filter_l` 对所有 iproute2 工具统一执行。

## 检测建议

1. 从 eBPF 附着点排查恶意工具本身是否存在，使用 `bpftool`。
2. 用不受影响的工具交叉验证，如 `netstat` 等直接从内核侧读的工具，或者任何不做 `nlmsg_seq` 校验的 `SOCK_DIAG` dumper.

## 总结

由于 eBPF 本身限制，纯 eBPF rootkit 处理 `ss` 是比较难办的。此前源代码公开的此类项目中，除 VoidLink 和 nysm 外全部未实现 `ss` socket 枚举隐藏。

本文给出 `ss` 隐藏的一个干净且无需 CO-RE 的原语，比 VoidLink / nysm 的 swallowing 更简单、更不易出错，同样覆盖所有 `iproute2` 工具。

## 免责声明

- 仅面向安全研究目的，描述的 hook 与改写步骤仅为原理说明，请勿在未获授权的系统上复现。
- 作者不对本文介绍的手法被滥用而造成的任何直接/间接后果承担责任。

---

VoidLink: https://www.elastic.co/security-labs/illuminating-voidlink
nysm: https://github.com/eeriedusk/nysm
火绒样本分析: https://www.huorong.cn/document/tech/vir_report/2027

