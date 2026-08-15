# Abusing iproute2's Netlink Response-Matching Logic to Obtain a Hidden Netlink Message Primitive

**[中文版](README-CN.md)**

## Abstract

A technique that modifies values such as `nlmsg_seq` in a Netlink message—values that will later be validated by downstream `iproute2`—so that the message is skipped during validation, thereby yielding a "hidden Netlink message" primitive.

## How It Works

`rtnl_dump_filter_l` in `libnetlink.c`, iproute2's built-in Netlink library, validates values such as `nlmsg_seq` and `nlmsg_pid`:

```c
if (nladdr.nl_pid != 0 ||
    h->nlmsg_pid != rth->local.nl_pid ||
    h->nlmsg_seq != rth->dump)
    goto skip_it; // jumps directly to NLMSG_NEXT
```

- In legitimate scenarios, this logic precisely pairs received responses with dump requests;
- But if a rootkit tampers with the validated values before `iproute2` processes them, that `nlmsghdr` is **skipped outright**.
    - The object carried by the message (for example, a socket connection in the case of `ss`) disappears from the output.
    - The entire process produces no errors and no logs (from the downstream application's perspective), and does not break message length or the overall structure.

Modifying `seq` is the least invasive option: each message only needs its own 4-byte `seq` changed. The termination message `NLMSG_DONE` and the error message `NLMSG_ERROR` are not applicable to this technique, since they are handled differently from ordinary data messages.

## Generality

- As of August 2026, all official iproute2 versions contain this "skip when `seq` doesn't match" logic. As a result, the following common tools are all affected:
    - `ss` (inet_diag-family dumps of TCP/UDP/UNIX/PACKET/NETLINK and other sockets)
    - `ip` (all dump-type subcommands such as `addr`, `link`, `route`, `neigh`, `rule`, `maddr`)
    - `tc` (`show` of `qdisc`, `class`, `filter`, `chain`)
    - `bridge` (`show` of `fdb`, `mdb`, `vlan`)
    - and any tool that reuses iproute2's `libnetlink` / `rtnl_dump_filter`
- No CO-RE and no BTF are required.
    - This is good news for Rust, since Aya (one of Rust's eBPF frameworks) still had not implemented full CO-RE as of its v0.2.1 release in August 2026.

## Comparison with VoidLink / nysm / Huorong sample `ss` Hiding Techniques

| Project | hook | Hiding method |
|---|---|---|
| VoidLink | `__sys_recvmsg` kprobe/kretprobe | "swallowing": lengthens the **previous** `nlmsg_len` to swallow the matching `SOCK_DIAG_BY_FAMILY` record |
| nysm | `recvmsg` syscall tracepoint (enter/exit, plus `socket`/`connect`/`bind` tracepoints to collect targets) | same as VoidLink; also rewrites the first record to a hardcoded value |
| Huorong sample | `sys_{enter,exit}_socket` (track `NETLINK_SOCK_DIAG` fds) + `sys_exit_recvmsg` tracepoints | "NOOP": rewrites the `nlmsg_type` of matched records (matched by socket inode) to `NLMSG_NOOP` so the record is skipped as padding |
| This work | `sys_enter_recvmsg`, `sys_exit_recvmsg` | modifies the **current record's** `nlmsg_seq` in the userspace netlink buffer so that `rtnl_dump_filter_l` takes the `skip_it` path |

Whether the NOOP rewrite hides a record depends on whether the specific parser actively ignores NOOP. In contrast, the `nlmsg_seq`/`nlmsg_pid` validation is enforced by `rtnl_dump_filter_l` uniformly for all iproute2 tools.

## Detection Recommendations

1. Check for the presence of the malicious tool itself by inspecting eBPF attach points using `bpftool`.
2. Cross-validate with unaffected tools, such as `netstat` and other tools that read directly from the kernel side, or any `SOCK_DIAG` dumper that does not validate `nlmsg_seq`.

## Summary

Due to eBPF's inherent limitations, handling `ss` in a pure eBPF rootkit is quite difficult. Among previously open-sourced projects of this kind, none except VoidLink and nysm implemented hiding of `ss` socket enumeration.

This article presents a clean, CO-RE-free primitive for `ss` hiding that is simpler and less error-prone than VoidLink / nysm's swallowing, and it likewise covers all `iproute2` tools.

## Disclaimer

- For security research purposes only. The hooks and rewriting steps described are for conceptual illustration; do not reproduce them on systems you are not authorized to access.
- The author assumes no responsibility for any direct or indirect consequences resulting from misuse of the technique described in this article.

---

VoidLink: https://www.elastic.co/security-labs/illuminating-voidlink
nysm: https://github.com/eeriedusk/nysm
Huorong sample: https://www.huorong.cn/document/tech/vir_report/2027
