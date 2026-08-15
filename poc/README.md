# PoC: `nlmsg_seq` flip — hide a connection from `ss`

Demonstrates the primitive from the top-level README: an eBPF hook on `raw_tracepoint/sys_exit` flips `nlmsg_seq` of matching `SOCK_DIAG_BY_FAMILY` records inside `recvmsg()` buffers, so iproute2's `rtnl_dump_filter_l` skips them.

## Prerequisites

- root
- kernel >= 5.2
- `ss` from iproute2
- clang + libbpf
- x86_64 only

## Build & run

```sh
make
sudo ./poc        # run from this directory; poc.bpf.o is loaded from cwd
```

One `./poc` runs the whole show, Enter-driven:

1. establishes its own ESTABLISHED loopback connection, shows it via `ss`;
2. ENTER -> attaches the hook -> `ss -tnp` and even `ss -tlnp` come out empty (matching on either port hides the listener too);
3. ENTER -> detaches, all eBPF resources released -> the connection is back!

To watch live, it is recommanded to split a tmux pane and run on the right:

```sh
watch -n1 'ss -tn | grep :<PORT>'
```

## Expected warnings

`bpf_probe_write_user` taints the kernel on load (`note: poc ... is making dubious syscall` / taint flag in dmesg). This is inherent to writing userspace memory from a tracing program and is expected behavior for this PoC.

## Cleanup semantics

No signal handlers, no state files: sockets and the bpf_link are bound to the process lifetime. Normal exit, Ctrl-C, kill -9, or SIGHUP all leave zero residue.
