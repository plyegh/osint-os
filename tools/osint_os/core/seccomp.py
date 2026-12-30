"""System calls that a program in our bubblewrap sandbox never needs, as a filter for ``bwrap --seccomp``.

The sandbox already has no capabilities and no further user namespaces. This takes away the parts of the
kernel that a hijacked program would attack next: tracing, keyrings, BPF, io_uring, mounts, and sockets other
than the usual ones. A list of what is refused, not of what is allowed: the tools are many and change.
Refused calls fail with an error; a call in another architecture's numbering ends the program.
"""
from __future__ import annotations

import errno
import platform
import socket
import struct

# audit architecture, number of socket(2), and the refused calls (names: <asm/unistd.h>)
_COMMON = (425, 426, 427,                       # io_uring_setup, _enter, _register
           # open_tree, move_mount, fsopen, fsconfig, fsmount, fspick, mount_setattr
           428, 429, 430, 431, 432, 433, 442,
           438)                                 # pidfd_getfd
CALLS: dict[str, tuple[int, int, dict[str, int]]] = {
    "x86_64": (0xC000003E, 41, {
        "ptrace": 101, "add_key": 248, "request_key": 249, "keyctl": 250, "perf_event_open": 298, "bpf": 321,
        "userfaultfd": 323, "mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161, "unshare": 272,
        "setns": 308, "process_vm_readv": 310, "process_vm_writev": 311, "kexec_load": 246,
        "kexec_file_load": 320, "init_module": 175, "finit_module": 313, "delete_module": 176, "kcmp": 312,
        "open_by_handle_at": 304, "syslog": 103, "acct": 163, "quotactl": 179, "modify_ldt": 154}),
    "aarch64": (0xC00000B7, 198, {
        "ptrace": 117, "add_key": 217, "request_key": 218, "keyctl": 219, "perf_event_open": 241, "bpf": 280,
        "userfaultfd": 282, "mount": 40, "umount2": 39, "pivot_root": 41, "chroot": 51, "unshare": 97,
        "setns": 268, "process_vm_readv": 270, "process_vm_writev": 271, "kexec_load": 104,
        "kexec_file_load": 294, "init_module": 105, "finit_module": 273, "delete_module": 106, "kcmp": 272,
        "open_by_handle_at": 265, "syslog": 116, "acct": 89, "quotactl": 60}),
}
_LD, _JEQ, _JGE, _RET = 0x20, 0x15, 0x35, 0x06      # LD|W|ABS, JMP|JEQ|K, JMP|JGE|K, RET|K
_KILL, _ALLOW, _ERRNO = 0x80000000, 0x7FFF0000, 0x00050000


def program(network: bool, machine: str | None = None) -> bytes:
    """The filter as an array of ``struct sock_filter``; empty for a processor that we do not know."""
    known = CALLS.get(machine or platform.machine())
    if known is None:
        return b""
    arch, socket_call, calls = known
    families = [socket.AF_UNIX, socket.AF_INET, socket.AF_INET6]
    if network:
        families.append(16)                             # AF_NETLINK: tools in Go list the interfaces
    out = [(_LD, 0, 0, 4), (_JEQ, 1, 0, arch), (_RET, 0, 0, _KILL), (_LD, 0, 0, 0)]
    refuse = (_RET, 0, 0, _ERRNO | errno.EPERM)
    if arch == CALLS["x86_64"][0]:
        out += [(_JGE, 0, 1, 0x40000000), refuse]       # the x32 numbering of the same calls
    for number in (*calls.values(), *_COMMON):
        out += [(_JEQ, 0, 1, number), refuse]
    out += [(_JEQ, 1, 0, socket_call), (_RET, 0, 0, _ALLOW), (_LD, 0, 0, 16)]       # the first argument
    for family in families:
        out += [(_JEQ, 0, 1, int(family)), (_RET, 0, 0, _ALLOW)]
    out.append((_RET, 0, 0, _ERRNO | errno.EAFNOSUPPORT))
    return b"".join(struct.pack("=HBBI", *x) for x in out)
