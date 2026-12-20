#!/usr/bin/python3 -I
"""One bounded compilation per isolated socket-activated worker."""
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

MAX_SOURCE = 256 * 1024
MAX_ELF = 2 * 1024 * 1024
MAX_ATTESTATION = 128 * 1024
ROOT = Path(__file__).resolve().parent


def read_frame(stream, limit):
    size, = struct.unpack("!I", stream.read(4))
    if not 0 < size <= limit:
        raise ValueError("invalid frame length")
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("truncated frame")
    return data


def write_frame(stream, data, limit):
    if not 0 < len(data) <= limit:
        raise ValueError("invalid frame length")
    stream.write(struct.pack("!I", len(data)))
    stream.write(data)
    stream.flush()


def worker():
    source = read_frame(sys.stdin.buffer, MAX_SOURCE)
    with tempfile.TemporaryDirectory(dir="/tmp") as job:
        cwd = Path(job)
        (cwd / "source.lean").write_bytes(source)
        # Only the socket worker may invoke the compiler. The child receives
        # neither the client connection nor the parent environment.
        subprocess.run(
            [ROOT / "pipe-lean-sbpf", "compile", cwd / "source.lean", "--out",
             cwd / "out.so", "--attestation", cwd / "att.json"],
            env={"HOME": job, "TMPDIR": job, "PATH": "/usr/bin:/bin",
                 "LEAN_NUM_THREADS": "1", "PIPE_LEAN_BIN": str(ROOT / "bin/lean"),
                 "LEAN_PATH": str(ROOT / "modules")},
            cwd=job, timeout=40, check=True, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
        )
        for name, limit in [("att.json", MAX_ATTESTATION), ("out.so", MAX_ELF)]:
            with os.fdopen(os.open(cwd / name, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
                write_frame(sys.stdout.buffer, f.read(limit + 1), limit)


def client(args):
    command, src, out_flag, out, att_flag, att = args
    if (command, out_flag, att_flag) != ("compile", "--out", "--attestation"):
        raise ValueError("unsupported invocation")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(48)
        sock.connect("/run/pipe-lean/compile.sock")
        with sock.makefile("rwb") as stream:
            write_frame(stream, Path(src).read_bytes(), MAX_SOURCE)
            metadata = read_frame(stream, MAX_ATTESTATION)
            elf = read_frame(stream, MAX_ELF)
    for name, data in [(out, elf), (att, metadata)]:
        with open(name, "xb") as f:
            f.write(data)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["worker"]:
            worker()
        else:
            client(sys.argv[1:])
    except (ValueError, OSError, struct.error, subprocess.SubprocessError):
        sys.exit("Lean compilation failed or worker unavailable")
