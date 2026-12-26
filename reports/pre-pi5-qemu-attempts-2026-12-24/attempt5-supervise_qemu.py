#!/usr/bin/env python3
import datetime as dt
import json
import os
import queue
import resource
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

work = Path(__file__).resolve().parent
qemu = "qemu-system-aarch64"
image = work / "raspios-watchdogfix.raw"
kernel = Path("/tmp/parity-qemu-20261223/boot/kernel8.img")
dtb = Path("/tmp/parity-qemu-20261223/boot/bcm2710-rpi-3-b.dtb")
qmp_path = work / "qmp.sock"
serial0 = work / "serial0.log"
serial1 = work / "serial1.log"
hostlog = work / "qemu-host.log"
qmp_log = work / "qmp-events.jsonl"
samples_path = work / "qemu-proc-samples.jsonl"
summary_path = work / "qemu-monitor-summary.json"
watchdog_seconds = 14400
sample_period = 5

append = (
    "root=PARTUUID=2cbb566d-02 rootfstype=ext4 rootwait rw fsck.repair=yes "
    "console=ttyAMA1,115200 earlycon=pl011,0x3f201000 loglevel=7 "
    "systemd.log_target=console systemd.show_status=1 "
    "systemd.watchdog_device=/dev/watchdog666"
)
cmd = [
    qemu, "-accel", "tcg,thread=multi", "-machine", "raspi3b", "-cpu", "cortex-a53",
    "-smp", "4", "-m", "1024M", "-kernel", str(kernel), "-dtb", str(dtb),
    "-drive", f"file={image},format=raw,if=sd,index=0", "-append", append,
    "-serial", f"file:{serial0}", "-serial", f"file:{serial1}", "-display", "none",
    "-monitor", "none", "-nic", "none", "-no-reboot", "-no-shutdown", "-qmp",
    f"unix:{qmp_path},server=on,wait=off",
]


def utcnow():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")


def proc_sample(pid):
    base = Path(f"/proc/{pid}")
    try:
        statline = (base / "stat").read_text().split()
        stat = (base / "status").read_text()
        io = (base / "io").read_text()
        stat_kv = dict(line.split(":", 1) for line in stat.splitlines() if ":" in line)
        io_kv = dict(line.split(":", 1) for line in io.splitlines() if ":" in line)
        status = next((v.strip() for k, v in stat_kv.items() if k == "State"), None)
        host_mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith(("MemTotal:", "MemAvailable:")):
                k, v = line.split(":", 1)
                host_mem[k] = v.strip()
        return {
            "timestamp_utc": utcnow(), "pid": pid, "state": status,
            "vmrss": stat_kv.get("VmRSS", "0 kB").strip(),
            "cpu_user_ticks": statline[13], "cpu_system_ticks": statline[14],
            "read_bytes": io_kv.get("read_bytes", "0").strip(),
            "write_bytes": io_kv.get("write_bytes", "0").strip(),
            "rchar": io_kv.get("rchar", "0").strip(),
            "wchar": io_kv.get("wchar", "0").strip(),
            "host_memory_kib": host_mem,
            "host_loadavg": Path("/proc/loadavg").read_text().split()[:3],
        }
    except (FileNotFoundError, ProcessLookupError):
        return None


def main():
    for path in (qmp_path, serial0, serial1, hostlog, qmp_log, samples_path, summary_path):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
    write_json(work / "qemu-command.json", {
        "command": cmd,
        "watchdog_seconds": watchdog_seconds,
        "sample_period_seconds": sample_period,
        "trial": "fresh sparse raw clone of pinned pristine image; corrected harness creates no Tier 1 work directory; systemd watchdog override; RR-001 unchanged",
        "environment": {
            "host_system": os.uname().sysname, "host_release": os.uname().release,
            "host_machine": os.uname().machine, "host_cpu_count": os.cpu_count(),
            "qemu_version": subprocess.check_output([qemu, "--version"], text=True).splitlines()[0],
            "network": "disabled (-nic none)", "guest_ram_mib": 1024, "guest_vcpus": 4,
            "machine": "raspi3b", "accelerator": "TCG multithread",
            "disk_image_format": "raw sparse full clone",
            "source_image": "/tmp/parity-qemu-20261223/raspios-lite-arm64-2026-12-22.img",
            "source_image_sha256": "eeb76a2bec3d755afe14cca833dded457e31dbdc5048bfbef50d8d855d7c5d86",
            "source_commit": "10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195",
            "capsule_sha256": "70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f",
            "guest_systemd_watchdog_device": "/dev/watchdog666 (kernel command-line override)",
        },
    })
    started_utc = utcnow()
    started = time.monotonic()
    qemu_log = open(hostlog, "w", buffering=1)
    proc = subprocess.Popen(cmd, stdout=qemu_log, stderr=subprocess.STDOUT)
    print(f"QEMU started pid={proc.pid} at {utcnow()}", flush=True)
    deadline = started + watchdog_seconds
    qmp_sock = None
    while time.monotonic() < min(deadline, started + 45) and proc.poll() is None:
        try:
            qmp_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp_sock.connect(str(qmp_path))
            break
        except (FileNotFoundError, ConnectionRefusedError):
            if qmp_sock:
                qmp_sock.close()
            qmp_sock = None
            time.sleep(0.1)
    events = []
    incoming = queue.Queue()
    qmp_file = None
    if qmp_sock:
        qmp_sock.settimeout(5)
        qmp_file = qmp_sock.makefile("r", encoding="utf-8", newline="\n")
        greeting = json.loads(qmp_file.readline())
        with open(qmp_log, "a", buffering=1) as f:
            f.write(json.dumps({"timestamp_utc": utcnow(), "message": greeting}) + "\n")
        qmp_sock.sendall(b'{"execute":"qmp_capabilities","id":"capabilities"}\r\n')
        while True:
            msg = json.loads(qmp_file.readline())
            with open(qmp_log, "a", buffering=1) as f:
                f.write(json.dumps({"timestamp_utc": utcnow(), "message": msg}) + "\n")
            if msg.get("id") == "capabilities":
                break
        qmp_sock.settimeout(None)

        def reader():
            try:
                for raw in qmp_file:
                    try:
                        incoming.put(json.loads(raw))
                    except json.JSONDecodeError:
                        incoming.put({"unparsed": raw.rstrip("\n")})
            except Exception as exc:
                incoming.put({"reader_error": repr(exc)})

        threading.Thread(target=reader, daemon=True).start()
    else:
        print("QMP connection was not established", flush=True)

    timed_out = False
    shutdown_seen = False
    quit_sent = False
    next_sample = time.monotonic()
    next_progress = time.monotonic()
    max_rss_bytes = 0
    sample_count = 0
    with open(samples_path, "w", buffering=1) as samples:
        while proc.poll() is None:
            now = time.monotonic()
            if now >= deadline:
                timed_out = True
                print("QEMU host watchdog reached; sending SIGTERM", flush=True)
                proc.terminate()
                break
            while True:
                try:
                    message = incoming.get_nowait()
                except queue.Empty:
                    break
                stamped = {"timestamp_utc": utcnow(), "message": message}
                with open(qmp_log, "a", buffering=1) as f:
                    f.write(json.dumps(stamped) + "\n")
                if message.get("event"):
                    events.append(stamped)
                    print(f"QMP event={message.get('event')} data={message.get('data')} at {stamped['timestamp_utc']}", flush=True)
                    if message.get("event") == "SHUTDOWN" and not shutdown_seen:
                        shutdown_seen = True
                        time.sleep(5)
                        if qmp_sock:
                            try:
                                qmp_sock.sendall(b'{"execute":"quit","id":"quit-after-guest-shutdown"}\r\n')
                                quit_sent = True
                            except OSError:
                                pass
                if message.get("reader_error"):
                    print(f"QMP reader: {message['reader_error']}", flush=True)
            if now >= next_sample:
                sample = proc_sample(proc.pid)
                if sample:
                    samples.write(json.dumps(sample) + "\n")
                    sample_count += 1
                    try:
                        rss_kib = int(sample["vmrss"].split()[0])
                        max_rss_bytes = max(max_rss_bytes, rss_kib * 1024)
                    except (ValueError, IndexError):
                        pass
                next_sample = now + sample_period
            if now >= next_progress:
                print(f"QEMU running elapsed_s={int(now-started)} guest_resets={sum(e['message'].get('event') == 'RESET' for e in events)}", flush=True)
                next_progress = now + 30
            time.sleep(0.2)
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    elapsed = time.monotonic() - started
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    summary = {
        "format": "PROJECT-PARITY-QEMU-QMP-HOST-MONITOR-V1",
        "started_utc": started_utc,
        "ended_utc": utcnow(),
        "wall_seconds": elapsed,
        "watchdog_seconds": watchdog_seconds,
        "timed_out": timed_out,
        "return_code": proc.returncode,
        "signal_name": signal.Signals(-proc.returncode).name if proc.returncode is not None and proc.returncode < 0 else None,
        "pid": proc.pid,
        "sample_interval_seconds": sample_period,
        "sample_count": sample_count,
        "max_sampled_rss_bytes": max_rss_bytes,
        "child_user_cpu_seconds": usage.ru_utime,
        "child_system_cpu_seconds": usage.ru_stime,
        "child_maxrss_kib": usage.ru_maxrss,
        "qmp_events": events,
        "qmp_reset_count": sum(e["message"].get("event") == "RESET" for e in events),
        "guest_shutdown_seen": shutdown_seen,
        "qmp_quit_sent_after_shutdown": quit_sent,
        "serial_logs": [str(serial0), str(serial1)],
        "host_log": str(hostlog),
        "proc_samples": str(samples_path),
        "qmp_event_log": str(qmp_log),
        "qemu_command_record": str(work / "qemu-command.json"),
        "limitations": [
            "QEMU host-process RSS and /proc I/O counters are not guest-application resource measures.",
            "Sampled RSS can miss brief peaks.",
            "TCG QEMU is Pi 3B emulation on the recorded host, not physical Pi 5 evidence.",
        ],
    }
    write_json(summary_path, summary)
    if qmp_sock:
        try:
            qmp_sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        qmp_sock.close()
    qemu_log.close()
    print(f"QEMU finished rc={proc.returncode} wall_s={elapsed:.3f} reset_count={summary['qmp_reset_count']} shutdown={shutdown_seen} timeout={timed_out}", flush=True)
    print(f"summary={summary_path}", flush=True)
    return 0 if not timed_out else 124


if __name__ == "__main__":
    sys.exit(main())
