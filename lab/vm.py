#!/usr/bin/env python3
"""BootWarden Phase 2: local QEMU lab for a Kali x86-64 desktop."""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess as sp
import sys
import tempfile
import time
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parent / "state"
PACKAGES = "qemu-system-x86 qemu-system-gui qemu-utils ovmf swtpm".split()


def check():
    problems = []
    for tool in ("qemu-system-x86_64", "qemu-img", "swtpm"):
        if not shutil.which(tool):
            problems.append(f"Missing {tool}. Run setup.")
    try:
        with open("/dev/kvm", "r+b", buffering=0):
            pass
    except OSError as exc:
        problems.append(f"KVM: {exc}. Check session permissions with id.")
    for folder in ("/usr/share/OVMF", "/usr/share/ovmf"):
        code = Path(folder) / "OVMF_CODE_4M.fd"
        nvram = Path(folder) / "OVMF_VARS_4M.fd"
        if code.is_file() and nvram.is_file():
            break
    else:
        problems.append("Missing matching OVMF 4M code and variable template.")
    if problems:
        raise SystemExit("\n".join(problems))
    print("KVM device accessible. QEMU, OVMF and swtpm found.")
    print("Guest: 2 vCPUs, 4096 MiB RAM, 32 GiB sparse disk.")
    return code, nvram


def validate(vm):
    for name in ("disk.qcow2", "code.fd", "vars.fd", "tpm"):
        path = vm / name
        if not (path.is_dir() if name == "tpm" else path.is_file()):
            raise SystemExit(f"Incomplete VM: {path}")


def create(destination, source=None):
    if destination.exists():
        raise SystemExit(f"Already exists: {destination}. Refusing to overwrite.")
    with tempfile.TemporaryDirectory(dir=ROOT) as temp:
        stage = Path(temp) / "guest"
        if source is None:
            code, nvram = check()
            stage.mkdir()
            (stage / "tpm").mkdir()
            shutil.copyfile(code, stage / "code.fd")
            shutil.copyfile(nvram, stage / "vars.fd")
            sp.run(["qemu-img", "create", "-f", "qcow2",
                    str(stage / "disk.qcow2"), "32G"], check=True)
        else:
            validate(source)
            shutil.copytree(source, stage)
        validate(stage)
        stage.rename(destination)
    print(f"Created {destination}")


@contextmanager
def tpm(vm):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bw-") as tmp:
        sock = Path(tmp) / "ctrl"
        cmd = ["swtpm", "socket", "--tpm2", "--tpmstate", "dir=tpm",
               "--ctrl", f"type=unixio,path={sock}"]
        with sp.Popen(cmd, cwd=vm) as proc:
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise SystemExit("swtpm exited during startup")
                    if sock.is_socket():
                        break
                    time.sleep(0.05)
                else:
                    raise SystemExit("swtpm startup timed out")
                yield sock
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except sp.TimeoutExpired:
                        proc.kill()


def boot(vm, iso, network, lock):
    validate(vm)
    cmd = ["qemu-system-x86_64", "-machine", "q35,accel=kvm",
           "-cpu", "host", "-smp", "2", "-m", "4096", "-display", "gtk",
           "-drive", "if=pflash,format=raw,unit=0,readonly=on,file=code.fd",
           "-drive", "if=pflash,format=raw,unit=1,file=vars.fd",
           "-drive", "if=virtio,format=qcow2,file=disk.qcow2",
           "-nic", "user,model=virtio-net-pci" if network else "none"]
    if iso:
        image = iso.resolve(strict=True)
        if not image.is_file() or image.suffix.lower() != ".iso":
            raise SystemExit("Provide a regular Debian .iso file")
        cmd += ["-drive", "media=cdrom,format=raw,readonly=on,file=" +
                str(image).replace(",", ",,"), "-boot", "once=d"]
    with tpm(vm) as sock:
        cmd += ["-chardev", f"socket,id=ctrl,path={sock}",
                "-tpmdev", "emulator,id=vtpm,chardev=ctrl",
                "-device", "tpm-tis,tpmdev=vtpm"]
        sp.run(cmd, check=True, cwd=vm, pass_fds=(lock.fileno(),))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("setup", "check", "init", "snapshot", "restore"):
        sub.add_parser(name)
    run = sub.add_parser("run")
    run.add_argument("--iso", type=Path)
    run.add_argument("--network", action="store_true", help="enable user-mode NAT")
    run.add_argument("--restored", action="store_true")
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() != "x86_64" or os.geteuid() == 0:
        raise SystemExit("Run as a regular Linux x86-64 desktop user.")
    if args.action == "setup":
        sp.run(["sudo", "apt-get", "update"], check=True)
        sp.run(["sudo", "apt-get", "install", *PACKAGES], check=True)
    if args.action in ("setup", "check"):
        check()
        return

    import fcntl
    os.umask(0o077)
    ROOT.mkdir(exist_ok=True)
    live, base, clone = (ROOT / n for n in ("live", "baseline", "restored"))
    with (ROOT / ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Lab busy. Shut down the guest before copying state.")
        if args.action == "init":
            create(live)
        elif args.action == "snapshot":
            create(base, live)
        elif args.action == "restore":
            create(clone, base)
        else:
            check()
            boot(clone if args.restored else live, args.iso, args.network, lock)


if __name__ == "__main__":
    try:
        main()
    except (OSError, sp.CalledProcessError) as error:
        raise SystemExit(str(error)) from error
