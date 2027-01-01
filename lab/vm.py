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


KALI_KEY = Path("/usr/share/keyrings/kali-archive-keyring.gpg")


def install(options, packages):
    apt = ["sudo", "apt-get", "-o", "Acquire::Retries=3", *options]
    sp.run([*apt, "-o", "APT::Update::Error-Mode=any", "update"], check=True)
    sp.run([*apt, "--no-remove", "install", *packages], check=True)


def setup_packages(kali_only, with_guestfish=False):
    packages = PACKAGES + (["guestfish"] if with_guestfish else [])
    if not kali_only:
        install([], packages)
        return
    if not KALI_KEY.is_file():
        raise SystemExit(f"Missing {KALI_KEY}. Check kali-archive-keyring.")
    with tempfile.TemporaryDirectory(prefix="bw-apt-", dir="/tmp") as tmp:
        source = Path(tmp) / "kali.list"
        source.write_text(
            f"deb [arch=amd64 signed-by={KALI_KEY}] "
            "https://kali.download/kali kali-rolling main contrib non-free non-free-firmware\n",
            encoding="ascii",
        )
        source.chmod(0o644)
        source.parent.chmod(0o711)
        install([
            "-o", f"Dir::Etc::sourcelist={source}",
            "-o", "Dir::Etc::sourceparts=-",
            "-o", "APT::Get::List-Cleanup=false",
            "-o", "Acquire::IndexTargets::deb::Contents-deb::DefaultEnabled=false",
        ], packages)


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
    parser = argparse.ArgumentParser(description="BootWarden Phase 2: local QEMU lab for a Kali x86-64 desktop.")
    sub = parser.add_subparsers(dest="action", required=True)
    setup = sub.add_parser("setup")
    setup.add_argument("--kali-only", action="store_true",
                       help="use only Kali Rolling for this transaction")
    setup.add_argument("--with-guestfish", action="store_true")
    comparison = sub.add_parser("compare")
    comparison.add_argument("--inspect", action="store_true",
                            help="compare PE sections and save an offline HTML report")
    mode = comparison.add_mutually_exclusive_group()
    mode.add_argument("--exercise", action="store_true",
                      help="verify change detection on a disposable directory copy")
    mode.add_argument("--validate", action="store_true",
                      help="measure misses and false alarms on copies of the restored EFI files")
    for name in ("check", "init", "snapshot", "restore"):
        sub.add_parser(name)
    run = sub.add_parser("run")
    run.add_argument("--iso", type=Path)
    run.add_argument("--network", action="store_true", help="enable user-mode NAT")
    run.add_argument("--restored", action="store_true")
    args = parser.parse_args()
    if args.action == "compare" and args.inspect and args.exercise:
        parser.error("Use --inspect separately from --exercise")
    if sys.platform != "linux" or platform.machine() != "x86_64" or os.geteuid() == 0:
        raise SystemExit("Run as a regular Linux x86-64 desktop user.")
    if args.action == "setup":
        setup_packages(args.kali_only, args.with_guestfish)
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
        if args.action == "compare":
            from compare import run_comparison
            raise SystemExit(run_comparison(base, clone, args.exercise, args.validate, args.inspect))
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
