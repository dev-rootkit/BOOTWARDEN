import argparse
import os
import platform
import re
import shutil
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[1] / "firmware" / "BootWarden.c"
EDK2 = "6951dfe7d59d144a3a980bd7eda699db2d8554ac"
REPORT = re.compile(
    r"BW-PRE X64\nVendor: [ -~]{1,48}\nUEFI major: [1-9][0-9]*\nUEFI minor: [0-9]+\n"
    r"Firmware revision: [0-9]+\nConfiguration tables: [0-9]+\nBW-PRE END\n"
)


def build(work):
    sdk = work / "edk2"
    sp.run(["git", "clone", "--quiet", "--depth=1", "--sparse", "--filter=blob:none",
            "--branch", "edk2-stable202505", "https://github.com/tianocore/edk2.git",
            str(sdk)], check=True)
    if sp.check_output(["git", "rev-parse", "HEAD"], cwd=sdk, text=True).strip() != EDK2:
        raise ValueError("Unexpected EDK II revision")
    sp.run(["git", "sparse-checkout", "set", "MdePkg/Include"], cwd=sdk, check=True)
    headers = sdk / "MdePkg/Include"
    boot = work / "esp/EFI/BOOT"
    boot.mkdir(parents=True)
    sp.run(["clang", "--target=x86_64-pc-windows-msvc", "-std=c11", "-ffreestanding",
            "-fshort-wchar", "-mno-red-zone", "-fno-stack-protector", "-Wall", "-Werror",
            "-isystem", headers, "-isystem", headers / "X64", "-c", SOURCE,
            "-o", "BootWarden.obj"], cwd=work, check=True)
    sp.run(["lld-link", "/subsystem:efi_application", "/entry:UefiMain", "/nodefaultlib",
            "/out:esp/EFI/BOOT/BOOTX64.EFI", "BootWarden.obj"], cwd=work, check=True)


def console_text(data):
    text = data.decode("ascii", errors="replace").replace("\r", "")
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)


def run(work, ovmf):
    shutil.copyfile(ovmf / "OVMF_VARS_4M.fd", work / "vars.fd")
    log = work / "console.log"
    log.touch()
    cmd = ["qemu-system-x86_64", "-machine", "q35,accel=tcg", "-m", "256",
           "-display", "none", "-vga", "none", "-serial", "file:console.log",
           "-monitor", "none", "-nic", "none", "-no-reboot",
           "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={ovmf}/OVMF_CODE_4M.fd",
           "-drive", "if=pflash,unit=1,format=raw,file=vars.fd",
           "-drive", "if=virtio,format=raw,readonly=on,file=fat:esp"]
    with sp.Popen(cmd, cwd=work) as vm:
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = console_text(log.read_bytes())
                match = REPORT.search(text)
                if match:
                    return match.group().strip()
                if vm.poll() is not None:
                    break
                time.sleep(0.25)
            raise ValueError(f"No complete BW-PRE report. Console tail: {text[-1200:]!r}")
        finally:
            if vm.poll() is None:
                vm.terminate()
                try:
                    vm.wait(timeout=5)
                except sp.TimeoutExpired:
                    vm.kill()


def main():
    parser = argparse.ArgumentParser(description="Run the BootWarden UEFI diagnostic in QEMU")
    parser.add_argument("--keep-efi", action="store_true",
                        help="Save the tested image under lab/reports for static analysis")
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() != "x86_64" or os.geteuid() == 0:
        raise SystemExit("Run as a regular Linux x86-64 user.")
    tools = ("git", "clang", "lld-link", "qemu-system-x86_64")
    missing = [tool for tool in tools if not shutil.which(tool)]
    if missing:
        raise SystemExit("Missing tools: " + ", ".join(missing))
    for ovmf in (Path("/usr/share/OVMF"), Path("/usr/share/ovmf")):
        if all((ovmf / f"OVMF_{part}_4M.fd").is_file() for part in ("CODE", "VARS")):
            break
    else:
        raise SystemExit("Missing OVMF 4M firmware and variable template")
    with tempfile.TemporaryDirectory(prefix="bw-pre-") as tmp:
        work = Path(tmp)
        build(work)
        print(run(work, ovmf))
        if args.keep_efi:
            reports = Path(__file__).resolve().parent / "reports"
            reports.mkdir(exist_ok=True)
            output = Path(tempfile.mkdtemp(prefix="uefi-", dir=reports)) / "BootWarden.efi"
            image = (work / "esp/EFI/BOOT/BOOTX64.EFI").read_bytes()
            with output.open("xb") as dest:
                dest.write(image)
            print(f"EFI image: {output}")
        print("PASS: UEFI environment report verified")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, sp.CalledProcessError) as error:
        raise SystemExit(str(error)) from error
