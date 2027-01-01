import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from binaries import DEBUG, RELEASE


def identity(root, name):
    key = root / f"{name}.key"
    cert = root / f"{name}.pem"
    subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048",
                    "-sha256", "-nodes", "-days", "1", "-subj", f"/CN=BW Lab {name}",
                    "-keyout", key, "-out", cert], stderr=subprocess.DEVNULL, check=True)
    return key, cert


def check(cli, image, cert, expected, code):
    args = [cli, "inspect", image]
    if cert:
        args.extend(["--cert", cert])
    result = subprocess.run(args, capture_output=True, timeout=40)
    report = json.loads(result.stdout)
    if result.returncode != code or report["coverage"] != "complete":
        raise ValueError(f"{expected}: unexpected exit {result.returncode}, {report}")
    record, = report["files"]
    info = record["image"]
    digest = hashlib.sha256(cert.read_bytes()).hexdigest() if cert else None
    if (record["verification"] != expected or report["certificate_sha256"] != digest
            or info["machine"] != "x86_64" or info["subsystem"] != "efi_application"
            or record["sha256"] != hashlib.sha256(image.read_bytes()).hexdigest()):
        raise ValueError(f"{expected}: unexpected evidence {record}")
    print(image.name, expected)


def main():
    parser = argparse.ArgumentParser(description="Check disposable signatures on the lab diagnostic")
    parser.add_argument("image", type=Path)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    cli = DEBUG if args.debug else RELEASE
    if args.image.name != "BootWarden.efi" or args.image.is_symlink() or not args.image.is_file():
        raise ValueError("Provide the original BootWarden.efi from lab/uefi.py --keep-efi")
    original = args.image.read_bytes()
    with tempfile.TemporaryDirectory(prefix="bw-sign-") as tmp:
        root = Path(tmp)
        image = root / "unsigned.efi"
        image.write_bytes(original)
        check(cli, image, None, "NOT_REQUESTED", 0)
        key, cert = identity(root, "first")
        _, other = identity(root, "second")
        check(cli, image, cert, "NO_PKCS7", 1)
        signed = root / "signed.efi"
        subprocess.run(["sbsign", "--key", key, "--cert", cert, "--output", signed, image],
                       check=True)
        check(cli, signed, None, "NOT_REQUESTED", 0)
        check(cli, signed, cert, "VERIFIED", 0)
        check(cli, signed, other, "NOT_VERIFIED", 1)
    if args.image.read_bytes() != original:
        raise ValueError("Diagnostic changed")
    print("PASS: unsigned, matching and unrelated certificate cases verified")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from error
