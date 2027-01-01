from struct import pack_into


OPT = 0x98
SECTION = OPT + 240


def fixture(plus=True, flags=0x60000020, subsystem=10, entry=0x1004):
    data = bytearray(1024)
    data[:2] = b"MZ"
    pack_into("<I", data, 60, 128)
    data[128:132] = b"PE\0\0"
    size = 240 if plus else 224
    pack_into("<HH12xHH", data, 132, 0x8664 if plus else 0x14c, 1, size, 2)
    pack_into("<H", data, OPT, 0x20b if plus else 0x10b)
    pack_into("<I", data, OPT + 16, entry)
    if plus:
        pack_into("<Q", data, OPT + 24, 0x140000000)
    else:
        pack_into("<I", data, OPT + 28, 0x400000)
    pack_into("<II", data, OPT + 32, 4096, 512)
    pack_into("<II", data, OPT + 56, 8192, 512)
    pack_into("<H", data, OPT + 68, subsystem)
    pack_into("<I", data, OPT + size - 132, 16)
    pack_into("<8sIIII12xI", data, OPT + size, b".text", 128, 4096, 512, 512, flags)
    data[512:516] = b"test"
    return data


def with_sbat(payload):
    data = fixture()
    data.extend(bytes(512))
    pack_into("<H", data, 134, 2)
    pack_into("<I", data, OPT + 56, 12288)
    pack_into("<8sIIII12xI", data, SECTION + 40, b".sbat", len(payload), 8192, 512, 1024, 0x40000040)
    data[1024:1024 + len(payload)] = payload
    return data
