"""Run the real KMS DKEK CLI with an exclusive, removable synthetic PC/SC card."""

import hashlib
import os
import runpy
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace


class SmartcardException(Exception):
    pass


def tlv(tag, value):
    return bytes.fromhex(tag) + bytes([len(value)]) + value


class Connection:
    def connect(self, *, mode):
        if mode != 1:
            raise AssertionError("the import must hold an exclusive card connection")
        self.card = Path(os.environ["EMU_SCHSM_STATE"])
        self.serial = os.environ["TEST_TOKEN"]
        marker = os.environ.get("TEST_MINT_SWAP_AFTER_CREATE")
        if marker and Path(marker).is_file():
            self.serial = "TESTB"
            self.card = self.card.with_name(self.serial)
        self.selected = False
        if contact := os.environ.get("TEST_CARD_CONTACT"):
            with open(contact, "a") as log:
                log.write("pcsc\n")

    def disconnect(self):
        self.card = None

    def transmit(self, command):
        command = bytes(command)
        if command in (bytes.fromhex("00A4040C0BE82B0601040181C31F0201"),
                       bytes.fromhex("00A404000BE82B0601040181C31F020100")):
            self.selected = True
            return [], 0x90, 0
        assert self.selected, "select the applet on this connection first"
        if command.startswith(bytes.fromhex("00B12F02045402")):
            certificate = tlv("7f21", tlv("7f4e", tlv("5f20", self.serial.encode() + b"00001")))
            offset = int.from_bytes(command[7:9], "big")
            return list(certificate[offset:offset + command[-1]]), 0x62, 0x82
        if not command.startswith(bytes.fromhex("80520000")):
            raise AssertionError("unexpected SmartCard-HSM command")
        if command[4:] == b"\x00" and os.environ.get("TEST_STATUS_SWAP"):
            raise SmartcardException("card removed between identity and status")
        init = self.card / "card.init"
        meta = dict(line.split("=", 1) for line in init.read_text().splitlines())
        required, imported = int(meta["dkek_shares_required"]), int(meta.get("imported", "0"))
        active = self.card / "dkek.active"
        if command[4:] != b"\x00":
            assert command[4] == 32 and len(command) == 38 and required == 1 and imported == 0
            with open(os.environ["TEST_CALLS"], "a") as log:
                log.write("import\n")
            if os.environ.get("TEST_CARD_SWAP") or os.environ.get("TEST_IMPORT") == "before":
                # Removal never rebinds an existing connection to the newly inserted card.
                raise SmartcardException("previous card was removed from this connection")
            material = command[5:-1]
            (self.card / "dkek.accum").write_bytes(material)
            active.write_bytes(material)
            imported = 1
            meta.update(imported="1", imported_shares="dkek.pbe")
            init.write_text("".join(f"{key}={value}\n" for key, value in meta.items()))
            if os.environ.get("TEST_IMPORT") == "after":
                raise SmartcardException("response lost after import")
        kcv = bytes(8)
        if active.is_file() and os.environ.get("EMU_SCHSM_ZERO_KCV") != "1":
            kcv = hashlib.sha256(active.read_bytes()).digest()[:8]
        return [required, required - imported, *kcv], 0x90, 0


def smartcard_modules():
    return {
        "smartcard": ModuleType("smartcard"),
        "smartcard.Exceptions": SimpleNamespace(SmartcardException=SmartcardException),
        "smartcard.System": SimpleNamespace(readers=lambda: [SimpleNamespace(createConnection=Connection)]),
        "smartcard.scard": SimpleNamespace(SCARD_SHARE_EXCLUSIVE=1),
    }


if __name__ == "__main__":
    assert sys.argv[1] == "-Es" and Path(sys.argv[2]).name == "kms-dkek.py"
    sys.modules.update(smartcard_modules())
    sys.dont_write_bytecode = True
    sys.argv = sys.argv[2:]
    runpy.run_path(sys.argv[0], run_name="__main__")
