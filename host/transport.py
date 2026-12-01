"""Short APDU framing for the fixture signer."""
import socket
import struct

CLA = 0xE0


class SpeculosTransport:
    """Speculos's raw APDU socket: 4-byte big-endian length, then the bytes."""

    def __init__(self, host, port, timeout):
        self.sock = socket.create_connection((host, port), timeout=timeout)

    def _recv(self, n):
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("Speculos closed the connection")
            data += chunk
        return data

    def exchange(self, apdu):
        self.sock.sendall(struct.pack(">I", len(apdu)) + apdu)
        (length,) = struct.unpack(">I", self._recv(4))
        if length > 255:
            raise ValueError("response exceeds the short APDU body limit")
        response = self._recv(length + 2)
        return response[:-2], int.from_bytes(response[-2:], "big")


class HidTransport:
    """A device over USB HID, through ledgercomm (pip install 'ledgercomm[hid]')."""

    def __init__(self):
        from ledgercomm import Transport

        self.transport = Transport(interface="hid", debug=False)

    def exchange(self, apdu):
        sw, data = self.transport.exchange_raw(apdu)
        return bytes(data), sw


class ApduError(RuntimeError):
    def __init__(self, ins, p1, p2, status):
        super().__init__(f"INS {ins:#04x} P1 {p1} P2 {p2:#04x} returned {status:#06x}")
        self.status = status


class App:
    def __init__(self, transport):
        self.transport = transport

    def send(self, ins, p1=0, p2=0, data=b""):
        apdu = bytes([CLA, ins, p1, p2, len(data)]) + data
        response, sw = self.transport.exchange(apdu)
        if sw != 0x9000:
            raise ApduError(ins, p1, p2, sw)
        return response
