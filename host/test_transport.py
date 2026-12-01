import struct
import unittest
from unittest.mock import Mock

from transport import SpeculosTransport


class ShortResponse(unittest.TestCase):
    def test_rejects_oversized_length_before_reading_body(self):
        transport = SpeculosTransport.__new__(SpeculosTransport)
        transport.sock = Mock()
        transport.sock.recv.return_value = struct.pack(">I", 256)
        with self.assertRaisesRegex(ValueError, "short APDU body limit"):
            transport.exchange(b"")
        transport.sock.recv.assert_called_once_with(4)

    def test_accepts_full_size_response(self):
        transport = SpeculosTransport.__new__(SpeculosTransport)
        transport.sock = Mock()
        body = bytes(range(255))
        transport.sock.recv.side_effect = [struct.pack(">I", len(body)), body, b"\x90\x00"]
        self.assertEqual(transport.exchange(b""), (body, 0x9000))
