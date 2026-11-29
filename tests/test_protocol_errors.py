"""Offline regression tests for transport error handling."""

from __future__ import annotations

import unittest

from rovnaki.protocol import ms_nmf, ms_nns


class NMFErrorTests(unittest.TestCase):
    def test_unexpected_record_is_connection_error_not_typeerror(self) -> None:
        conn = object.__new__(ms_nmf.NMFConnection)
        with self.assertRaises(ConnectionError):
            conn._throw_if_not(ms_nmf.NMFSizedEnvelope, ms_nmf.NMFEnd())

    def test_fault_uses_fault_text(self) -> None:
        conn = object.__new__(ms_nmf.NMFConnection)
        fault = ms_nmf.NMFFault()
        fault["fault"] = "boom"
        with self.assertRaisesRegex(ConnectionError, "boom"):
            conn._throw_if_not(ms_nmf.NMFSizedEnvelope, fault)


class NNSAuthErrorTests(unittest.TestCase):
    def test_handshake_error_is_little_endian(self) -> None:
        nns = object.__new__(ms_nns.NNS)
        msg = ms_nns.NNS_handshake(
            message_id=ms_nns.MessageID.ERROR,
            major_version=1,
            minor_version=0,
            payload=(0x80090304).to_bytes(4, "little"),
        )
        with self.assertRaises(ms_nns.NNSError) as ctx:
            nns._raise_auth_error("NTLM", msg)
        self.assertIn("SEC_E_INTERNAL_ERROR", str(ctx.exception))
        self.assertNotIn("Unknown error", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
