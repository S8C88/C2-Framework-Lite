#!/usr/bin/env python3
"""
Tests for C2-Framework-Lite.
All network calls are mocked — no real hosts are contacted.
"""

import json
import socket
import threading
from unittest.mock import MagicMock, patch, PropertyMock, call

import pytest
from cryptography.fernet import Fernet

from c2_server import (
    C2Server,
    Session,
    SessionManager,
    derive_key,
    encrypt_message,
    decrypt_message,
)
from c2_agent import C2Agent


def _mock_recv_bytes(text: str):
    """Create a side_effect list for socket.recv(1) that returns one byte at a time."""
    return [ch.encode() for ch in text]


# ╔══════════════════════════════════════════════════════════════╗
# ║                      CRYPTO TESTS                           ║
# ╚══════════════════════════════════════════════════════════════╝


class TestCrypto:
    """Test encryption/decryption utilities."""

    def test_derive_key_returns_fernet(self):
        """derive_key() should return a Fernet instance."""
        fernet, salt = derive_key("testpassword")
        assert isinstance(fernet, Fernet)
        assert isinstance(salt, bytes)

    def test_derive_key_consistent(self):
        """Same password + salt should produce the same key."""
        f1, s1 = derive_key("password123")
        f2, s2 = derive_key("password123")
        # Compare by encrypting/decrypting the same message
        msg = "consistent_test"
        assert decrypt_message(f1, encrypt_message(f2, msg)) == msg

    def test_encrypt_decrypt_roundtrip(self):
        """Plaintext encrypted then decrypted should return original."""
        fernet, _ = derive_key("testkey")
        original = "Hello, C2 World!"
        cipher = encrypt_message(fernet, original)
        assert cipher != original
        decrypted = decrypt_message(fernet, cipher)
        assert decrypted == original

    def test_encrypt_decrypt_multiline(self):
        """Multiline strings should survive encryption round-trip."""
        fernet, _ = derive_key("testkey")
        original = "line1\nline2\nline3\n"
        cipher = encrypt_message(fernet, original)
        decrypted = decrypt_message(fernet, cipher)
        assert decrypted == original

    def test_decrypt_wrong_key_fails(self):
        """Decrypting with a different key should raise an error."""
        f1, _ = derive_key("correct")
        f2, _ = derive_key("wrong")
        cipher = encrypt_message(f1, "secret")
        with pytest.raises(Exception):
            decrypt_message(f2, cipher)


# ╔══════════════════════════════════════════════════════════════╗
# ║                      SESSION MANAGER TESTS                  ║
# ╚══════════════════════════════════════════════════════════════╝


class TestSessionManager:
    """Test session management functionality."""

    def test_add_session(self):
        """Adding a session should increase the count."""
        mgr = SessionManager()
        session = Session("id1", "10.0.0.1", 4444, MagicMock(), MagicMock())
        mgr.add(session)
        assert mgr.count() == 1

    def test_get_session(self):
        """Getting a session by ID should return the correct session."""
        mgr = SessionManager()
        session = Session("id1", "10.0.0.1", 4444, MagicMock(), MagicMock())
        mgr.add(session)
        retrieved = mgr.get("id1")
        assert retrieved is session

    def test_get_nonexistent_session(self):
        """Getting a non-existent session should return None."""
        mgr = SessionManager()
        assert mgr.get("nonexistent") is None

    def test_remove_session_returns_session(self):
        """remove() should return the removed session."""
        mgr = SessionManager()
        session = Session("id1", "10.0.0.1", 4444, MagicMock(), MagicMock())
        mgr.add(session)
        removed = mgr.remove("id1")
        assert removed is session
        assert mgr.count() == 0

    def test_remove_nonexistent_session(self):
        """remove() on missing session should return None."""
        mgr = SessionManager()
        assert mgr.remove("nope") is None

    def test_list_active_only_active_sessions(self):
        """list_active() should return only active sessions."""
        mgr = SessionManager()
        s1 = Session("a", "10.0.0.1", 4444, MagicMock(), MagicMock())
        s2 = Session("b", "10.0.0.2", 4444, MagicMock(), MagicMock())
        s2.active = False
        mgr.add(s1)
        mgr.add(s2)
        active = mgr.list_active()
        assert len(active) == 1
        assert active[0].session_id == "a"

    def test_list_all_returns_all(self):
        """list_all() should return all sessions regardless of active state."""
        mgr = SessionManager()
        s1 = Session("a", "10.0.0.1", 4444, MagicMock(), MagicMock())
        s2 = Session("b", "10.0.0.2", 4444, MagicMock(), MagicMock())
        s2.active = False
        mgr.add(s1)
        mgr.add(s2)
        assert len(mgr.list_all()) == 2


class TestSession:
    """Test Session model."""

    def test_session_representation(self):
        """Session repr should contain key fields."""
        session = Session("abc123", "10.0.0.1", 4444, MagicMock(), MagicMock())
        rep = repr(session)
        assert "abc123" in rep
        assert "10.0.0.1" in rep
        assert "4444" in rep
        assert "True" in rep

    def test_session_metadata_store(self):
        """Session metadata dict should be writable."""
        session = Session("id", "host", 1234, MagicMock(), MagicMock())
        session.metadata["os"] = "Linux"
        assert session.metadata["os"] == "Linux"


# ╔══════════════════════════════════════════════════════════════╗
# ║                      C2 SERVER TESTS                        ║
# ╚══════════════════════════════════════════════════════════════╝


class TestC2Server:
    """Test C2 server (all network mocked)."""

    @patch("c2_server.socket.socket")
    def test_server_start_and_stop(self, mock_socket):
        """Server should start and stop without errors."""
        mock_conn = MagicMock()
        mock_socket.return_value = mock_conn
        server = C2Server(host="127.0.0.1", port=9999, password="testpass")
        server.start()
        assert server._running is True
        server.stop()
        assert server._running is False

    @patch("c2_server.socket.socket")
    def test_server_send_command_inactive_session(self, mock_socket):
        """send_command() should return None for inactive sessions."""
        mock_conn = MagicMock()
        mock_socket.return_value = mock_conn
        server = C2Server(password="testpass")
        output = server.send_command("nonexistent", "ls")
        assert output is None

    @patch("c2_server.socket.socket")
    def test_server_send_command_active_session(self, mock_socket):
        """send_command() should work with a mocked active session."""
        mock_conn = MagicMock()
        mock_socket.return_value = mock_conn
        server = C2Server(password="testpass")

        fernet, _ = derive_key("testpass")
        session = Session("test-session", "10.0.0.1", 4444, MagicMock(), fernet)
        server.session_manager.add(session)

        # Mock recv to return encrypted "ls output\n" one byte at a time
        expected_output = "total 42\n-rw-r--r-- 1 root root 1337 file.py"
        enc_output = encrypt_message(fernet, expected_output)
        session.conn.recv.side_effect = _mock_recv_bytes(enc_output + "\n")

        result = server.send_command("test-session", "ls")
        # Verify the command was sent encrypted
        sent_data = session.conn.sendall.call_args[0][0].decode()
        decrypted_sent = decrypt_message(fernet, sent_data.strip())
        assert decrypted_sent == "ls"
        assert result == expected_output

    @patch("c2_server.socket.socket")
    def test_broadcast_command(self, mock_socket):
        """Broadcasting should send to all active sessions."""
        mock_conn = MagicMock()
        mock_socket.return_value = mock_conn
        server = C2Server(password="testpass")
        fernet, _ = derive_key("testpass")

        s1 = Session("s1", "10.0.0.1", 4444, MagicMock(), fernet)
        s2 = Session("s2", "10.0.0.2", 4444, MagicMock(), fernet)
        server.session_manager.add(s1)
        server.session_manager.add(s2)

        for s in [s1, s2]:
            enc_out = encrypt_message(fernet, "ok")
            s.conn.recv.side_effect = _mock_recv_bytes(enc_out + "\n")

        results = server.broadcast_command("whoami")
        assert len(results) == 2
        assert results["s1"] == "ok"
        assert results["s2"] == "ok"

    @patch("c2_server.socket.socket")
    def test_broadcast_to_no_sessions(self, mock_socket):
        """Broadcasting with no sessions should return empty dict."""
        mock_conn = MagicMock()
        mock_socket.return_value = mock_conn
        server = C2Server(password="testpass")
        results = server.broadcast_command("whoami")
        assert results == {}


# ╔══════════════════════════════════════════════════════════════╗
# ║                      C2 AGENT TESTS                         ║
# ╚══════════════════════════════════════════════════════════════╝


class TestC2Agent:
    """Test C2 agent (all network mocked)."""

    @patch("c2_agent.socket.socket")
    def test_agent_connect_success(self, mock_socket):
        """Agent connect should succeed when socket connects."""
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock
        agent = C2Agent(server_host="127.0.0.1", server_port=4443, password="testpass")
        result = agent.connect()
        assert result is True
        assert agent._conn is not None

    @patch("c2_agent.socket.socket")
    def test_agent_connect_failure(self, mock_socket):
        """Agent connect should fail when socket throws."""
        mock_sock = MagicMock()
        mock_sock.connect.side_effect = ConnectionRefusedError()
        mock_socket.return_value = mock_sock
        agent = C2Agent(server_host="127.0.0.1", server_port=4443, password="testpass")
        result = agent.connect()
        assert result is False
        assert agent._conn is None

    @patch("c2_agent.socket.socket")
    def test_agent_handshake_success(self, mock_socket):
        """Agent handshake should succeed with valid challenge."""
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock
        agent = C2Agent(password="testpass")
        agent._conn = mock_sock

        challenge = encrypt_message(agent.fernet, "C2_HANDSHAKE")
        mock_sock.recv.side_effect = _mock_recv_bytes(challenge + "\n")

        result = agent.perform_handshake()
        assert result is True
        # Verify agent sent ACK
        sent = mock_sock.sendall.call_args[0][0].decode()
        decrypted = decrypt_message(agent.fernet, sent.strip())
        assert decrypted == "C2_ACK"

    @patch("c2_agent.socket.socket")
    def test_agent_handshake_bad_challenge(self, mock_socket):
        """Agent handshake should fail with bad challenge."""
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock
        agent = C2Agent(password="testpass")
        agent._conn = mock_sock

        bad_challenge = encrypt_message(agent.fernet, "WRONG")
        mock_sock.recv.side_effect = list(bad_challenge + "\n")

        result = agent.perform_handshake()
        assert result is False

    def test_agent_execute_command_success(self):
        """Agent should execute shell commands and return output."""
        agent = C2Agent(password="testpass")
        output = agent._execute_command("echo hello_c2")
        assert "hello_c2" in output

    def test_agent_execute_command_failure(self):
        """Agent should handle command execution errors gracefully."""
        agent = C2Agent(password="testpass")
        output = agent._execute_command("nonexistent_command_xyz123")
        assert output is not None

    def test_agent_disconnect(self):
        """Agent disconnect should set running to False."""
        agent = C2Agent(password="testpass")
        agent._conn = MagicMock()
        agent.disconnect()
        assert agent._running is False
        assert agent._conn is None

    @patch("c2_agent.socket.socket")
    def test_agent_command_loop_send_response(self, mock_socket):
        """Agent command loop should execute and return encrypted output."""
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock
        agent = C2Agent(password="testpass")
        agent._conn = mock_sock

        # Provide an encrypted command, then raise to break loop
        cmd = encrypt_message(agent.fernet, "echo hello")
        mock_sock.recv.side_effect = _mock_recv_bytes(cmd + "\n") + [ConnectionResetError()]

        agent._command_loop()

        # Verify output was sent back
        assert mock_sock.sendall.called
        sent = mock_sock.sendall.call_args[0][0].decode()
        decrypted = decrypt_message(agent.fernet, sent.strip())
        assert "hello" in decrypted


if __name__ == "__main__":
    pytest.main(["-v", __file__])
