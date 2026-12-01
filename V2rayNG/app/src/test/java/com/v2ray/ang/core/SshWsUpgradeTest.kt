package com.v2ray.ang.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException

class SshWsUpgradeTest {

    @Test
    fun requestHasUpgradeHeadersAndEndsWithEmptyLine() {
        val text = String(SshWsUpgrade.request("gold3.example.com", "/ws", "KEY123"), Charsets.ISO_8859_1)

        assertTrue(text.startsWith("GET /ws HTTP/1.1\r\n"))
        assertTrue(text.contains("Host: gold3.example.com\r\n"))
        assertTrue(text.contains("Upgrade: websocket\r\n"))
        assertTrue(text.contains("Connection: Upgrade\r\n"))
        assertTrue(text.contains("Sec-WebSocket-Key: KEY123\r\n"))
        assertTrue(text.endsWith("\r\n\r\n"))
    }

    @Test
    fun blankPathBecomesWsAndMissingSlashIsAdded() {
        assertTrue(String(SshWsUpgrade.request("h", "", "k")).startsWith("GET /ws "))
        assertTrue(String(SshWsUpgrade.request("h", "secret", "k")).startsWith("GET /secret "))
    }

    @Test
    fun statusIsReadWithoutConsumingTheSshBanner() {
        val answer = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nSSH-2.0-OpenSSH_9.6\r\n"
        val input = ByteArrayInputStream(answer.toByteArray(Charsets.ISO_8859_1))

        assertEquals(101, SshWsUpgrade.readStatus(input))
        assertEquals('S'.code, input.read())   // the first SSH byte is still there
    }

    @Test
    fun upgradeWritesTheRequestAndAccepts101() {
        val out = ByteArrayOutputStream()
        val input = ByteArrayInputStream("HTTP/1.1 101 Switching Protocols\r\n\r\n".toByteArray())

        SshWsUpgrade.upgrade(input, out, "h", "/ws", "K")

        assertTrue(out.toString(Charsets.ISO_8859_1.name()).startsWith("GET /ws HTTP/1.1\r\n"))
    }

    @Test
    fun anythingButSwitchingProtocolsFails() {
        val input = ByteArrayInputStream("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".toByteArray())

        val e = assertThrows(IOException::class.java) {
            SshWsUpgrade.upgrade(input, ByteArrayOutputStream(), "h", "/ws", "K")
        }
        assertTrue(e.message!!.contains("404"))
    }

    @Test
    fun closedBeforeTheAnswerFails() {
        assertThrows(IOException::class.java) {
            SshWsUpgrade.readStatus(ByteArrayInputStream("HTTP/1.1 101".toByteArray()))
        }
    }

    @Test
    fun garbageAnswerFails() {
        assertThrows(IOException::class.java) {
            SshWsUpgrade.readStatus(ByteArrayInputStream("SSH-2.0-x\r\n\r\n".toByteArray()))
        }
    }
}
