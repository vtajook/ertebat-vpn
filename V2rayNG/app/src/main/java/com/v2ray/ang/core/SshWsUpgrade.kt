package com.v2ray.ang.core

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.SecureRandom
import android.util.Base64

/**
 * The HTTP WebSocket upgrade that precedes the SSH stream when a profile uses "SSH over WebSocket + TLS"
 * (the server side is nginx + a small bridge, see rocket-panel/tools/ssh-ws.sh). After the `101` answer
 * the connection carries the raw SSH bytes in both directions, exactly like a plain TCP socket.
 */
object SshWsUpgrade {

    private const val MAX_HEAD = 8192

    /** Request line + headers of the upgrade, ending with the empty line. */
    fun request(host: String, path: String, key: String = randomKey()): ByteArray {
        val p = path.trim().ifEmpty { "/ws" }.let { if (it.startsWith("/")) it else "/$it" }
        val text = "GET $p HTTP/1.1\r\n" +
            "Host: $host\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Key: $key\r\n" +
            "Sec-WebSocket-Version: 13\r\n" +
            "\r\n"
        return text.toByteArray(Charsets.ISO_8859_1)
    }

    private fun randomKey(): String {
        val b = ByteArray(16)
        SecureRandom().nextBytes(b)
        return Base64.encodeToString(b, Base64.NO_WRAP)
    }

    /**
     * Reads the server's answer byte by byte (so no SSH byte after the empty line is consumed) and
     * returns its status code, or throws when the head is missing, malformed or too long.
     */
    @Throws(IOException::class)
    fun readStatus(input: InputStream): Int {
        val head = StringBuilder()
        var matched = 0
        val tail = intArrayOf('\r'.code, '\n'.code, '\r'.code, '\n'.code)
        while (true) {
            val b = input.read()
            if (b < 0) throw IOException("WebSocket upgrade: connection closed before the answer")
            head.append(b.toChar())
            if (head.length > MAX_HEAD) throw IOException("WebSocket upgrade: answer too long")
            matched = if (b == tail[matched]) matched + 1 else if (b == tail[0]) 1 else 0
            if (matched == tail.size) break
        }
        val first = head.lineSequence().firstOrNull().orEmpty()
        val parts = first.trim().split(' ', limit = 3)
        val code = parts.getOrNull(1)?.toIntOrNull()
        if (parts.size < 2 || !parts[0].startsWith("HTTP/") || code == null) {
            throw IOException("WebSocket upgrade: unexpected answer")
        }
        return code
    }

    /** Sends the upgrade and requires `101 Switching Protocols`. */
    @Throws(IOException::class)
    fun upgrade(input: InputStream, output: OutputStream, host: String, path: String, key: String = randomKey()) {
        output.write(request(host, path, key))
        output.flush()
        val code = readStatus(input)
        if (code != 101) throw IOException("WebSocket upgrade refused (HTTP $code)")
    }
}
