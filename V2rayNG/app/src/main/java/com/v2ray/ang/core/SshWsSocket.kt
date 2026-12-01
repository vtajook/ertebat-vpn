package com.v2ray.ang.core

import android.os.Build
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketException
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * A socket for sshj that connects, runs TLS (with the given SNI and `http/1.1` ALPN, like a browser
 * asking for a web page), performs the WebSocket upgrade and then behaves like the plain stream.
 *
 * Everything happens inside [connect], so sshj never sees the TLS or HTTP bytes.
 */
internal class SshWsSocket(
    private val factory: SSLSocketFactory,
    private val serverName: String?,
    private val hostHeader: String,
    private val path: String,
) : Socket() {

    @Volatile
    private var plain: Socket? = null

    @Volatile
    private var ssl: SSLSocket? = null

    @Volatile
    private var closedFlag = false

    @Volatile
    private var soTimeoutMs = 0

    @Throws(IOException::class)
    override fun connect(endpoint: SocketAddress?) = connect(endpoint, 0)

    @Throws(IOException::class)
    override fun connect(endpoint: SocketAddress?, timeout: Int) {
        val addr = endpoint as? InetSocketAddress ?: throw IOException("unsupported address")
        val p = Socket()
        plain = p
        try {
            p.tcpNoDelay = true
            p.connect(addr, timeout)
            val s = factory.createSocket(p, serverName ?: addr.hostString, addr.port, true) as SSLSocket
            ssl = s
            val params = s.sslParameters
            serverName?.let { params.serverNames = listOf(SNIHostName(it)) }
            if (Build.VERSION.SDK_INT >= 29) params.applicationProtocols = arrayOf("http/1.1")
            s.sslParameters = params
            // handshake + upgrade must not hang forever
            s.soTimeout = if (timeout > 0) timeout else 10_000
            s.startHandshake()
            SshWsUpgrade.upgrade(s.inputStream, s.outputStream, hostHeader, path)
            s.soTimeout = soTimeoutMs
        } catch (e: IOException) {
            close()
            throw e
        } catch (e: RuntimeException) {
            close()
            throw IOException(e.message ?: e.javaClass.simpleName, e)
        }
    }

    private fun live(): SSLSocket = ssl ?: throw SocketException("Socket is not connected")

    @Throws(IOException::class)
    override fun getInputStream(): InputStream = live().inputStream

    @Throws(IOException::class)
    override fun getOutputStream(): OutputStream = live().outputStream

    override fun isConnected(): Boolean = ssl?.isConnected == true
    override fun isBound(): Boolean = plain?.isBound == true
    override fun isClosed(): Boolean = closedFlag || ssl?.isClosed == true

    override fun close() {
        closedFlag = true
        runCatching { ssl?.close() }
        runCatching { plain?.close() }
    }

    // TLS has no half-close; sshj closes the whole socket when it is done.
    override fun shutdownInput() {}
    override fun shutdownOutput() {}
    override fun isInputShutdown(): Boolean = false
    override fun isOutputShutdown(): Boolean = false

    override fun setSoTimeout(timeout: Int) {
        soTimeoutMs = timeout
        runCatching { ssl?.soTimeout = timeout }
    }

    override fun getSoTimeout(): Int = soTimeoutMs

    override fun setTcpNoDelay(on: Boolean) {
        runCatching { plain?.tcpNoDelay = on }
    }

    override fun getTcpNoDelay(): Boolean = plain?.tcpNoDelay ?: false

    override fun setKeepAlive(on: Boolean) {
        runCatching { plain?.keepAlive = on }
    }

    override fun getKeepAlive(): Boolean = plain?.keepAlive ?: false

    override fun setSendBufferSize(size: Int) {
        runCatching { plain?.sendBufferSize = size }
    }

    override fun setReceiveBufferSize(size: Int) {
        runCatching { plain?.receiveBufferSize = size }
    }

    override fun getInetAddress(): InetAddress? = plain?.inetAddress
    override fun getPort(): Int = plain?.port ?: 0
    override fun getLocalAddress(): InetAddress = plain?.localAddress ?: InetAddress.getByAddress(ByteArray(4))
    override fun getLocalPort(): Int = plain?.localPort ?: -1
    override fun getRemoteSocketAddress(): SocketAddress? = plain?.remoteSocketAddress
    override fun getLocalSocketAddress(): SocketAddress? = plain?.localSocketAddress
}
