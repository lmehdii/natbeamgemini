package com.natbeam.app.transport

import android.content.Context
import android.net.Uri
import com.natbeam.app.crypto.NatBeamCrypto
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/**
 * Serves the self-contained offline web UI (assets/offline_index.html) over plain LAN HTTP,
 * bridges browser clients via RFC 6455 WebSocket (/ws), and provides an ephemeral,
 * token-authenticated HTTP Range streaming endpoint (/dl/<token>) so Safari/iOS/PC browsers
 * can download multi-GB files directly via the OS download manager with zero browser RAM.
 */
class LocalWebServer(
    context: Context,
    private val scope: CoroutineScope,
    private val onClientConnected: (WsClient) -> Unit,
    private val onTextMessage: (WsClient, String) -> Unit,
    private val onBinaryMessage: (WsClient, ByteArray) -> Unit,
    private val onClientClosed: (WsClient) -> Unit
) {
    private val appContext = context.applicationContext

    companion object {
        private const val WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        private const val MAX_WS_PAYLOAD_BYTES = 4 * 1024 * 1024
        private const val STREAM_BUFFER_BYTES = 128 * 1024
        private const val DEFAULT_DOWNLOAD_TTL_MS = 10L * 60L * 1000L
    }

    data class StreamableDownload(
        val fileName: String,
        val mimeType: String,
        val size: Long,
        val file: File? = null,
        val contentUri: Uri? = null,
        val expiresAtMs: Long
    )

    class WsClient(
        val id: String,
        val socket: Socket,
        private val out: DataOutputStream
    ) {
        @Volatile var open: Boolean = true

        fun sendText(text: String): Boolean = sendFrame(0x01, text.toByteArray(Charsets.UTF_8))

        fun sendBinary(bytes: ByteArray): Boolean = sendFrame(0x02, bytes)

        private fun sendFrame(opcode: Int, payload: ByteArray): Boolean {
            if (!open || socket.isClosed) return false
            return try {
                synchronized(out) {
                    out.writeByte(0x80 or opcode)
                    val len = payload.size
                    when {
                        len <= 125 -> out.writeByte(len)
                        len <= 65535 -> {
                            out.writeByte(126)
                            out.writeShort(len)
                        }
                        else -> {
                            out.writeByte(127)
                            out.writeLong(len.toLong())
                        }
                    }
                    out.write(payload)
                    out.flush()
                }
                true
            } catch (_: android.os.NetworkOnMainThreadException) {
                false
            } catch (_: Exception) {
                open = false
                false
            }
        }

        fun sendPong(payload: ByteArray) {
            sendFrame(0x0A, payload)
        }

        fun close() {
            open = false
            runCatching { socket.close() }
        }
    }

    private val appHtml: ByteArray = runCatching {
        context.assets.open("offline_index.html").use { it.readBytes() }
    }.getOrElse {
        "<!doctype html><html><body><h1>NATBeam Offline Asset Missing</h1></body></html>".toByteArray(Charsets.UTF_8)
    }

    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private val clients = ConcurrentHashMap<String, WsClient>()
    private val downloadTokens = ConcurrentHashMap<String, StreamableDownload>()

    /**
     * Registers a 256-bit random capability token for direct OS-level HTTP Range streaming.
     * Call only after the peer session is v3/v4 authenticated and host-approved.
     */
    fun registerStreamDownload(
        fileName: String,
        mimeType: String,
        size: Long,
        file: File? = null,
        contentUri: Uri? = null,
        ttlMs: Long = DEFAULT_DOWNLOAD_TTL_MS
    ): String {
        pruneExpiredDownloads()
        val token = NatBeamCrypto.encodeBase64Url(NatBeamCrypto.randomBytes(32))
        downloadTokens[token] = StreamableDownload(
            fileName = fileName,
            mimeType = mimeType.ifBlank { "application/octet-stream" },
            size = size,
            file = file,
            contentUri = contentUri,
            expiresAtMs = System.currentTimeMillis() + ttlMs
        )
        return token
    }

    fun revokeStreamDownload(token: String) {
        downloadTokens.remove(token)
    }

    private fun pruneExpiredDownloads() {
        val now = System.currentTimeMillis()
        downloadTokens.entries.removeIf { it.value.expiresAtMs < now }
    }

    fun start(preferredPort: Int = 0): Int {
        stop()
        val server = if (preferredPort > 0) {
            runCatching {
                ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(preferredPort))
                }
            }.getOrElse {
                ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(0))
                }
            }
        } else {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(0))
            }
        }
        serverSocket = server
        acceptJob = scope.launch(Dispatchers.IO) {
            while (isActive && !server.isClosed) {
                val socket = runCatching { server.accept() }.getOrNull() ?: break
                launch(Dispatchers.IO) { handleSocket(socket) }
            }
        }
        return server.localPort
    }

    private fun handleSocket(socket: Socket) {
        try {
            if (clients.size >= 16) {
                socket.close()
                return
            }
            socket.tcpNoDelay = true
            socket.soTimeout = 30_000
            val input = BufferedInputStream(socket.getInputStream(), 256 * 1024)
            val output = BufferedOutputStream(socket.getOutputStream(), 256 * 1024)
            val requestHeader = readHttpHeader(input) ?: run {
                socket.close()
                return
            }
            val lines = requestHeader.split("\r\n")
            val firstParts = lines.firstOrNull().orEmpty().split(" ")
            val method = firstParts.getOrNull(0).orEmpty().uppercase()
            val path = firstParts.getOrNull(1).orEmpty().substringBefore('?')
            val headers = HashMap<String, String>()
            for (i in 1 until lines.size) {
                val colon = lines[i].indexOf(':')
                if (colon > 0) {
                    headers[lines[i].substring(0, colon).trim().lowercase()] = lines[i].substring(colon + 1).trim()
                }
            }

            if (path == "/ws" && headers["upgrade"]?.equals("websocket", ignoreCase = true) == true) {
                val wsKey = headers["sec-websocket-key"] ?: run {
                    socket.close()
                    return
                }
                val accept = Base64.getEncoder().encodeToString(
                    MessageDigest.getInstance("SHA-1").digest((wsKey + WS_MAGIC).toByteArray(Charsets.UTF_8))
                )
                val handshake = "HTTP/1.1 101 Switching Protocols\r\n" +
                    "Upgrade: websocket\r\n" +
                    "Connection: Upgrade\r\n" +
                    "Sec-WebSocket-Accept: $accept\r\n\r\n"
                output.write(handshake.toByteArray(Charsets.ISO_8859_1))
                output.flush()
                runWebSocketLoop(socket, DataInputStream(input), DataOutputStream(output))
                return
            }

            if (path.startsWith("/dl/") && (method == "GET" || method == "HEAD")) {
                handleStreamDownload(path.removePrefix("/dl/"), method == "HEAD", headers["range"], output)
                socket.close()
                return
            }

            if (path == "/health") {
                val body = """{"ok":true,"app":"NATBeam","version":4}""".toByteArray(Charsets.UTF_8)
                writeHttpResponse(output, "200 OK", "application/json; charset=utf-8", body)
            } else {
                writeHttpResponse(output, "200 OK", "text/html; charset=utf-8", appHtml)
            }
            socket.close()
        } catch (_: Exception) {
            runCatching { socket.close() }
        }
    }

    private fun handleStreamDownload(
        token: String,
        headOnly: Boolean,
        rangeHeader: String?,
        out: BufferedOutputStream
    ) {
        pruneExpiredDownloads()
        val entry = downloadTokens[token]
        if (entry == null || entry.expiresAtMs < System.currentTimeMillis()) {
            writeHttpResponse(out, "404 Not Found", "text/plain; charset=utf-8", "Download expired or invalid".toByteArray())
            return
        }
        val totalSize = entry.size
        var start = 0L
        var end = (totalSize - 1L).coerceAtLeast(0L)
        var isPartial = false
        if (!rangeHeader.isNullOrBlank() && rangeHeader.startsWith("bytes=", ignoreCase = true)) {
            val spec = rangeHeader.substring(6).substringBefore(',').trim()
            val dash = spec.indexOf('-')
            if (dash >= 0) {
                val sPart = spec.substring(0, dash).trim()
                val ePart = spec.substring(dash + 1).trim()
                val parsedStart = sPart.toLongOrNull()
                val parsedEnd = ePart.toLongOrNull()
                if (parsedStart != null) {
                    start = parsedStart.coerceIn(0L, totalSize)
                    end = (parsedEnd ?: (totalSize - 1L)).coerceIn(start, (totalSize - 1L).coerceAtLeast(start))
                    isPartial = true
                }
            }
        }
        if (totalSize > 0L && start >= totalSize) {
            val resp = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */$totalSize\r\nConnection: close\r\n\r\n"
            out.write(resp.toByteArray(Charsets.ISO_8859_1))
            out.flush()
            return
        }
        val contentLength = if (totalSize == 0L) 0L else (end - start + 1L)
        val safeName = entry.fileName.replace("\"", "_")
        val status = if (isPartial) "206 Partial Content" else "200 OK"
        val headers = buildString {
            append("HTTP/1.1 $status\r\n")
            append("Content-Type: ${entry.mimeType}\r\n")
            append("Content-Disposition: attachment; filename=\"$safeName\"\r\n")
            append("Accept-Ranges: bytes\r\n")
            append("Content-Length: $contentLength\r\n")
            if (isPartial) append("Content-Range: bytes $start-$end/$totalSize\r\n")
            append("Cache-Control: no-store\r\n")
            append("X-Content-Type-Options: nosniff\r\n")
            append("Connection: close\r\n\r\n")
        }
        out.write(headers.toByteArray(Charsets.ISO_8859_1))
        out.flush()
        if (headOnly || contentLength <= 0L) return

        val stream = when {
            entry.file != null -> FileInputStream(entry.file)
            entry.contentUri != null -> appContext.contentResolver.openInputStream(entry.contentUri)
            else -> null
        } ?: return

        stream.use { input ->
            var skipped = 0L
            while (skipped < start) {
                val n = input.skip(start - skipped)
                if (n <= 0L) break
                skipped += n
            }
            val buf = ByteArray(STREAM_BUFFER_BYTES)
            var remaining = contentLength
            while (remaining > 0L) {
                val toRead = minOf(buf.size.toLong(), remaining).toInt()
                val read = input.read(buf, 0, toRead)
                if (read <= 0) break
                out.write(buf, 0, read)
                remaining -= read
            }
            out.flush()
        }
    }

    private fun runWebSocketLoop(socket: Socket, input: DataInputStream, output: DataOutputStream) {
        val clientId = "ws-${System.nanoTime()}"
        val client = WsClient(clientId, socket, output)
        clients[clientId] = client
        onClientConnected(client)
        try {
            var fragOpcode = 0
            var fragBuffer = ByteArrayOutputStream()
            while (client.open && !socket.isClosed) {
                val b1 = input.readUnsignedByte()
                val b2 = input.readUnsignedByte()
                val fin = (b1 and 0x80) != 0
                val opcode = b1 and 0x0F
                val masked = (b2 and 0x80) != 0
                var payloadLen = (b2 and 0x7F).toLong()
                if (payloadLen == 126L) {
                    payloadLen = input.readUnsignedShort().toLong()
                } else if (payloadLen == 127L) {
                    payloadLen = input.readLong()
                }
                if (payloadLen < 0L || payloadLen > MAX_WS_PAYLOAD_BYTES) break
                val maskKey = if (masked) ByteArray(4).also { input.readFully(it) } else null
                val payload = ByteArray(payloadLen.toInt())
                input.readFully(payload)
                if (maskKey != null) {
                    for (i in payload.indices) {
                        payload[i] = (payload[i].toInt() xor maskKey[i % 4].toInt()).toByte()
                    }
                }
                when (opcode) {
                    0x08 -> break // Close
                    0x09 -> client.sendPong(payload) // Ping
                    0x0A -> Unit // Pong
                    0x00 -> {
                        // Enforce cumulative fragmented message cap to prevent heap exhaustion DoS.
                        if (fragBuffer.size().toLong() + payload.size.toLong() > MAX_WS_PAYLOAD_BYTES) break
                        fragBuffer.write(payload)
                        if (fin) {
                            dispatchMessage(client, fragOpcode, fragBuffer.toByteArray())
                            fragBuffer = ByteArrayOutputStream()
                            fragOpcode = 0
                        }
                    }
                    0x01, 0x02 -> {
                        if (fin) {
                            dispatchMessage(client, opcode, payload)
                        } else {
                            fragOpcode = opcode
                            fragBuffer = ByteArrayOutputStream()
                            fragBuffer.write(payload)
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Client closed or timed out
        } finally {
            client.open = false
            clients.remove(clientId)
            runCatching { socket.close() }
            onClientClosed(client)
        }
    }

    private fun dispatchMessage(client: WsClient, opcode: Int, payload: ByteArray) {
        if (opcode == 0x01) {
            onTextMessage(client, String(payload, Charsets.UTF_8))
        } else if (opcode == 0x02) {
            onBinaryMessage(client, payload)
        }
    }

    private fun readHttpHeader(input: BufferedInputStream): String? {
        val out = ByteArrayOutputStream()
        var matched = 0
        while (out.size() < 16384) {
            val b = input.read()
            if (b < 0) return null
            out.write(b)
            matched = when {
                matched == 0 && b == '\r'.code -> 1
                matched == 1 && b == '\n'.code -> 2
                matched == 2 && b == '\r'.code -> 3
                matched == 3 && b == '\n'.code -> 4
                b == '\r'.code -> 1
                else -> 0
            }
            if (matched == 4) return String(out.toByteArray(), Charsets.ISO_8859_1)
        }
        return null
    }

    private fun writeHttpResponse(out: BufferedOutputStream, status: String, contentType: String, body: ByteArray) {
        val headers = "HTTP/1.1 $status\r\n" +
            "Content-Type: $contentType\r\n" +
            "Content-Length: ${body.size}\r\n" +
            "Cache-Control: no-store\r\n" +
            "X-Content-Type-Options: nosniff\r\n" +
            "Connection: close\r\n\r\n"
        out.write(headers.toByteArray(Charsets.ISO_8859_1))
        out.write(body)
        out.flush()
    }

    fun stop() {
        acceptJob?.cancel()
        acceptJob = null
        downloadTokens.clear()
        clients.values.toList().forEach { it.close() }
        clients.clear()
        runCatching { serverSocket?.close() }
        serverSocket = null
    }
}
