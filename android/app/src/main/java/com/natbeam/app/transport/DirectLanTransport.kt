package com.natbeam.app.transport

import com.natbeam.app.crypto.NatBeamCrypto
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

/**
 * High-speed Android <-> Android direct TCP transport.
 *
 * Wire frame formats:
 *   Handshake / outer-GCM frames (0x01=control, 0x02=binary, 0x04=ping, 0x05=pong):
 *     [1B type][4B BE len][12B IV][AES-256-GCM ciphertext + 16B tag]
 *   Lean v4 frames (0x11=pairwise-AEAD control, 0x12=pairwise-AEAD binary):
 *     [1B type][4B BE len][already pairwise-AEAD encrypted payload]
 *     Eliminates redundant double AES-256-GCM encryption once pairwise session keys are active.
 */
class DirectLanTransport(
    private val scope: CoroutineScope,
    private val roomKey: ByteArray,
    private val onConnected: (Socket, Boolean) -> Unit,
    private val onControl: (String, Socket) -> Unit,
    private val onBinary: (ByteArray, Socket) -> Unit,
    private val onDisconnected: (Socket) -> Unit
) {
    companion object {
        const val TYPE_CONTROL: Byte = 0x01
        const val TYPE_BINARY: Byte = 0x02
        const val TYPE_PING: Byte = 0x04
        const val TYPE_PONG: Byte = 0x05
        const val TYPE_CONTROL_LEAN: Byte = 0x11
        const val TYPE_BINARY_LEAN: Byte = 0x12
        const val SOCKET_BUFFER_BYTES = 512 * 1024
        const val MAX_FRAME_BYTES = 4 * 1024 * 1024
    }

    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private val outputStreams = ConcurrentHashMap<Socket, DataOutputStream>()
    private fun frameAad(frameType: Byte): ByteArray =
        "natbeam-lan-v2|${frameType.toInt()}".toByteArray(Charsets.UTF_8)

    fun startServer(preferredPort: Int = 0): Int {
        close()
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
                val client = runCatching { server.accept() }.getOrNull() ?: break
                tuneSocket(client)
                outputStreams[client] = DataOutputStream(BufferedOutputStream(client.getOutputStream(), SOCKET_BUFFER_BYTES))
                onConnected(client, true)
                launchReader(client)
            }
        }
        return server.localPort
    }

    fun connect(host: String, port: Int) {
        scope.launch(Dispatchers.IO) {
            val socket = Socket()
            runCatching {
                tuneSocket(socket)
                socket.connect(InetSocketAddress(host, port), 5000)
                outputStreams[socket] = DataOutputStream(BufferedOutputStream(socket.getOutputStream(), SOCKET_BUFFER_BYTES))
                onConnected(socket, false)
                launchReader(socket)
            }.onFailure {
                runCatching { socket.close() }
            }
        }
    }

    fun sendFrame(socket: Socket, frameType: Byte, payload: ByteArray): Boolean {
        if (socket.isClosed) return false
        return runCatching {
            val iv = NatBeamCrypto.randomIv()
            val ct = NatBeamCrypto.encryptAesGcm(roomKey, iv, payload, frameAad(frameType))
            val out = outputStreams.getOrPut(socket) {
                DataOutputStream(BufferedOutputStream(socket.getOutputStream(), SOCKET_BUFFER_BYTES))
            }
            synchronized(socket) {
                out.writeByte(frameType.toInt())
                out.writeInt(iv.size + ct.size)
                out.write(iv)
                out.write(ct)
                out.flush()
            }
            true
        }.getOrDefault(false)
    }

    /**
     * Sends an already pairwise-AEAD-protected payload without redundant outer room-key GCM wrapping.
     * Caller MUST only use this for payloads authenticated by v3/v4 pairwise session keys.
     */
    fun sendLeanFrame(socket: Socket, frameType: Byte, authenticatedPayload: ByteArray): Boolean {
        if (socket.isClosed) return false
        require(frameType == TYPE_CONTROL_LEAN || frameType == TYPE_BINARY_LEAN) { "Invalid lean frame type" }
        return runCatching {
            val out = outputStreams.getOrPut(socket) {
                DataOutputStream(BufferedOutputStream(socket.getOutputStream(), SOCKET_BUFFER_BYTES))
            }
            synchronized(socket) {
                out.writeByte(frameType.toInt())
                out.writeInt(authenticatedPayload.size)
                out.write(authenticatedPayload)
                out.flush()
            }
            true
        }.getOrDefault(false)
    }

    fun closeSocket(socket: Socket) {
        outputStreams.remove(socket)
        runCatching { socket.close() }
    }

    private fun launchReader(socket: Socket) {
        scope.launch(Dispatchers.IO) {
            try {
                val input = DataInputStream(BufferedInputStream(socket.getInputStream(), SOCKET_BUFFER_BYTES))
                while (isActive && !socket.isClosed) {
                    val frameType = input.readByte()
                    val length = input.readInt()
                    if (frameType == TYPE_CONTROL_LEAN || frameType == TYPE_BINARY_LEAN) {
                        if (length !in 1..MAX_FRAME_BYTES) break
                        val payload = ByteArray(length)
                        input.readFully(payload)
                        if (frameType == TYPE_CONTROL_LEAN) {
                            onControl(String(payload, Charsets.UTF_8), socket)
                        } else {
                            onBinary(payload, socket)
                        }
                        continue
                    }
                    if (length !in 28..MAX_FRAME_BYTES) break
                    val buf = ByteArray(length)
                    input.readFully(buf)
                    val iv = buf.copyOfRange(0, 12)
                    val ct = buf.copyOfRange(12, buf.size)
                    val aad = frameAad(frameType)
                    val plain = NatBeamCrypto.decryptAesGcm(roomKey, iv, ct, aad)
                    when (frameType) {
                        TYPE_CONTROL -> onControl(String(plain, Charsets.UTF_8), socket)
                        TYPE_BINARY -> onBinary(plain, socket)
                        TYPE_PING -> sendFrame(socket, TYPE_PONG, plain)
                        else -> Unit
                    }
                }
            } catch (_: Exception) {
                // Socket closed or tampered frame rejected by GCM tag
            } finally {
                outputStreams.remove(socket)
                runCatching { socket.close() }
                onDisconnected(socket)
            }
        }
    }

    private fun tuneSocket(socket: Socket) {
        socket.tcpNoDelay = true
        socket.soTimeout = 30_000
        runCatching { socket.sendBufferSize = SOCKET_BUFFER_BYTES }
        runCatching { socket.receiveBufferSize = SOCKET_BUFFER_BYTES }
    }

    fun close() {
        acceptJob?.cancel()
        acceptJob = null
        outputStreams.keys.toList().forEach { sock ->
            runCatching { sock.close() }
        }
        outputStreams.clear()
        runCatching { serverSocket?.close() }
        serverSocket = null
    }
}
