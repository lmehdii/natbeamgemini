package com.natbeam.app.storage

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import com.natbeam.app.crypto.NatBeamCrypto
import com.natbeam.app.crypto.NatBeamCrypto.toHex
import java.io.File
import java.io.FileInputStream
import java.io.RandomAccessFile
import java.util.concurrent.ConcurrentHashMap

/**
 * High-throughput app-private transfer staging storage.
 * Keeps a pooled RandomAccessFile handle per active transfer to avoid per-chunk open/close
 * syscall overhead on multi-gigabyte files, then verifies SHA-256 and exports atomically via MediaStore.
 */
class TempTransferStorage(private val context: Context) {
    private val tempDir: File = File(context.cacheDir, "natbeam_tmp").apply { mkdirs() }
    private val openWriters = ConcurrentHashMap<String, RandomAccessFile>()

    fun cleanupStaleFiles() {
        closeAllWriters()
        tempDir.listFiles()?.forEach { file -> runCatching { file.delete() } }
    }

    private fun safeId(transferId: String): String =
        transferId.replace(Regex("[^A-Za-z0-9_-]"), "_").take(80).ifEmpty { "xfer" }

    fun createOrOpenTempFile(transferId: String): File = File(tempDir, "${safeId(transferId)}.part")

    fun closeWriter(file: File) {
        openWriters.remove(file.absolutePath)?.let { raf ->
            synchronized(raf) {
                runCatching { raf.fd.sync() }
                runCatching { raf.close() }
            }
        }
    }

    fun closeWriterById(transferId: String) {
        closeWriter(createOrOpenTempFile(transferId))
    }

    fun closeAllWriters() {
        openWriters.keys.toList().forEach { path ->
            openWriters.remove(path)?.let { raf ->
                synchronized(raf) { runCatching { raf.close() } }
            }
        }
    }

    fun deleteTempFile(transferId: String) {
        val file = createOrOpenTempFile(transferId)
        closeWriter(file)
        runCatching {
            if (file.exists()) file.delete()
        }
    }

    fun writeChunkAtOffset(file: File, offset: Long, data: ByteArray) {
        val key = file.absolutePath
        val raf = openWriters.computeIfAbsent(key) { RandomAccessFile(file, "rw") }
        synchronized(raf) {
            raf.seek(offset)
            raf.write(data)
        }
    }

    fun verifySha256(file: File, expectedSha256: String): Boolean {
        closeWriter(file)
        if (!file.exists()) return false
        if (expectedSha256.isBlank()) return true
        val digest = NatBeamCrypto.newSha256()
        FileInputStream(file).use { input ->
            val buf = ByteArray(128 * 1024)
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                digest.update(buf, 0, read)
            }
        }
        return NatBeamCrypto.constantTimeEqualsHex(digest.digest().toHex(), expectedSha256)
    }

    /**
     * Verifies SHA-256 and atomically exports the temp file into Downloads/NATBeam/ via MediaStore.
     * Returns the saved content Uri on success, or null if verification/export failed.
     * Always closes pooled writers and deletes the temporary cache file before returning.
     */
    fun verifyAndExportAtomically(
        transferId: String,
        displayName: String,
        mimeType: String,
        expectedSha256: String
    ): Uri? {
        val tempFile = createOrOpenTempFile(transferId)
        closeWriter(tempFile)
        if (!tempFile.exists()) return null

        if (!verifySha256(tempFile, expectedSha256)) {
            deleteTempFile(transferId)
            return null
        }

        val resolver = context.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, displayName)
            put(MediaStore.MediaColumns.MIME_TYPE, mimeType.ifBlank { "application/octet-stream" })
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                put(MediaStore.MediaColumns.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/NATBeam")
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
        }

        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: run {
            deleteTempFile(transferId)
            return null
        }

        return try {
            resolver.openOutputStream(uri)?.use { out ->
                FileInputStream(tempFile).use { input ->
                    val buffer = ByteArray(128 * 1024)
                    while (true) {
                        val n = input.read(buffer)
                        if (n <= 0) break
                        out.write(buffer, 0, n)
                    }
                    out.flush()
                }
            } ?: throw IllegalStateException("MediaStore output stream unavailable")

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val ready = ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }
                resolver.update(uri, ready, null, null)
            }
            uri
        } catch (_: Exception) {
            runCatching { resolver.delete(uri, null, null) }
            null
        } finally {
            deleteTempFile(transferId)
        }
    }
}
