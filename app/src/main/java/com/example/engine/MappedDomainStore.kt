package com.example.engine

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.BufferedOutputStream
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.Closeable
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.io.RandomAccessFile
import java.nio.MappedByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.util.PriorityQueue
import java.util.TreeSet

/**
 * Disk-backed, memory-mapped domain lookup store designed to hold 200,000+ domains
 * while keeping Java heap usage negligible (< 2 MB RSS overhead).
 *
 * Binary file layout (`compiled_filter_lists.bin`):
 * - [0..3]   Magic: 0x4C43464C ("LCFL")
 * - [4..7]   Version: 1
 * - [8..11]  Count: N (number of sorted unique domains)
 * - [12..15] Reserved: 0
 * - [16 .. 16 + (N+1)*4 - 1] Int offset table (N+1 entries)
 * - [dataStart .. EOF]       Tightly packed lowercase ASCII/UTF-8 domain bytes
 */
class MappedDomainStore(
    private val storeDir: File
) : Closeable {

    private data class Snapshot(
        val buffer: MappedByteBuffer?,
        val count: Int,
        val channel: FileChannel?
    )

    private val lock = Any()
    private val compileLock = Any()

    private val _compiledCountFlow = MutableStateFlow(0)
    val compiledCountFlow: StateFlow<Int> = _compiledCountFlow.asStateFlow()

    @Volatile
    private var snapshot = Snapshot(null, 0, null)

    val compiledFile: File
        get() = File(storeDir, COMPILED_FILE_NAME)

    val cacheDir: File
        get() = File(storeDir, CACHE_DIR_NAME)

    val domainCount: Int
        get() = snapshot.count

    init {
        if (!storeDir.exists()) storeDir.mkdirs()
        if (!cacheDir.exists()) cacheDir.mkdirs()
        reload()
    }

    fun cacheFileForList(listId: String): File {
        val safeId = listId.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return File(cacheDir, "$safeId.domains")
    }

    fun deleteListCache(listId: String) {
        runCatching { cacheFileForList(listId).delete() }
    }

    fun reload() {
        synchronized(lock) {
            val file = compiledFile
            val oldChannel = snapshot.channel
            if (!file.isFile || file.length() < HEADER_SIZE + 4L) {
                snapshot = Snapshot(null, 0, null)
                _compiledCountFlow.value = 0
                runCatching { oldChannel?.close() }
                return
            }

            runCatching {
                val raf = RandomAccessFile(file, "r")
                val channel = raf.channel
                val mapped = channel.map(FileChannel.MapMode.READ_ONLY, 0L, channel.size())
                val magic = mapped.getInt(0)
                val version = mapped.getInt(4)
                val count = mapped.getInt(8)
                val minValidSize = HEADER_SIZE.toLong() + ((count.toLong() + 1L) * 4L)
                if (magic != MAGIC || version != VERSION || count < 0 || channel.size() < minValidSize) {
                    channel.close()
                    snapshot = Snapshot(null, 0, null)
                    _compiledCountFlow.value = 0
                } else {
                    snapshot = Snapshot(mapped, count, channel)
                    _compiledCountFlow.value = count
                }
            }.onFailure {
                snapshot = Snapshot(null, 0, null)
                _compiledCountFlow.value = 0
            }
            runCatching { oldChannel?.close() }
        }
    }

    /**
     * Checks whether [domain] or any parent domain (e.g. `a.b.tracker.com` -> `b.tracker.com` -> `tracker.com`)
     * exists in the memory-mapped sorted domain table using zero-allocation UTF-8 binary search.
     */
    fun findMatchingDomain(domain: String): String? {
        val snap = snapshot
        val buf = snap.buffer ?: return null
        val count = snap.count
        if (count <= 0) return null

        val clean = domain.trim().trimEnd('.').lowercase()
        if (clean.isEmpty()) return null
        val queryBytes = clean.toByteArray(StandardCharsets.UTF_8)

        var startIdx = 0
        while (startIdx < queryBytes.size) {
            if (binarySearchBytes(buf, count, queryBytes, startIdx, queryBytes.size)) {
                return if (startIdx == 0) clean else String(queryBytes, startIdx, queryBytes.size - startIdx, StandardCharsets.UTF_8)
            }
            var dotIdx = -1
            for (i in startIdx until queryBytes.size) {
                if (queryBytes[i] == '.'.code.toByte()) {
                    dotIdx = i
                    break
                }
            }
            if (dotIdx == -1 || dotIdx + 1 >= queryBytes.size) break
            startIdx = dotIdx + 1
        }
        return null
    }

    private fun binarySearchBytes(
        buf: MappedByteBuffer,
        count: Int,
        query: ByteArray,
        qStart: Int,
        qEnd: Int
    ): Boolean {
        var low = 0
        var high = count - 1
        val qLen = qEnd - qStart

        while (low <= high) {
            val mid = (low + high) ushr 1
            val offsetPos = HEADER_SIZE + (mid * 4)
            val entryStart = buf.getInt(offsetPos)
            val entryEnd = buf.getInt(offsetPos + 4)
            val entryLen = entryEnd - entryStart
            val minLen = if (entryLen < qLen) entryLen else qLen

            var cmp = 0
            for (i in 0 until minLen) {
                val a = buf.get(entryStart + i).toInt() and 0xFF
                val b = query[qStart + i].toInt() and 0xFF
                if (a != b) {
                    cmp = a - b
                    break
                }
            }
            if (cmp == 0) {
                cmp = entryLen - qLen
            }

            if (cmp < 0) {
                low = mid + 1
            } else if (cmp > 0) {
                high = mid - 1
            } else {
                return true
            }
        }
        return false
    }

    /**
     * External k-way chunked merge-sort compiler that deduplicates & sorts 200,000+ domains
     * across multiple downloaded filter lists while bounding heap memory (< ~8 MB peak).
     */
    fun compileFromFiles(sourceFiles: List<File>): Int = synchronized(compileLock) {
        if (!storeDir.exists()) storeDir.mkdirs()
        val workDir = File(storeDir, "compile_tmp_${System.nanoTime()}")
        workDir.mkdirs()

        try {
            val chunkFiles = mutableListOf<File>()
            val chunkSet = TreeSet<String>()

            fun flushChunk() {
                if (chunkSet.isEmpty()) return
                val cf = File(workDir, "chunk_${chunkFiles.size}.txt")
                BufferedWriter(OutputStreamWriter(FileOutputStream(cf), StandardCharsets.UTF_8), 32768).use { writer ->
                    for (d in chunkSet) {
                        writer.write(d)
                        writer.newLine()
                    }
                }
                chunkSet.clear()
                chunkFiles.add(cf)
            }

            for (src in sourceFiles) {
                if (!src.isFile) continue
                BufferedReader(InputStreamReader(FileInputStream(src), StandardCharsets.UTF_8), 32768).use { reader ->
                    while (true) {
                        val line = reader.readLine() ?: break
                        val domain = line.trim()
                        if (domain.isNotEmpty()) {
                            chunkSet.add(domain)
                            if (chunkSet.size >= CHUNK_LIMIT) {
                                flushChunk()
                            }
                        }
                    }
                }
            }
            flushChunk()

            val offsetsTmp = File(workDir, "offsets.tmp")
            val stringsTmp = File(workDir, "strings.tmp")

            var uniqueCount = 0
            var stringBytesWritten = 0

            if (chunkFiles.isNotEmpty()) {
                val readers = chunkFiles.map { cf ->
                    BufferedReader(InputStreamReader(FileInputStream(cf), StandardCharsets.UTF_8), 16384)
                }
                val pq = PriorityQueue<ChunkHead>(readers.size) { a, b -> a.domain.compareTo(b.domain) }
                try {
                    readers.forEachIndexed { idx, r ->
                        val first = r.readLine()
                        if (first != null) pq.add(ChunkHead(first, idx))
                    }

                    var lastWritten: String? = null
                    DataOutputStream(BufferedOutputStream(FileOutputStream(offsetsTmp), 32768)).use { offOut ->
                        BufferedOutputStream(FileOutputStream(stringsTmp), 65536).use { strOut ->
                            while (pq.isNotEmpty()) {
                                val head = pq.poll()!!
                                val domain = head.domain
                                val next = readers[head.readerIdx].readLine()
                                if (next != null) {
                                    pq.add(ChunkHead(next, head.readerIdx))
                                }

                                if (domain != lastWritten) {
                                    val bytes = domain.toByteArray(StandardCharsets.UTF_8)
                                    offOut.writeInt(stringBytesWritten)
                                    strOut.write(bytes)
                                    stringBytesWritten += bytes.size
                                    uniqueCount++
                                    lastWritten = domain
                                }
                            }
                            offOut.writeInt(stringBytesWritten)
                        }
                    }
                } finally {
                    readers.forEach { runCatching { it.close() } }
                }
            }

            val outTmp = File(storeDir, "$COMPILED_FILE_NAME.tmp")
            val dataStartOffset = HEADER_SIZE + (uniqueCount + 1) * 4
            DataOutputStream(BufferedOutputStream(FileOutputStream(outTmp), 65536)).use { out ->
                out.writeInt(MAGIC)
                out.writeInt(VERSION)
                out.writeInt(uniqueCount)
                out.writeInt(0)

                if (uniqueCount == 0) {
                    out.writeInt(dataStartOffset)
                } else {
                    java.io.DataInputStream(java.io.BufferedInputStream(FileInputStream(offsetsTmp), 32768)).use { offIn ->
                        for (i in 0..uniqueCount) {
                            val rel = offIn.readInt()
                            out.writeInt(dataStartOffset + rel)
                        }
                    }
                    FileInputStream(stringsTmp).use { strIn ->
                        val copyBuf = ByteArray(32768)
                        while (true) {
                            val r = strIn.read(copyBuf)
                            if (r <= 0) break
                            out.write(copyBuf, 0, r)
                        }
                    }
                }
            }

            synchronized(lock) {
                val oldChannel = snapshot.channel
                snapshot = Snapshot(null, 0, null)
                runCatching { oldChannel?.close() }
                if (compiledFile.exists()) compiledFile.delete()
                if (!outTmp.renameTo(compiledFile)) {
                    outTmp.copyTo(compiledFile, overwrite = true)
                    outTmp.delete()
                }
            }
            reload()
            return@synchronized uniqueCount
        } finally {
            workDir.deleteRecursively()
        }
    }

    override fun close() {
        synchronized(lock) {
            val oldChannel = snapshot.channel
            snapshot = Snapshot(null, 0, null)
            _compiledCountFlow.value = 0
            runCatching { oldChannel?.close() }
        }
    }

    private data class ChunkHead(val domain: String, val readerIdx: Int)

    companion object {
        private const val MAGIC = 0x4C43464C // "LCFL"
        private const val VERSION = 1
        private const val HEADER_SIZE = 16
        private const val CHUNK_LIMIT = 35_000
        private const val COMPILED_FILE_NAME = "compiled_filter_lists.bin"
        private const val CACHE_DIR_NAME = "filter_cache"
    }
}
