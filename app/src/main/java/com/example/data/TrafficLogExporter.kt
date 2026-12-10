package com.example.data

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import com.example.engine.DnsPacketParser
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class ExportedFileInfo(
    val fileName: String,
    val displayLocation: String,
    val exportedCount: Int
)

object TrafficLogExporter {

    private val fileTimestampFormat = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US)
    private val isoTimestampFormat = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSZ", Locale.US)

    fun exportCsvToDownloads(context: Context, logs: List<TrafficLogEntity>): Result<ExportedFileInfo> =
        runCatching {
            val fileName = "leak_cordon_logs_${fileTimestampFormat.format(Date())}.csv"
            val csvBytes = buildCsvContent(logs).toByteArray(StandardCharsets.UTF_8)
            val location = writeBytesToDownloads(
                context = context,
                fileName = fileName,
                mimeType = "text/csv",
                bytes = csvBytes
            )
            ExportedFileInfo(fileName, location, logs.size)
        }

    fun exportPcapToDownloads(context: Context, logs: List<TrafficLogEntity>): Result<ExportedFileInfo> =
        runCatching {
            val fileName = "leak_cordon_capture_${fileTimestampFormat.format(Date())}.pcap"
            val pcapBytes = buildPcapBytes(logs)
            val location = writeBytesToDownloads(
                context = context,
                fileName = fileName,
                mimeType = "application/vnd.tcpdump.pcap",
                bytes = pcapBytes
            )
            ExportedFileInfo(fileName, location, logs.size)
        }

    fun buildCsvContent(logs: List<TrafficLogEntity>): String {
        val sb = StringBuilder()
        sb.appendLine("id,timestamp_epoch_ms,timestamp_iso,app_name,package_name,domain,query_type,is_blocked,block_reason")
        logs.forEach { log ->
            val iso = isoTimestampFormat.format(Date(log.timestamp))
            sb.append(log.id).append(',')
                .append(log.timestamp).append(',')
                .append(csvEscape(iso)).append(',')
                .append(csvEscape(log.appName)).append(',')
                .append(csvEscape(log.packageName)).append(',')
                .append(csvEscape(log.domain)).append(',')
                .append(csvEscape(log.queryType)).append(',')
                .append(log.isBlocked).append(',')
                .append(csvEscape(log.blockReason))
                .append('\n')
        }
        return sb.toString()
    }

    /**
     * Builds a valid libpcap (LINKTYPE_ETHERNET = 1) binary capture containing synthetic
     * Ethernet + IPv4 + UDP + DNS frames reconstructed from local TrafficLogEntity entries.
     */
    fun buildPcapBytes(logs: List<TrafficLogEntity>): ByteArray {
        val out = ByteArrayOutputStream()

        // 24-byte libpcap global header (little-endian magic 0xA1B2C3D4)
        val globalHeader = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0xA1B2C3D4.toInt())
            putShort(2.toShort()) // version_major
            putShort(4.toShort()) // version_minor
            putInt(0)             // thiszone
            putInt(0)             // sigfigs
            putInt(65535)         // snaplen
            putInt(1)             // network = LINKTYPE_ETHERNET
        }.array()
        out.write(globalHeader)

        // Minimal 14-byte Ethernet header (EtherType 0x0800 IPv4)
        val ethHeader = byteArrayOf(
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x08, 0x00
        )

        logs.forEachIndexed { index, log ->
            val qTypeCode = when (log.queryType.uppercase()) {
                "AAAA" -> 28
                "CNAME" -> 5
                "TXT" -> 16
                "HTTPS" -> 65
                else -> 1
            }
            val safeDomain = if (log.domain.contains('.')) log.domain else "${log.domain}.local"
            val ipPacket = DnsPacketParser.buildTestIpv4UdpDnsQuery(
                domain = safeDomain,
                qType = qTypeCode,
                transactionId = (index + 1) and 0xFFFF
            )
            val frame = ByteArray(ethHeader.size + ipPacket.size)
            System.arraycopy(ethHeader, 0, frame, 0, ethHeader.size)
            System.arraycopy(ipPacket, 0, frame, ethHeader.size, ipPacket.size)

            val tsSec = (log.timestamp / 1000L).toInt()
            val tsUsec = ((log.timestamp % 1000L) * 1000L).toInt()

            val pktHeader = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(tsSec)
                putInt(tsUsec)
                putInt(frame.size)
                putInt(frame.size)
            }.array()
            out.write(pktHeader)
            out.write(frame)
        }

        return out.toByteArray()
    }

    private fun csvEscape(value: String): String {
        val escaped = value.replace("\"", "\"\"")
        return "\"$escaped\""
    }

    private fun writeBytesToDownloads(
        context: Context,
        fileName: String,
        mimeType: String,
        bytes: ByteArray
    ): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = context.contentResolver
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                put(MediaStore.Downloads.MIME_TYPE, mimeType)
                put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/LeakCordon")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: error("Unable to create Downloads entry")
            resolver.openOutputStream(uri)?.use { stream ->
                stream.write(bytes)
                stream.flush()
            } ?: error("Unable to open output stream for Downloads")

            values.clear()
            values.put(MediaStore.Downloads.IS_PENDING, 0)
            resolver.update(uri, values, null, null)
            return "Downloads/LeakCordon/$fileName"
        } else {
            val dir = File(
                context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: context.filesDir,
                "LeakCordon"
            )
            if (!dir.exists()) dir.mkdirs()
            val file = File(dir, fileName)
            file.writeBytes(bytes)
            return file.absolutePath
        }
    }
}
