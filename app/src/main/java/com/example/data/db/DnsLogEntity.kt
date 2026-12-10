package com.example.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "dns_logs")
data class DnsLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val domain: String,
    val category: String,
    val action: String, // "BLOCKED", "ALLOWED", "BYPASSED"
    val packageName: String,
    val queryType: String = "A",
    val timestamp: Long = System.currentTimeMillis()
)
