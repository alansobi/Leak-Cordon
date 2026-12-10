package com.example.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "sanitized_links")
data class SanitizedLinkEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val originalUrl: String,
    val cleanUrl: String,
    val strippedParams: String,
    val strippedCount: Int,
    val timestamp: Long = System.currentTimeMillis()
)
