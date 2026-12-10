package com.example.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "custom_domain_rules")
data class CustomDomainRuleEntity(
    @PrimaryKey val domain: String,
    val ruleType: String, // "BLOCK" or "ALLOW"
    val category: String = "Custom",
    val createdAt: Long = System.currentTimeMillis()
)
