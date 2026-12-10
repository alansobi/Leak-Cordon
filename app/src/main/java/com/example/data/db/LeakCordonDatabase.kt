package com.example.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        AppRuleEntity::class,
        DnsLogEntity::class,
        CustomDomainRuleEntity::class,
        SanitizedLinkEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class LeakCordonDatabase : RoomDatabase() {
    abstract fun leakCordonDao(): LeakCordonDao

    companion object {
        @Volatile
        private var INSTANCE: LeakCordonDatabase? = null

        fun getInstance(context: Context): LeakCordonDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    LeakCordonDatabase::class.java,
                    "leak_cordon_local.db"
                ).build().also { INSTANCE = it }
            }
        }
    }
}
