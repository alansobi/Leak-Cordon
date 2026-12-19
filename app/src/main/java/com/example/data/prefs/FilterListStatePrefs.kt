package com.example.data.prefs

import android.content.Context

/**
 * Synchronous SharedPreferences persistence for remote filter list toggle states so
 * ON/OFF selections survive background syncs, DB migrations, and app restarts reliably.
 */
class FilterListStatePrefs(context: Context) {

    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun hasEnabledState(id: String): Boolean = prefs.contains(keyFor(id))

    fun isEnabled(id: String, defaultValue: Boolean): Boolean =
        prefs.getBoolean(keyFor(id), defaultValue)

    fun setEnabled(id: String, enabled: Boolean) {
        prefs.edit().putBoolean(keyFor(id), enabled).apply()
    }

    fun remove(id: String) {
        prefs.edit().remove(keyFor(id)).apply()
    }

    private fun keyFor(id: String): String = "enabled_$id"

    companion object {
        private const val PREFS_NAME = "leak_cordon_filter_list_prefs"
    }
}
