package com.example.ui.util

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.util.LruCache
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

/**
 * Thread-safe, memory-bounded LRU icon cache that decodes and downscales
 * app icons on a bounded IO dispatcher so LazyColumn scrolling never blocks
 * the UI thread with PackageManager Binder IPC or Bitmap allocations.
 */
object AppIconCache {

    private const val MAX_ICON_PX = 96

    @OptIn(ExperimentalCoroutinesApi::class)
    private val iconDispatcher = Dispatchers.IO.limitedParallelism(3)

    private val cache = LruCache<String, ImageBitmap>(220)
    private val missingPackages = ConcurrentHashMap.newKeySet<String>()

    fun getCached(packageName: String): ImageBitmap? {
        if (packageName.isBlank() || packageName == "system" || packageName == "probe.local") {
            return null
        }
        return cache.get(packageName)
    }

    suspend fun loadOrGet(context: Context, packageName: String): ImageBitmap? {
        if (packageName.isBlank() || packageName == "system" || packageName == "probe.local") {
            return null
        }
        cache.get(packageName)?.let { return it }
        if (packageName in missingPackages) return null

        return withContext(iconDispatcher) {
            cache.get(packageName)?.let { return@withContext it }
            val loaded = runCatching {
                val drawable = context.packageManager.getApplicationIcon(packageName)
                drawableToScaledBitmap(drawable)
            }.getOrNull()

            if (loaded != null) {
                cache.put(packageName, loaded)
            } else {
                missingPackages.add(packageName)
            }
            loaded
        }
    }

    suspend fun prewarm(context: Context, packageNames: List<String>, maxCount: Int = 60) {
        if (packageNames.isEmpty()) return
        withContext(iconDispatcher) {
            var loadedCount = 0
            for (pkg in packageNames) {
                if (loadedCount >= maxCount) break
                if (pkg.isBlank() || pkg == "system" || pkg == "probe.local") continue
                if (cache.get(pkg) != null || pkg in missingPackages) continue
                val bmp = runCatching {
                    val drawable = context.packageManager.getApplicationIcon(pkg)
                    drawableToScaledBitmap(drawable)
                }.getOrNull()
                if (bmp != null) {
                    cache.put(pkg, bmp)
                    loadedCount++
                } else {
                    missingPackages.add(pkg)
                }
            }
        }
    }

    private fun drawableToScaledBitmap(drawable: Drawable): ImageBitmap {
        if (drawable is BitmapDrawable && drawable.bitmap != null) {
            val bmp = drawable.bitmap
            if (bmp.width <= MAX_ICON_PX && bmp.height <= MAX_ICON_PX) {
                return bmp.asImageBitmap()
            }
            val scaled = Bitmap.createScaledBitmap(bmp, MAX_ICON_PX, MAX_ICON_PX, true)
            return scaled.asImageBitmap()
        }
        val width = drawable.intrinsicWidth.coerceIn(48, MAX_ICON_PX)
        val height = drawable.intrinsicHeight.coerceIn(48, MAX_ICON_PX)
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        return bitmap.asImageBitmap()
    }
}

@Composable
fun rememberAppIconBitmap(packageName: String): ImageBitmap? {
    val context = LocalContext.current
    var bitmap by remember(packageName) {
        mutableStateOf(AppIconCache.getCached(packageName))
    }
    LaunchedEffect(packageName) {
        if (bitmap == null) {
            bitmap = AppIconCache.loadOrGet(context.applicationContext, packageName)
        }
    }
    return bitmap
}
