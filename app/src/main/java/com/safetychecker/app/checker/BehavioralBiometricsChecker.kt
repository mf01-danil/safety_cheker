package com.safetychecker.app.checker

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import com.safetychecker.app.model.*
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume

class BehavioralBiometricsChecker : BaseChecker {
    override val category = CheckCategory.BEHAVIORAL_BIOMETRICS

    override suspend fun runChecks(context: Context): CategoryResult {
        val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as SensorManager
        val items = mutableListOf<CheckItem>()
        items.add(checkSensor(sensorManager, Sensor.TYPE_ACCELEROMETER, "Accelerometer"))
        items.add(checkSensor(sensorManager, Sensor.TYPE_GYROSCOPE, "Gyroscope"))
        items.add(checkMultitouch(context))
        items.add(checkSensorCount(sensorManager))
        return CategoryResult(category = category, items = items)
    }

    private suspend fun checkSensor(
        sensorManager: SensorManager,
        sensorType: Int,
        sensorName: String
    ): CheckItem {
        val sensor = sensorManager.getDefaultSensor(sensorType)
        if (sensor == null) {
            return CheckItem(sensorName, CheckStatus.WARNING, "$sensorName sensor not available")
        }

        val samples = mutableListOf<FloatArray>()
        val collected = withTimeoutOrNull(2000L) {
            suspendCancellableCoroutine { continuation ->
                val listener = object : SensorEventListener {
                    var count = 0
                    override fun onSensorChanged(event: SensorEvent) {
                        samples.add(event.values.copyOf())
                        count++
                        if (count >= 5) {
                            sensorManager.unregisterListener(this)
                            if (continuation.isActive) continuation.resume(true)
                        }
                    }
                    override fun onAccuracyChanged(s: Sensor?, accuracy: Int) {}
                }
                sensorManager.registerListener(listener, sensor, SensorManager.SENSOR_DELAY_NORMAL)
                continuation.invokeOnCancellation {
                    sensorManager.unregisterListener(listener)
                }
            }
        }

        if (collected != true || samples.isEmpty()) {
            return CheckItem(sensorName, CheckStatus.WARNING, "$sensorName: no data received (sensor may be dead)")
        }

        val allSame = samples.all { it.contentEquals(samples[0]) }
        val lastValues = samples.last().joinToString(", ") { "%.4f".format(it) }

        return if (allSame) {
            CheckItem(sensorName, CheckStatus.WARNING, "$sensorName data is constant: [$lastValues] (possibly emulated)")
        } else {
            CheckItem(sensorName, CheckStatus.OK, "$sensorName active, last reading: [$lastValues]")
        }
    }

    private fun checkMultitouch(context: Context): CheckItem {
        val pm = context.packageManager
        val hasMultitouch = pm.hasSystemFeature(PackageManager.FEATURE_TOUCHSCREEN_MULTITOUCH)
        val hasDistinct = pm.hasSystemFeature(PackageManager.FEATURE_TOUCHSCREEN_MULTITOUCH_DISTINCT)
        return if (hasMultitouch) {
            CheckItem("Multitouch", CheckStatus.OK, "Multitouch supported (distinct: $hasDistinct)")
        } else {
            CheckItem("Multitouch", CheckStatus.WARNING, "Multitouch NOT supported (possible emulator)")
        }
    }

    private fun checkSensorCount(sensorManager: SensorManager): CheckItem {
        val allSensors = sensorManager.getSensorList(Sensor.TYPE_ALL)
        val count = allSensors.size
        val status = when {
            count < 3 -> CheckStatus.DANGER
            count < 5 -> CheckStatus.WARNING
            else -> CheckStatus.OK
        }
        return CheckItem("Sensor Count", status,
            "Total sensors: $count" + if (count < 10) " (low count, possible emulator)" else " (normal)")
    }
}
