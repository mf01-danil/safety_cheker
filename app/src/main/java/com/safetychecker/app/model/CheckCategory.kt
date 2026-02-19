package com.safetychecker.app.model

enum class CheckCategory(val displayName: String, val iconName: String) {
    ROOT_DETECTION("Root / Jailbreak", "Security"),
    EMULATOR_DETECTION("Emulator / Virtualization", "Devices"),
    HARDWARE_FINGERPRINT("Hardware Fingerprint", "Fingerprint"),
    ENVIRONMENT_ANALYSIS("Environment Analysis", "Apps"),
    BEHAVIORAL_BIOMETRICS("Behavioral Biometrics", "Sensors"),
    NETWORK_STACK("Network Stack", "Wifi")
}
