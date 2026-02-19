package com.safetychecker.app.checker

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import com.safetychecker.app.model.*
import java.net.Inet6Address
import java.net.NetworkInterface

class NetworkStackChecker : BaseChecker {
    override val category = CheckCategory.NETWORK_STACK

    override suspend fun runChecks(context: Context): CategoryResult {
        val items = mutableListOf<CheckItem>()
        items.add(checkVpnActive(context))
        items.add(checkProxySettings())
        items.add(checkDnsServers())
        items.add(checkNetworkInterfaces())
        items.add(checkConnectionType(context))
        items.add(checkMtu())
        items.add(checkIpv6Leak(context))
        items.add(checkDnsLeak(context))
        items.add(checkTcpFingerprint())
        return CategoryResult(category = category, items = items)
    }

    private fun checkVpnActive(context: Context): CheckItem {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val activeNetwork = cm.activeNetwork
            val caps = cm.getNetworkCapabilities(activeNetwork)
            val hasVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            return if (hasVpn) {
                CheckItem("VPN Active", CheckStatus.WARNING, "A VPN connection is active")
            } else {
                CheckItem("VPN Active", CheckStatus.OK, "No VPN detected on active network")
            }
        } else {
            val hasVpnInterface = try {
                NetworkInterface.getNetworkInterfaces()?.toList()?.any {
                    it.name.startsWith("tun") || it.name.startsWith("ppp") || it.name.startsWith("tap")
                } == true
            } catch (e: Exception) { false }
            return if (hasVpnInterface) {
                CheckItem("VPN Active", CheckStatus.WARNING, "VPN interface detected")
            } else {
                CheckItem("VPN Active", CheckStatus.OK, "No VPN interface detected")
            }
        }
    }

    private fun checkProxySettings(): CheckItem {
        val proxyHost = System.getProperty("http.proxyHost")
        val proxyPort = System.getProperty("http.proxyPort")
        val httpsProxyHost = System.getProperty("https.proxyHost")
        return if (!proxyHost.isNullOrEmpty() || !httpsProxyHost.isNullOrEmpty()) {
            CheckItem("Proxy Settings", CheckStatus.WARNING, "Proxy configured: HTTP=$proxyHost:$proxyPort, HTTPS=$httpsProxyHost")
        } else {
            CheckItem("Proxy Settings", CheckStatus.OK, "No proxy configured")
        }
    }

    private fun checkDnsServers(): CheckItem {
        val dns1 = executeCommand("getprop net.dns1")
        val dns2 = executeCommand("getprop net.dns2")
        val dnsInfo = listOfNotNull(
            dns1?.let { "DNS1: $it" },
            dns2?.let { "DNS2: $it" }
        ).ifEmpty { listOf("Could not read DNS properties") }
        return CheckItem("DNS Servers", CheckStatus.OK, dnsInfo.joinToString(", "))
    }

    private fun checkNetworkInterfaces(): CheckItem {
        return try {
            val interfaces = NetworkInterface.getNetworkInterfaces()?.toList() ?: emptyList()
            val ifNames = interfaces.map { "${it.name} (${if (it.isUp) "UP" else "DOWN"})" }
            val vpnInterfaces = interfaces.filter {
                it.name.startsWith("tun") || it.name.startsWith("ppp") || it.name.startsWith("tap")
            }
            if (vpnInterfaces.isNotEmpty()) {
                CheckItem("Network Interfaces", CheckStatus.WARNING,
                    "VPN interfaces: ${vpnInterfaces.map { it.name }.joinToString()}\nAll: ${ifNames.joinToString()}")
            } else {
                CheckItem("Network Interfaces", CheckStatus.OK, "Interfaces: ${ifNames.joinToString()}")
            }
        } catch (e: Exception) {
            CheckItem("Network Interfaces", CheckStatus.WARNING, "Could not enumerate: ${e.message}")
        }
    }

    @Suppress("DEPRECATION")
    private fun checkConnectionType(context: Context): CheckItem {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val network = cm.activeNetwork
            val caps = cm.getNetworkCapabilities(network)
            val type = when {
                caps == null -> "No active network"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WiFi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Mobile/Cellular"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
                else -> "Other"
            }
            return CheckItem("Connection Type", CheckStatus.OK, "Active connection: $type")
        } else {
            val networkInfo = cm.activeNetworkInfo
            val type = networkInfo?.typeName ?: "None"
            return CheckItem("Connection Type", CheckStatus.OK, "Active connection: $type")
        }
    }

    private fun checkMtu(): CheckItem {
        return try {
            val interfaces = NetworkInterface.getNetworkInterfaces()?.toList() ?: emptyList()
            val activeInterfaces = interfaces.filter { it.isUp && !it.isLoopback && it.mtu > 0 }
            val mtuInfo = activeInterfaces.map { "${it.name}: MTU=${it.mtu}" }
            val lowMtu = activeInterfaces.filter { it.mtu < 1500 }
            if (lowMtu.isNotEmpty()) {
                CheckItem("MTU Check", CheckStatus.WARNING,
                    "Low MTU detected (VPN tunnel indicator):\n${lowMtu.map { "${it.name}: MTU=${it.mtu}" }.joinToString("\n")}\nAll: ${mtuInfo.joinToString(", ")}")
            } else if (activeInterfaces.isEmpty()) {
                CheckItem("MTU Check", CheckStatus.WARNING, "No active network interfaces found")
            } else {
                CheckItem("MTU Check", CheckStatus.OK, "MTU values normal: ${mtuInfo.joinToString(", ")}")
            }
        } catch (e: Exception) {
            CheckItem("MTU Check", CheckStatus.WARNING, "Could not read MTU: ${e.message}")
        }
    }

    private fun checkIpv6Leak(context: Context): CheckItem {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val hasVpn = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val caps = cm.getNetworkCapabilities(cm.activeNetwork)
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            } else {
                NetworkInterface.getNetworkInterfaces()?.toList()?.any {
                    it.name.startsWith("tun") || it.name.startsWith("ppp")
                } == true
            }

            val interfaces = NetworkInterface.getNetworkInterfaces()?.toList() ?: emptyList()
            val ipv6Addresses = mutableListOf<String>()
            for (iface in interfaces) {
                if (!iface.isUp || iface.isLoopback) continue
                for (addr in iface.inetAddresses) {
                    if (addr is Inet6Address && !addr.isLinkLocalAddress && !addr.isLoopbackAddress) {
                        ipv6Addresses.add("${iface.name}: ${addr.hostAddress}")
                    }
                }
            }

            when {
                hasVpn && ipv6Addresses.isNotEmpty() ->
                    CheckItem("IPv6 Leak", CheckStatus.WARNING,
                        "VPN active but IPv6 addresses found (potential leak):\n${ipv6Addresses.joinToString("\n")}")
                ipv6Addresses.isNotEmpty() ->
                    CheckItem("IPv6 Leak", CheckStatus.OK,
                        "IPv6 addresses (no VPN): ${ipv6Addresses.joinToString(", ")}")
                else ->
                    CheckItem("IPv6 Leak", CheckStatus.OK, "No global IPv6 addresses detected")
            }
        } catch (e: Exception) {
            CheckItem("IPv6 Leak", CheckStatus.WARNING, "Could not check IPv6: ${e.message}")
        }
    }

    private fun checkDnsLeak(context: Context): CheckItem {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val hasVpn = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val caps = cm.getNetworkCapabilities(cm.activeNetwork)
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            } else {
                false
            }

            val dns1 = executeCommand("getprop net.dns1") ?: ""
            val dns2 = executeCommand("getprop net.dns2") ?: ""
            val privateDns = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                executeCommand("getprop net.dns.tls_hostname") ?: "N/A"
            } else "N/A"

            val publicDnsServers = listOf(
                "8.8.8.8", "8.8.4.4",         // Google
                "1.1.1.1", "1.0.0.1",         // Cloudflare
                "9.9.9.9", "149.112.112.112", // Quad9
                "208.67.222.222", "208.67.220.220" // OpenDNS
            )
            val dnsServers = listOfNotNull(dns1.ifEmpty { null }, dns2.ifEmpty { null })
            val isPublicDns = dnsServers.any { it in publicDnsServers }

            val details = StringBuilder()
            details.appendLine("DNS1: ${dns1.ifEmpty { "N/A" }}")
            details.appendLine("DNS2: ${dns2.ifEmpty { "N/A" }}")
            details.appendLine("Private DNS: $privateDns")

            when {
                hasVpn && dnsServers.isNotEmpty() && !isPublicDns ->
                    CheckItem("DNS Leak", CheckStatus.WARNING,
                        "VPN active but DNS servers appear to be ISP (potential leak)\n$details")
                hasVpn && isPublicDns ->
                    CheckItem("DNS Leak", CheckStatus.OK,
                        "VPN active, DNS uses public resolver\n$details")
                else ->
                    CheckItem("DNS Leak", CheckStatus.OK, details.toString().trim())
            }
        } catch (e: Exception) {
            CheckItem("DNS Leak", CheckStatus.WARNING, "Could not check DNS: ${e.message}")
        }
    }

    private fun checkTcpFingerprint(): CheckItem {
        return try {
            // Read TCP parameters from /proc
            val defaultTtl = readFileContent("/proc/sys/net/ipv4/ip_default_ttl")?.trim() ?: "N/A"
            val tcpWindowScaling = readFileContent("/proc/sys/net/ipv4/tcp_window_scaling")?.trim() ?: "N/A"
            val tcpSack = readFileContent("/proc/sys/net/ipv4/tcp_sack")?.trim() ?: "N/A"
            val tcpTimestamps = readFileContent("/proc/sys/net/ipv4/tcp_timestamps")?.trim() ?: "N/A"
            val tcpRmem = readFileContent("/proc/sys/net/ipv4/tcp_rmem")?.trim() ?: "N/A"
            val tcpWmem = readFileContent("/proc/sys/net/ipv4/tcp_wmem")?.trim() ?: "N/A"

            val details = StringBuilder()
            details.appendLine("Default TTL: $defaultTtl")
            details.appendLine("Window Scaling: $tcpWindowScaling")
            details.appendLine("TCP SACK: $tcpSack")
            details.appendLine("TCP Timestamps: $tcpTimestamps")
            details.appendLine("TCP rmem: $tcpRmem")
            details.appendLine("TCP wmem: $tcpWmem")

            // Android typically has TTL=64, Linux servers often have TTL=64 too but
            // proxies/VPNs might show different TTL patterns
            val suspicious = mutableListOf<String>()
            val ttlInt = defaultTtl.toIntOrNull()
            if (ttlInt != null && ttlInt != 64) {
                suspicious.add("Non-standard TTL=$ttlInt (expected 64 for Android)")
            }

            val status = if (suspicious.isNotEmpty()) CheckStatus.WARNING else CheckStatus.OK
            CheckItem("TCP/IP Stack", status,
                if (suspicious.isNotEmpty()) "Anomalies: ${suspicious.joinToString()}\n$details"
                else details.toString().trim())
        } catch (e: Exception) {
            CheckItem("TCP/IP Stack", CheckStatus.WARNING, "Could not read TCP params: ${e.message}")
        }
    }
}
