package com.raros.vpn.engine

import android.net.VpnService
import android.util.Log
import com.raros.data.model.DnsFaultType
import com.raros.service.LagState
import com.raros.util.ByteUtils
import com.raros.vpn.manipulation.DisconnectScheduler
import com.raros.vpn.manipulation.ManipulationPipeline
import com.raros.vpn.nat.TcpSession
import com.raros.vpn.nat.TcpSessionManager
import com.raros.vpn.nat.TcpState
import com.raros.vpn.nat.UdpSessionManager
import com.raros.vpn.packet.IpFragmentReassembler
import com.raros.vpn.packet.IpHeader
import com.raros.vpn.packet.IpPacket
import com.raros.vpn.packet.TcpHeader
import com.raros.vpn.VpnConfig
import kotlinx.coroutines.*
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

class PacketProcessor(
    private val tcpSessionManager: TcpSessionManager,
    private val udpSessionManager: UdpSessionManager,
    private val pipeline: ManipulationPipeline,
    private val tunOutput: FileOutputStream,
    private val vpnService: VpnService,
    private val disconnectScheduler: DisconnectScheduler? = null,
    private val dnsFaultType: DnsFaultType = DnsFaultType.NONE,
    private val dnsHijackIp: String = "1.2.3.4",
) {
    private val tunLock = Any()
    private val totalBytesSent = AtomicLong(0)
    private val totalBytesReceived = AtomicLong(0)
    private val totalPacketsSent = AtomicLong(0)
    private val totalPacketsReceived = AtomicLong(0)

    // Hold & Burst (Freeze)
    private val freezeQueue = ConcurrentLinkedQueue<ByteArray>()
    private val freezeScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var freezeWatcherStarted = false

    private val outgoingExecutor = java.util.concurrent.Executors.newFixedThreadPool(4) { r ->
        Thread(r, "NL-Outgoing").apply { isDaemon = true }
    }
    private val connectExecutor = java.util.concurrent.Executors.newCachedThreadPool { r ->
        Thread(r, "NL-Connect").apply { isDaemon = true }
    }
    private val udpExecutor = java.util.concurrent.Executors.newCachedThreadPool { r ->
        Thread(r, "NL-UDP").apply { isDaemon = true }
    }
    private val icmpExecutor = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "NL-ICMP").apply { isDaemon = true }
    }
    private val dnsExecutor = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "NL-DNS").apply { isDaemon = true }
    }

    private val pendingData = java.util.concurrent.ConcurrentHashMap<Long, ByteArray>()
    private val fragmentReassembler = IpFragmentReassembler()

    private val isDisconnected: Boolean get() = disconnectScheduler?.isDisconnected == true
    private val isPaused: Boolean get() = com.raros.service.VpnStateHolder.isPaused.value

    init {
        startFreezeWatcher()
    }

    private fun startFreezeWatcher() {
        if (freezeWatcherStarted) return
        freezeWatcherStarted = true
        freezeScope.launch {
            LagState.freezeActive.collect { active ->
                Log.d("FREEZE", "freezeActive changed: $active, queue=${freezeQueue.size}")
                if (!active) {
                    flushFreezeQueue()
                }
            }
        }
    }

    private fun flushFreezeQueue() {
        synchronized(tunLock) {
            var count = 0
            while (true) {
                val pkt = freezeQueue.poll() ?: break
                try {
                    writeToTunFragmented(pkt)
                    count++
                } catch (_: Exception) {}
            }
            if (count > 0) Log.d("FREEZE", "Flushed $count packets")
        }
    }

    private fun enqueueOrWrite(data: ByteArray) {
    if (LagState.freezeActive.value) {
        freezeQueue.add(data)
        Log.d("FREEZE", "Enqueued packet, queue=${freezeQueue.size}")
        try {
            android.os.Handler(android.os.Looper.getMainLooper()).post {
                android.widget.Toast.makeText(
                    vpnService.applicationContext,
                    "Enqueued: ${freezeQueue.size}",
                    android.widget.Toast.LENGTH_SHORT
                ).show()
            }
        } catch (_: Exception) {}
    } else {
        writeToTunFragmented(data)
    }
    }
    fun processPacket(data: ByteArray, length: Int) {
        val reassembled = fragmentReassembler.process(data, length) ?: return
        val packet = IpPacket.parse(reassembled)
        if (packet == null) {
            Log.w(TAG, "Failed to parse packet, length=$length")
            return
        }
        val ip = packet.ipHeader
        if (isDisconnected) return
        if (isPaused) return
        when {
            ip.isTcp -> handleTcp(packet)
            ip.isUdp -> handleUdp(packet)
            ip.protocol == 1 -> handleIcmp(packet)
        }
    }

    private fun handleTcp(packet: IpPacket) {
        val ip = packet.ipHeader
        val tcp = packet.tcpHeader ?: return

        if (tcp.isSyn && !tcp.isAck) {
            val existing = tcpSessionManager.getSession(
                ip.sourceAddressString, tcp.sourcePort,
                ip.destinationAddressString, tcp.destinationPort)
            if (existing != null && !existing.isClosed) return

            val session = tcpSessionManager.createSession(
                ip.sourceAddress, tcp.sourcePort,
                ip.destinationAddress, tcp.destinationPort,
                tcp.sequenceNumber)

            session.serverSeq = Random.nextInt(100000, Int.MAX_VALUE)

            try {
                connectExecutor.submit {
                    try {
                        val jitter = pipeline.calculateJitter(pipeline.jitterMs)
                        val synDelay = (pipeline.delayMs + jitter).coerceAtLeast(0).toLong()
                        if (synDelay > 0) Thread.sleep(synDelay)
                        sendSynAck(session, ip, tcp)
                        if (session.connectBlocking()) {
                            val pendingWriteData: ByteArray? = pendingData.remove(session.id)
                            if (pendingWriteData != null) {
                                synchronized(session.writeLock) {
                                    try {
                                        val wbuf = ByteBuffer.wrap(pendingWriteData)
                                        while (wbuf.hasRemaining()) session.channel?.write(wbuf)
                                    } catch (_: Exception) {}
                                }
                            }
                            relayUpstream(session)
                        } else {
                            pendingData.remove(session.id)
                            sendRstToSession(session)
                            tcpSessionManager.removeSession(session)
                        }
                    } catch (e: Exception) {
                        pendingData.remove(session.id)
                        sendRstToSession(session)
                        tcpSessionManager.removeSession(session)
                    }
                }
            } catch (_: java.util.concurrent.RejectedExecutionException) {
                sendRstToSession(session)
                tcpSessionManager.removeSession(session)
            }
            return
        }

        val session = tcpSessionManager.getSession(
            ip.sourceAddressString, tcp.sourcePort,
            ip.destinationAddressString, tcp.destinationPort)
        if (session == null || session.isClosed) {
            sendRst(ip, tcp)
            return
        }

        session.lastActivityTime = System.currentTimeMillis()

        if (tcp.isRst) {
            tcpSessionManager.removeSession(session)
            return
        }

        if (tcp.isFin) {
            val finPayloadSize = (ip.totalLength - ip.headerLength - tcp.headerLength).coerceAtLeast(0)
            val finPayload = if (finPayloadSize > 0) packet.payload else null
            val sessionKey = buildSessionKey(packet)
            outgoingExecutor.submit {
                if (finPayload != null && finPayload.isNotEmpty()) {
                    val ch = session.channel
                    if (ch != null && ch.isConnected && !session.isClosed) {
                        synchronized(session.writeLock) {
                            try {
                                val wbuf = ByteBuffer.wrap(finPayload)
                                while (wbuf.hasRemaining()) ch.write(wbuf)
                            } catch (_: Exception) {}
                        }
                    } else if (!session.isClosed) {
                        pendingData.compute(session.id) { _, existing ->
                            val totalSize = (existing?.size ?: 0) + finPayload.size
                            if (totalSize > MAX_PENDING_PER_SESSION) return@compute existing
                            if (existing != null) {
                                val combined = ByteArray(totalSize)
                                System.arraycopy(existing, 0, combined, 0, existing.size)
                                System.arraycopy(finPayload, 0, combined, existing.size, finPayload.size)
                                combined
                            } else finPayload.copyOf()
                        }
                    }
                }
                session.clientNextSeq = tcp.sequenceNumber + finPayloadSize + 1
                flushPipelineForSession(sessionKey)
                session.close()
                sendFinAck(session, ip, tcp)
                tcpSessionManager.removeSession(session)
            }
            return
        }

        val payloadSize = (ip.totalLength - ip.headerLength - tcp.headerLength).coerceAtLeast(0)
        if (payloadSize <= 0) return

        val newSeqEnd = tcp.sequenceNumber + payloadSize
        if ((newSeqEnd.toLong() and 0xFFFFFFFFL) <= (session.clientNextSeq.toLong() and 0xFFFFFFFFL)) return

        val tcpLost = pipeline.shouldDropTcpOutgoing()
        if (!tcpLost) {
            session.clientNextSeq = newSeqEnd
            sendAck(session, newSeqEnd, ip, tcp)
        }

        outgoingExecutor.submit {
            if (tcpLost || session.isClosed) return@submit
            val manipulated = pipeline.processOutgoing(packet)
            if (manipulated.isEmpty()) return@submit

            totalBytesSent.addAndGet(manipulated.sumOf { it.payload.size.toLong() })
            totalPacketsSent.addAndGet(manipulated.size.toLong())

            var wroteData = false
            for (p in manipulated) {
                if (session.isClosed) break
                val dataToSend = p.payload
                if (dataToSend.isEmpty()) continue
                val ch = session.channel
                if (ch != null && ch.isConnected && !session.isClosed) {
                    if (!wroteData) {
                        synchronized(session.writeLock) {
                            try {
                                val buf = ByteBuffer.wrap(dataToSend)
                                while (buf.hasRemaining()) ch.write(buf)
                            } catch (_: Exception) {}
                        }
                    }
                    wroteData = true
                } else if (!wroteData) {
                    pendingData.compute(session.id) { _, existing ->
                        val totalSize = (existing?.size ?: 0) + dataToSend.size
                        if (totalSize > MAX_PENDING_PER_SESSION) return@compute existing
                        if (existing != null) {
                            val combined = ByteArray(totalSize)
                            System.arraycopy(existing, 0, combined, 0, existing.size)
                            System.arraycopy(dataToSend, 0, combined, existing.size, dataToSend.size)
                            combined
                        } else dataToSend.copyOf()
                    }
                }
            }
        }
    }

    private fun relayUpstream(session: TcpSession) {
        val buf = ByteBuffer.allocate(VpnConfig.MTU - 40)
        val ch = session.channel ?: return
        try {
            while (!session.isClosed && ch.isOpen) {
                buf.clear()
                val bytesRead = ch.read(buf)
                if (bytesRead < 0) break
                if (bytesRead == 0) { Thread.sleep(1); continue }

                buf.flip()
                val data = ByteArray(bytesRead)
                buf.get(data)

                if (isDisconnected) continue
                if (isPaused) continue

                val responsePacket = buildTcpDataPacket(session, data, bytesRead)
                val manipulated = pipeline.processIncoming(responsePacket)

                if (manipulated.isNotEmpty()) {
                    totalBytesReceived.addAndGet(bytesRead.toLong())
                    totalPacketsReceived.incrementAndGet()
                }

                for (p in manipulated) {
                    if (session.isClosed) break
                    if (LagState.freezeActive.value) {
                        freezeQueue.add(p.rawBytes)
                        Log.d("FREEZE", "TCP enqueued, queue=${freezeQueue.size}")
                    } else {
                        writeToTun(p.rawBytes)
                    }
                }

                session.addAndGetServerSeq(bytesRead)
                session.lastActivityTime = System.currentTimeMillis()
            }
        } catch (_: Exception) {
        } finally {
            if (!session.isClosed) {
                sendFinToApp(session)
                tcpSessionManager.removeSession(session)
            }
        }
    }

    private fun handleUdp(packet: IpPacket) {
        val ip = packet.ipHeader
        val udp = packet.udpHeader ?: return
        if (isDisconnected) return
        if (isPaused) return

        val isDns = udp.destinationPort == 53
        val session = udpSessionManager.getOrCreateSession(
            ip.sourceAddress, udp.sourcePort,
            ip.destinationAddress, udp.destinationPort) ?: return

        if (isDns && dnsFaultType != DnsFaultType.NONE) {
            if (handleDnsFault(packet.payload, session)) return
        }

        if (isDns) {
            dnsExecutor.submit {
                try {
                    val delayMs = pipeline.delayMs
                    if (delayMs > 0) {
                        val jitter = pipeline.calculateJitter(pipeline.jitterMs)
                        val totalDelay = (delayMs + jitter).coerceAtLeast(0).toLong()
                        if (totalDelay > 0) Thread.sleep(totalDelay)
                    }
                    val ch = session.channel
                    if (ch != null && ch.isOpen) {
                        val payload = packet.payload
                        val buf = ByteBuffer.wrap(payload)
                        while (buf.hasRemaining()) ch.write(buf)
                        totalBytesSent.addAndGet(payload.size.toLong())
                        totalPacketsSent.incrementAndGet()
                    }
                } catch (_: Exception) {}
            }
            return
        }

        val delayMs = pipeline.delayMs
        udpExecutor.submit {
            try {
                val manipulated = pipeline.processOutgoing(packet)
                if (manipulated.isEmpty()) return@submit
                totalBytesSent.addAndGet(manipulated.sumOf { it.payload.size.toLong() })
                totalPacketsSent.addAndGet(manipulated.size.toLong())
                if (delayMs > 0) {
                    val jitter = pipeline.calculateJitter(pipeline.jitterMs)
                    val totalDelay = (delayMs + jitter).coerceAtLeast(0).toLong()
                    if (totalDelay > 0) Thread.sleep(totalDelay)
                }
                val ch = session.channel
                if (ch == null || !ch.isOpen) return@submit
                for (p in manipulated) {
                    try {
                        val buf = ByteBuffer.wrap(p.payload)
                        while (buf.hasRemaining()) ch.write(buf)
                    } catch (_: Exception) { break }
                }
            } catch (_: InterruptedException) {}
        }
    }

    private fun handleDnsFault(query: ByteArray, session: UdpSessionManager.UdpSession): Boolean {
        val dnsResponse = when (dnsFaultType) {
            DnsFaultType.TIMEOUT -> return true
            DnsFaultType.FAILURE -> DnsResponder.buildErrorResponse(query, DnsResponder.RCODE_SERVFAIL)
            DnsFaultType.HIJACK -> DnsResponder.buildHijackResponse(query, dnsHijackIp)
            DnsFaultType.NONE -> return false
        }
        if (dnsResponse != null) {
            val responsePacket = buildUdpResponsePacket(session, dnsResponse, dnsResponse.size)
            udpExecutor.submit {
                try { writeToTunFragmented(responsePacket.rawBytes) } catch (_: Exception) {}
            }
        }
        return true
    }

    fun handleUdpResponse(session: UdpSessionManager.UdpSession, data: ByteArray, length: Int) {
        if (length <= 0) return
        if (isDisconnected) return
        if (isPaused) return

        val isDns = session.destPort == 53
        val responsePacket = buildUdpResponsePacket(session, data, length)

        if (isDns) {
            dnsExecutor.submit {
                try {
                    val delayMs = pipeline.delayMs
                    if (delayMs > 0) {
                        val jitter = pipeline.calculateJitter(pipeline.jitterMs)
                        val totalDelay = (delayMs + jitter).coerceAtLeast(0).toLong()
                        if (totalDelay > 0) Thread.sleep(totalDelay)
                    }
                    writeToTunFragmented(responsePacket.rawBytes)
                    totalBytesReceived.addAndGet(length.toLong())
                    totalPacketsReceived.incrementAndGet()
                } catch (_: Exception) {}
            }
            return
        }

        udpExecutor.submit {
            try {
                val manipulated = pipeline.processIncoming(responsePacket)
                if (manipulated.isNotEmpty()) {
                    totalBytesReceived.addAndGet(length.toLong())
                    totalPacketsReceived.incrementAndGet()
                }
                applyDelay()
                for (p in manipulated) {
                    enqueueOrWrite(p.rawBytes)
                }
            } catch (_: InterruptedException) {}
        }
    }

    private fun handleIcmp(packet: IpPacket) {
        val ip = packet.ipHeader
        val icmpData = packet.payload ?: return
        if (icmpData.size < 8) return
        if (isDisconnected) return
        if (isPaused) return
        if (icmpData[0].toInt() != 8) return

        val dstIp = ip.destinationAddress
        val srcIp = ip.sourceAddress
        icmpExecutor.submit {
            try {
                val delayMs = pipeline.delayMs
                if (delayMs > 0) {
                    val jitter = pipeline.calculateJitter(pipeline.jitterMs)
                    val totalDelay = (delayMs + jitter).coerceAtLeast(0).toLong()
                    if (totalDelay > 0) Thread.sleep(totalDelay)
                }
                val reply = icmpData.copyOf()
                reply[0] = 0
                reply[1] = 0
                reply[2] = 0
                reply[3] = 0
                val checksum = ByteUtils.calculateChecksum(reply, 0, reply.size)
                reply[2] = (checksum shr 8).toByte()
                reply[3] = checksum.toByte()
                val totalLen = 20 + reply.size
                val replyPacket = ByteArray(totalLen)
                writeIpHeader(replyPacket, dstIp, srcIp, 1, totalLen)
                System.arraycopy(reply, 0, replyPacket, 20, reply.size)
                writeToTun(replyPacket)
                totalBytesReceived.addAndGet(totalLen.toLong())
                totalPacketsReceived.incrementAndGet()
            } catch (_: InterruptedException) {}
        }
    }

    private fun applyDelay() {
        val delayMs = pipeline.delayMs
        if (delayMs <= 0) return
        val jitter = pipeline.calculateJitter(pipeline.jitterMs)
        val totalDelay = (delayMs + jitter).coerceAtLeast(0).toLong()
        if (totalDelay > 0) {
            try { Thread.sleep(totalDelay) } catch (_: InterruptedException) {}
        }
    }

    private fun writeToTun(data: ByteArray) {
        synchronized(tunLock) {
            try {
                tunOutput.write(data)
                tunOutput.flush()
            } catch (_: Exception) {}
        }
    }

    private fun writeToTunFragmented(data: ByteArray) {
        if (data.size < 20) return
        val mtu = VpnConfig.MTU
        if (data.size <= mtu) {
            writeToTun(data)
            return
        }
        val ipHeaderLen = (data[0].toInt() and 0x0F) * 4
        val totalPayloadLen = data.size - ipHeaderLen
        val maxFragPayload = ((mtu - ipHeaderLen) / 8) * 8
        val originalFlags = data[6].toInt() and 0x80

        var offset = 0
        while (offset < totalPayloadLen) {
            val remaining = totalPayloadLen - offset
            val isLast = remaining <= maxFragPayload
            val fragPayloadLen = if (isLast) remaining else maxFragPayload
            val fragPacket = ByteArray(ipHeaderLen + fragPayloadLen)
            System.arraycopy(data, 0, fragPacket, 0, ipHeaderLen)
            System.arraycopy(data, ipHeaderLen + offset, fragPacket, ipHeaderLen, fragPayloadLen)
            fragPacket[2] = ((ipHeaderLen + fragPayloadLen) shr 8).toByte()
            fragPacket[3] = (ipHeaderLen + fragPayloadLen).toByte()
            val offsetUnits = offset / 8
            val flagsAndOffset = if (isLast) originalFlags or offsetUnits else originalFlags or 0x2000 or offsetUnits
            fragPacket[6] = ((flagsAndOffset shr 8) and 0xFF).toByte()
            fragPacket[7] = (flagsAndOffset and 0xFF).toByte()
            fragPacket[10] = 0
            fragPacket[11] = 0
            ByteUtils.updateChecksum(fragPacket, 10, 0, ipHeaderLen)
            writeToTun(fragPacket)
            offset += fragPayloadLen
        }
    }

    private fun sendSynAck(session: TcpSession, ip: IpHeader, tcp: TcpHeader) {
        val tcpHeaderLen = 32
        val pkt = ByteArray(20 + tcpHeaderLen)
        writeIpHeader(pkt, ip.destinationAddress, ip.sourceAddress, 6, 20 + tcpHeaderLen)
        val off = 20
        ByteUtils.shortToByteArray(tcp.destinationPort).copyInto(pkt, off)
        ByteUtils.shortToByteArray(tcp.sourcePort).copyInto(pkt, off + 2)
        ByteUtils.intToByteArray(session.serverSeq).copyInto(pkt, off + 4)
        ByteUtils.intToByteArray(session.clientNextSeq).copyInto(pkt, off + 8)
        pkt[off + 12] = ((tcpHeaderLen / 4) shl 4).toByte()
        pkt[off + 13] = (TcpHeader.FLAG_SYN or TcpHeader.FLAG_ACK).toByte()
        ByteUtils.shortToByteArray(65535).copyInto(pkt, off + 14)
        val optOff = off + 20
        pkt[optOff] = 2; pkt[optOff + 1] = 4
        pkt[optOff + 2] = 0x05; pkt[optOff + 3] = 0xB4.toByte()
        pkt[optOff + 4] = 1
        pkt[optOff + 5] = 3; pkt[optOff + 6] = 3
        pkt[optOff + 7] = 4
        pkt[optOff + 8] = 1
        pkt[optOff + 9] = 0
        session.addAndGetServerSeq(1)
        updateTcpChecksum(pkt, off, tcpHeaderLen)
        writeToTun(pkt)
    }

    private fun sendAck(session: TcpSession, ackNum: Int, ip: IpHeader, tcp: TcpHeader) {
        val pkt = ByteArray(40)
        writeIpHeader(pkt, ip.destinationAddress, ip.sourceAddress, 6, 40)
        val off = 20
        ByteUtils.shortToByteArray(tcp.destinationPort).copyInto(pkt, off)
        ByteUtils.shortToByteArray(tcp.sourcePort).copyInto(pkt, off + 2)
        ByteUtils.intToByteArray(session.serverSeq).copyInto(pkt, off + 4)
        ByteUtils.intToByteArray(ackNum).copyInto(pkt, off + 8)
        pkt[off + 12] = (5 shl 4).toByte()
        pkt[off + 13] = TcpHeader.FLAG_ACK.toByte()
        ByteUtils.shortToByteArray(65535).copyInto(pkt, off + 14)
        updateTcpChecksum(pkt, off, 20)
        writeToTun(pkt)
    }

    private fun sendFinAck(session: TcpSession, ip: IpHeader, tcp: TcpHeader) {
        val pkt = ByteArray(40)
        writeIpHeader(pkt, ip.destinationAddress, ip.sourceAddress, 6, 40)
        val off = 20
        ByteUtils.shortToByteArray(tcp.destinationPort).copyInto(pkt, off)
        ByteUtils.shortToByteArray(tcp.sourcePort).copyInto(pkt, off + 2)
        ByteUtils.intToByteArray(session.serverSeq).copyInto(pkt, off + 4)
        ByteUtils.intToByteArray(session.clientNextSeq).copyInto(pkt, off + 8)
        pkt[off + 12] = (5 shl 4).toByte()
        pkt[off + 13] = (TcpHeader.FLAG_FIN or TcpHeader.FLAG_ACK).toByte()
        ByteUtils.shortToByteArray(65535).copyInto(pkt, off + 14)
        session.addAndGetServerSeq(1)
        updateTcpChecksum(pkt, off, 20)
        writeToTun(pkt)
    }

    private fun sendFinToApp(session: TcpSession) {
        val pkt = ByteArray(40)
        writeIpHeader(pkt, session.destIp, session.sourceIp, 6, 40)
        val off = 20
        ByteUtils.shortToByteArray(session.destPort).copyInto(pkt, off)
        ByteUtils.shortToByteArray(session.sourcePort).copyInto(pkt, off + 2)
        ByteUtils.intToByteArray(session.serverSeq).copyInto(pkt, off + 4)
        ByteUtils.intToByteArray(session.clientNextSeq).copyInto(pkt, off + 8)
        pkt[off + 12] = (5 shl 4).toByte()
        pkt[off + 13] = (TcpHeader.FLAG_FIN or TcpHeader.FLAG_ACK).toByte()
        ByteUtils.shortToByteArray(65535).copyInto(pkt, off + 14)
        session.addAndGetServerSeq(1)
        updateTcpChecksum(pkt, off, 20)
        writeToTun(pkt)
    }

    private fun sendRst(ip: IpHeader, tcp: TcpHeader) {
        val pkt = ByteArray(40)
        writeIpHeader(pkt, ip.destinationAddress, ip.sourceAddress, 6, 40)
        val off = 20
        ByteUtils.shortToByteArray(tcp.destinationPort).copyInto(pkt, off)
        ByteUtils.shortToByteArray(tcp.sourcePort).copyInto(pkt, off + 2)
        ByteUtils.intToByteArray(tcp.ackNumber).copyInto(pkt, off + 4)
        ByteUtils.intToByteArray(tcp.sequenceNumber).copyInto(pkt, off + 8)
        pkt[off + 12] = (5 shl 4).toByte()
        pkt[off + 13] = (TcpHeader.FLAG_RST or TcpHeader.FLAG_ACK).toByte()
        ByteUtils.shortToByteArray(0).copyInto(pkt, off + 14)
        updateTcpChecksum(pkt, off, 20)
        writeToTun(pkt)
    }

    private fun buildTcpDataPacket(session: TcpSession, data: ByteArray, length: Int): IpPacket {
        val totalLen = 20 + 20 + length
        val pkt = ByteArray(totalLen)
        writeIpHeader(pkt, session.destIp, session.sourceIp, 6, totalLen)
        val off = 20
        ByteUtils.shortToByteArray(session.destPort).copyInto(pkt, off)
        ByteUtils.shortToByteArray(session.sourcePort).copyInto(pkt, off + 2)
        ByteUtils.intToByteArray(session.serverSeq).copyInto(pkt, off + 4)
        ByteUtils.intToByteArray(session.clientNextSeq).copyInto(pkt, off + 8)
        pkt[off + 12] = (5 shl 4).toByte()
        pkt[off + 13] = (TcpHeader.FLAG_PSH or TcpHeader.FLAG_ACK).toByte()
        ByteUtils.shortToByteArray(65535).copyInto(pkt, off + 14)
        System.arraycopy(data, 0, pkt, 40, length)
        updateTcpChecksum(pkt, off, 20 + length)
        return IpPacket.parse(pkt) ?: IpPacket(pkt, IpHeader(pkt))
    }

    private fun buildUdpResponsePacket(session: UdpSessionManager.UdpSession, data: ByteArray, length: Int): IpPacket {
        val totalLen = 20 + 8 + length
        val pkt = ByteArray(totalLen)
        writeIpHeader(pkt, session.destIp, session.sourceIp, 17, totalLen)
        val off = 20
        ByteUtils.shortToByteArray(session.destPort).copyInto(pkt, off)
        ByteUtils.shortToByteArray(session.sourcePort).copyInto(pkt, off + 2)
        ByteUtils.shortToByteArray(8 + length).copyInto(pkt, off + 4)
        ByteUtils.shortToByteArray(0).copyInto(pkt, off + 6)
        System.arraycopy(data, 0, pkt, 28, length)
        val pseudoHeader = ByteArray(12)
        System.arraycopy(pkt, 12, pseudoHeader, 0, 4)
        System.arraycopy(pkt, 16, pseudoHeader, 4, 4)
        pseudoHeader[9] = 17
        val udpLen = 8 + length
        pseudoHeader[10] = (udpLen shr 8).toByte()
        pseudoHeader[11] = udpLen.toByte()
        val combined = ByteArray(12 + udpLen)
        System.arraycopy(pseudoHeader, 0, combined, 0, 12)
        System.arraycopy(pkt, off, combined, 12, udpLen)
        val checksum = ByteUtils.calculateChecksum(combined, 0, combined.size)
        pkt[off + 6] = (checksum shr 8).toByte()
        pkt[off + 7] = checksum.toByte()
        return IpPacket.parse(pkt) ?: run {
            return@run IpPacket(pkt, IpHeader(pkt))
        }
    }

    private fun writeIpHeader(pkt: ByteArray, srcIp: ByteArray, dstIp: ByteArray, protocol: Int, totalLength: Int) {
        pkt[0] = 0x45.toByte()
        pkt[1] = 0
        ByteUtils.shortToByteArray(totalLength).copyInto(pkt, 2)
        ByteUtils.shortToByteArray(Random.nextInt(0xFFFF)).copyInto(pkt, 4)
        ByteUtils.shortToByteArray(0x4000).copyInto(pkt, 6)
        pkt[8] = 64
        pkt[9] = protocol.toByte()
        ByteUtils.shortToByteArray(0).copyInto(pkt, 10)
        srcIp.copyInto(pkt, 12)
        dstIp.copyInto(pkt, 16)
        ByteUtils.updateChecksum(pkt, 10, 0, 20)
    }

    private fun updateTcpChecksum(pkt: ByteArray, tcpOffset: Int, tcpLength: Int) {
        pkt[tcpOffset + 16] = 0
        pkt[tcpOffset + 17] = 0
        val pseudoHeader = ByteArray(12)
        System.arraycopy(pkt, 12, pseudoHeader, 0, 4)
        System.arraycopy(pkt, 16, pseudoHeader, 4, 4)
        pseudoHeader[9] = 6
        pseudoHeader[10] = (tcpLength shr 8).toByte()
        pseudoHeader[11] = tcpLength.toByte()
        val combined = ByteArray(12 + tcpLength)
        System.arraycopy(pseudoHeader, 0, combined, 0, 12)
        System.arraycopy(pkt, tcpOffset, combined, 12, tcpLength)
        val checksum = ByteUtils.calculateChecksum(combined, 0, combined.size)
        pkt[tcpOffset + 16] = (checksum shr 8).toByte()
        pkt[tcpOffset + 17] = checksum.toByte()
    }

    fun shutdown() {
        for (session in tcpSessionManager.allSessions()) session.close()
        outgoingExecutor.shutdownNow()
        connectExecutor.shutdownNow()
        udpExecutor.shutdownNow()
        dnsExecutor.shutdownNow()
        icmpExecutor.shutdownNow()
        freezeScope.cancel()
        try { outgoingExecutor.awaitTermination(2, java.util.concurrent.TimeUnit.SECONDS) } catch (_: Exception) {}
        try { connectExecutor.awaitTermination(2, java.util.concurrent.TimeUnit.SECONDS) } catch (_: Exception) {}
        try { udpExecutor.awaitTermination(2, java.util.concurrent.TimeUnit.SECONDS) } catch (_: Exception) {}
        try { dnsExecutor.awaitTermination(2, java.util.concurrent.TimeUnit.SECONDS) } catch (_: Exception) {}
    }

    fun handleDisconnectTick() {
        val scheduler = disconnectScheduler ?: return
        when (scheduler.tick()) {
            DisconnectScheduler.State.JUST_RECONNECTED -> {
                val sessions = tcpSessionManager.allSessions()
                val seqSnapshots = sessions.associateWith { it.serverSeq }
                for (session in sessions) {
                    if (!session.isClosed) session.close()
                }
                for (session in sessions) {
                    try { sendRstToSession(session, seqSnapshots[session] ?: 0) } catch (_: Exception) {}
                    tcpSessionManager.removeSession(session)
                }
            }
            DisconnectScheduler.State.CONNECTED,
            DisconnectScheduler.State.DISCONNECTED -> {}
        }
    }

    private fun sendRstToSession(session: TcpSession, serverSeqSnapshot: Int = session.serverSeq) {
        val pkt = ByteArray(40)
        writeIpHeader(pkt, session.destIp, session.sourceIp, 6, 40)
        val off = 20
        ByteUtils.shortToByteArray(serverSeqSnapshot).copyInto(pkt, off + 4)
        ByteUtils.intToByteArray(session.clientNextSeq).copyInto(pkt, off + 8)
        pkt[off + 12] = (5 shl 4).toByte()
        pkt[off + 13] = (TcpHeader.FLAG_RST or TcpHeader.FLAG_ACK).toByte()
        ByteUtils.shortToByteArray(0).copyInto(pkt, off + 14)
        updateTcpChecksum(pkt, off, 20)
        writeToTun(pkt)
    }
        data class StatsSnapshot(
        val bytesSent: Long,
        val bytesReceived: Long,
        val packetsSent: Long,
        val packetsReceived: Long,
    )

    fun getStats() = StatsSnapshot(
        bytesSent = totalBytesSent.get(),
        bytesReceived = totalBytesReceived.get(),
        packetsSent = totalPacketsSent.get(),
        packetsReceived = totalPacketsReceived.get(),
    )

    private fun flushPipelineForSession(sessionKey: String? = null) {
        val flushed = if (sessionKey != null) {
            pipeline.flushForSession(sessionKey)
        } else pipeline.flush()
        for (p in flushed.incoming) {
            try { writeToTun(p.rawBytes) } catch (_: Exception) {}
        }
    }

    private fun buildSessionKey(packet: IpPacket): String {
        val ip = packet.ipHeader
        val port = if (ip.isTcp) packet.tcpHeader?.let { "${it.sourcePort}:${it.destinationPort}" }
            else packet.udpHeader?.let { "${it.sourcePort}:${it.destinationPort}" } ?: ""
        return "${ip.sourceAddressString}:${ip.destinationAddressString}:$port:${ip.protocol}"
    }

    companion object {
        private const val TAG = "NL-Pkt"
        private const val MAX_PENDING_PER_SESSION = 1024 * 1024
    }
}
