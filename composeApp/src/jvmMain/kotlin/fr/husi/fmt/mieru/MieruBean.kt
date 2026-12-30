package fr.husi.fmt.mieru

import kotlinx.serialization.Serializable as KxsSerializable
import fr.husi.fmt.AbstractBean
import fr.husi.fmt.BeanConverters
import fr.husi.fmt.ValidateResult
import fr.husi.io.BinaryInput
import fr.husi.io.BinaryOutput
import fr.husi.platform.PlatformInfo
import fr.husi.ktx.wrapIPV6Host
import kotlinx.serialization.Transient
import fr.husi.resources.Res
import fr.husi.resources.warn_mieru_udp

@KxsSerializable
class MieruBean : AbstractBean() {

    companion object {
        private const val SERIALIZATION_VERSION = 3

        const val PROTOCOL_TCP = "TCP"
        const val PROTOCOL_UDP = "UDP"
        const val PROTOCOL_TCP_UDP = "TCP+UDP"

        fun usesTcp(protocol: String): Boolean =
            protocol == PROTOCOL_TCP || protocol == PROTOCOL_TCP_UDP

        fun usesUdp(protocol: String): Boolean =
            protocol == PROTOCOL_UDP || protocol == PROTOCOL_TCP_UDP

        @JvmField
        val CREATOR = object : CREATOR<MieruBean>() {
            override fun newInstance(): MieruBean {
                return MieruBean()
            }

            override fun newArray(size: Int): Array<MieruBean?> {
                return arrayOfNulls(size)
            }
        }
    }

    var protocol: String = PROTOCOL_TCP
    var username: String = ""
    var password: String = ""
    var mtu: Int = 1400
    var trafficPattern: String = ""
    var portRange: String = ""

    @Transient
    private var serializationVersion: Int = SERIALIZATION_VERSION

    override val canSelfProtect get() = PlatformInfo.isAndroid

    override fun initializeDefaultValues() {
        super.initializeDefaultValues()
        if (protocol.isEmpty()) protocol = PROTOCOL_TCP
        normalizeMieruPort(portRange)?.let {
            val port = parseMieruPort(it)
            portRange = it.takeIf { port.isRange }.orEmpty()
            serverPort = port.start
            finalPort = port.start
        }
    }

    override fun isInsecure(): ValidateResult {
        val result = super.isInsecure()
        if (shouldReturnFromInsecureCheck(result)) return result

        if (usesUdp(protocol.uppercase())) {
            return ValidateResult.Insecure(Res.string.warn_mieru_udp)
        }
        return ValidateResult.Secure.Continue
    }

    override fun serialize(output: BinaryOutput) {
        val version = if (portRange.isNotEmpty()) SERIALIZATION_VERSION else serializationVersion
        output.writeInt(version)
        super.serialize(output)
        output.writeString(protocol)
        output.writeString(username)
        output.writeString(password)
        if (usesUdp(protocol)) {
            output.writeInt(mtu)
        }
        output.writeString(trafficPattern)
        if (version >= 3) {
            output.writeString(portRange)
        }
    }

    override fun deserialize(input: BinaryInput) {
        val version = input.readInt()
        serializationVersion = version
        super.deserialize(input)
        protocol = input.readString().uppercase()
        username = input.readString()
        password = input.readString()
        if (usesUdp(protocol)) {
            mtu = input.readInt()
        }
        if (version >= 2) {
            trafficPattern = input.readString()
        }
        if (version >= 3) {
            portRange = input.readString()
        }
    }

    override fun displayAddress(): String {
        val port = portRange.ifBlank { serverPort.toString() }
        return "${serverAddress.wrapIPV6Host()}:$port"
    }

    override val canTCPing get() = usesTcp(protocol)

    override fun clone(): MieruBean {
        return BeanConverters.deserialize(MieruBean(), BeanConverters.serialize(this))
    }
}
