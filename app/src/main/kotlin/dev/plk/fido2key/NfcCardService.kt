package dev.plk.fido2key

import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import dev.plk.fido2key.core.transport.CtapNfc
import java.util.concurrent.Executors

/** Answers an NFC reader. Nothing is signed unless the user approved a request in the app just before. */
class NfcCardService : HostApduService() {
    private val worker = Executors.newSingleThreadExecutor()
    private val card by lazy {
        val app = application as App
        val engine = app.engine(app.nfcGrant)
        CtapNfc { engine.handle(it) }
    }

    override fun processCommandApdu(apdu: ByteArray, extras: Bundle?): ByteArray? {
        worker.execute {
            sendResponseApdu(runCatching { card.process(apdu) }.getOrDefault(byteArrayOf(0x6F, 0x00)))
        }
        return null // the answer follows from the worker
    }

    override fun onDeactivated(reason: Int) { worker.execute { card.reset() } }

    override fun onDestroy() { worker.shutdown(); super.onDestroy() }
}
