package com.parachat.mobile

import com.parachat.mobile.crypto.ParaChatCrypto
import org.junit.Assert.assertEquals
import org.junit.Test

class CryptoTest {
    @Test
    fun accountIdMatchesProtocolVector() {
        // Reference vector from the Rust implementation
        // (parachat-proto ids::tests::account_id_matches_reference_vector):
        // BLAKE3("ParaChat-account-v1" || (0u8..32))[..16].
        val masterPub = ByteArray(32) { it.toByte() }
        assertEquals(
            "bdb11d9d72cffc59a8c713a250b7f6db",
            ParaChatCrypto.deriveAccountId(masterPub)
        )
    }
}
