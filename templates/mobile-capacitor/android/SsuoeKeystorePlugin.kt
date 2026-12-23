package com.ssuoe.mobile.capacitor

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * SSUOE v4.0 — Domain-Agnostic Android KeyStore + ML-DSA-87 Native Signer Capacitor Plugin.
 * Wraps the 32-byte ML-DSA-87 node seed with an AES-256-GCM key locked inside AndroidKeyStore
 * and delegates FIPS 204 signing to the compiled Rust `libssuoe_ffi_sdk.so` JNI bridge.
 */
@CapacitorPlugin(name = "SsuoeNativeSigner")
class SsuoeKeystorePlugin : Plugin() {

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "ssuoe_v4_node_seed_aes256_gcm"
        private const val PREFS_NAME = "ssuoe_v4_sealed_keystore_prefs"
        private const val PREF_SEED_CT = "sealed_seed_ct_b64"
        private const val PREF_SEED_IV = "sealed_seed_iv_b64"
        private const val PREF_NODE_ID = "node_id"

        init {
            // Compiled via cargo-ndk from crates/ssuoe-ffi-sdk (arm64-v8a / armeabi-v7a)
            System.loadLibrary("ssuoe_ffi_sdk")
        }
    }

    // Native Rust JNI entrypoints exported by crates/ssuoe-ffi-sdk
    private external fun nativeDerivePubkeySha256(seedHex: String): String
    private external fun nativeSealUniversalAttestation(
        seedHex: String,
        nodeId: String,
        inputJson: String
    ): String

    private fun getOrCreateWrappingKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    @PluginMethod
    fun provisionNodeSeed(call: PluginCall) {
        val seedHex = call.getString("seedHex")?.trim() ?: return call.reject("MISSING_SEED_HEX")
        val nodeId = call.getString("nodeId")?.trim() ?: return call.reject("MISSING_NODE_ID")
        if (!Regex("^[0-9a-fA-F]{64}$").matches(seedHex)) {
            return call.reject("INVALID_SEED_HEX_64_REQUIRED")
        }

        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateWrappingKey())
            val encrypted = cipher.doFinal(seedHex.toByteArray(Charsets.UTF_8))

            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit()
                .putString(PREF_SEED_CT, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                .putString(PREF_SEED_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                .putString(PREF_NODE_ID, nodeId)
                .apply()

            val pubkeySha256 = nativeDerivePubkeySha256(seedHex)
            call.resolve(JSObject().put("pubkeySha256", pubkeySha256))
        } catch (ex: Exception) {
            call.reject("ANDROID_KEYSTORE_PROVISION_FAILED: ${ex.message}")
        }
    }

    @PluginMethod
    fun signHostAttestation(call: PluginCall) {
        val inputObj = call.getObject("input") ?: return call.reject("MISSING_INPUT_OBJECT")
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val ctB64 = prefs.getString(PREF_SEED_CT, null) ?: return call.reject("NODE_SEED_NOT_PROVISIONED")
        val ivB64 = prefs.getString(PREF_SEED_IV, null) ?: return call.reject("NODE_SEED_IV_MISSING")
        val nodeId = prefs.getString(PREF_NODE_ID, "android-edge-node") ?: "android-edge-node"

        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateWrappingKey(), GCMParameterSpec(128, iv))
            val seedBytes = cipher.doFinal(Base64.decode(ctB64, Base64.NO_WRAP))
            val seedHex = String(seedBytes, Charsets.UTF_8)
            seedBytes.fill(0)

            val envelopeJson = nativeSealUniversalAttestation(seedHex, nodeId, inputObj.toString())
            call.resolve(JSObject(envelopeJson))
        } catch (ex: Exception) {
            call.reject("MLDSA87_ANDROID_SIGN_FAILED: ${ex.message}")
        }
    }
}
