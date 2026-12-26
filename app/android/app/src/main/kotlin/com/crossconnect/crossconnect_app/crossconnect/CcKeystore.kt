package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import android.util.Log
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * API 24+-compatible Keystore AES-256-GCM wrapper for the 32-byte Ed25519 identity seed.
 *
 * Uses StrongBox when available on API 28+ with automatic TEE fallback. Wrapped bytes
 * live in `cc_wrapped_identity` SharedPreferences (excluded from Auto Backup via
 * `allowBackup="false"` and `data_extraction_rules.xml`).
 */
class CcKeystore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /**
     * Decrypts and returns the 32-byte Ed25519 seed following the Rust JNI contract:
     * - `ByteArray(0)` (empty array) when no seed is stored yet (first launch -> `Ok(None)`).
     * - 32-byte `ByteArray` when unwrapped successfully (`Ok(Some(Zeroizing<[u8; 32]>))`).
     * - `null` on any Keystore/decrypt/length error (`Err(...)`; never overwrites stored seed).
     *
     * Caller (Rust JNI bridge) immediately zeros the returned array after copying.
     */
    fun loadIdentitySeed(): ByteArray? {
        val encoded = prefs.getString(KEY_WRAPPED_SEED, null) ?: return ByteArray(0)
        var blob: ByteArray? = null
        return try {
            blob = Base64.decode(encoded, Base64.NO_WRAP)
            if (blob.size <= GCM_IV_BYTES) {
                Log.w(TAG, "Wrapped seed blob too short")
                return null
            }
            val iv = blob.copyOfRange(0, GCM_IV_BYTES)
            val ciphertext = blob.copyOfRange(GCM_IV_BYTES, blob.size)
            val key = getOrCreateMasterKey()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            val seed = cipher.doFinal(ciphertext)
            if (seed.size != SEED_LEN) {
                Arrays.fill(seed, 0.toByte())
                Log.w(TAG, "Decrypted identity seed had invalid length")
                return null
            }
            seed
        } catch (err: Exception) {
            Log.e(TAG, "Failed to unwrap identity seed: ${err.javaClass.simpleName}")
            null
        } finally {
            if (blob != null) {
                Arrays.fill(blob, 0.toByte())
            }
        }
    }

    /** Encrypts and persists the 32-byte Ed25519 seed under the Keystore master key. */
    fun saveIdentitySeed(seed: ByteArray): Boolean {
        if (seed.size != SEED_LEN) {
            return false
        }
        var blob: ByteArray? = null
        return try {
            val key = getOrCreateMasterKey()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val ciphertext = cipher.doFinal(seed)
            blob = ByteArray(iv.size + ciphertext.size)
            System.arraycopy(iv, 0, blob, 0, iv.size)
            System.arraycopy(ciphertext, 0, blob, iv.size, ciphertext.size)
            val encoded = Base64.encodeToString(blob, Base64.NO_WRAP)
            prefs.edit().putString(KEY_WRAPPED_SEED, encoded).commit()
        } catch (err: Exception) {
            Log.e(TAG, "Failed to wrap identity seed: ${err.javaClass.simpleName}")
            false
        } finally {
            if (blob != null) {
                Arrays.fill(blob, 0.toByte())
            }
        }
    }

    /** Deletes the wrapped identity seed from local storage. */
    fun deleteIdentitySeed(): Boolean {
        return prefs.edit().remove(KEY_WRAPPED_SEED).commit()
    }

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) {
            return existing
        }
        return try {
            generateMasterKey(useStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        } catch (_: StrongBoxUnavailableException) {
            generateMasterKey(useStrongBox = false)
        } catch (err: Exception) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                Log.w(TAG, "StrongBox unavailable (${err.javaClass.simpleName}); falling back to TEE")
                generateMasterKey(useStrongBox = false)
            } else {
                throw err
            }
        }
    }

    private fun generateMasterKey(useStrongBox: Boolean): SecretKey {
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        keyGen.init(builder.build())
        return keyGen.generateKey()
    }

    companion object {
        private const val TAG = "CcKeystore"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "crossconnect_ed25519_wrap_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "cc_wrapped_identity"
        private const val KEY_WRAPPED_SEED = "seed_v1"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val SEED_LEN = 32
    }
}
