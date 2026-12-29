package org.mavlink.qgroundcontrol;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Vimaana GCS: encrypted storage for the login session and the drone signing key.
 *
 * Each value is encrypted with AES-256-GCM. The AES key is generated inside the Android Keystore and can
 * never be exported, so the ciphertext kept in SharedPreferences is useless if the app data is copied
 * to another device or extracted from a backup.
 */
public final class VimaanaSecureStore {
    private static final String TAG = "VimaanaSecureStore";
    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "vimaana_gcs_secure_store_v1";
    private static final String PREFS = "vimaana_secure_store";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;

    private VimaanaSecureStore() {}

    private static synchronized SecretKey getOrCreateKey() throws Exception {
        final KeyStore keyStore = KeyStore.getInstance(KEYSTORE);
        keyStore.load(null);
        final KeyStore.Entry entry = keyStore.getEntry(KEY_ALIAS, null);
        if (entry instanceof KeyStore.SecretKeyEntry) {
            return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
        }
        final KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
        generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return generator.generateKey();
    }

    private static SharedPreferences prefs(final Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public static boolean put(final Context context, final String name, final String value) {
        try {
            final Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey());
            final byte[] iv = cipher.getIV();
            final byte[] encrypted = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
            final String stored = Base64.encodeToString(iv, Base64.NO_WRAP) + ":"
                    + Base64.encodeToString(encrypted, Base64.NO_WRAP);
            return prefs(context).edit().putString(name, stored).commit();
        } catch (Exception e) {
            Log.e(TAG, "put failed for " + name, e);
            return false;
        }
    }

    public static String get(final Context context, final String name) {
        final String stored = prefs(context).getString(name, null);
        if (stored == null) {
            return null;
        }
        try {
            final int sep = stored.indexOf(':');
            if (sep <= 0) {
                return null;
            }
            final byte[] iv = Base64.decode(stored.substring(0, sep), Base64.NO_WRAP);
            final byte[] encrypted = Base64.decode(stored.substring(sep + 1), Base64.NO_WRAP);
            final Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), new GCMParameterSpec(GCM_TAG_BITS, iv));
            return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
        } catch (Exception e) {
            // Unreadable (e.g. Keystore key was reset): drop the value so the user simply logs in again.
            Log.e(TAG, "get failed for " + name + ", removing it", e);
            prefs(context).edit().remove(name).commit();
            return null;
        }
    }

    public static void remove(final Context context, final String name) {
        prefs(context).edit().remove(name).commit();
    }
}
