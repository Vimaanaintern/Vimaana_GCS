#pragma once

#include <QtCore/QString>

/// Vimaana GCS: small encrypted key/value store for the login session and the drone signing key.
///
/// Android: values are encrypted with AES-256-GCM using a key held in the Android Keystore
/// (org.mavlink.qgroundcontrol.VimaanaSecureStore). The Keystore key never leaves the device and is not
/// included in backups, so a copied app-data folder cannot be decrypted elsewhere.
///
/// Other platforms (desktop test builds only): values are kept in QSettings without hardware protection.
namespace VimaanaSecureStore {
bool put(const QString& name, const QString& value);
QString get(const QString& name);  ///< empty string if missing or unreadable
void remove(const QString& name);
bool isHardwareBacked();
}  // namespace VimaanaSecureStore
