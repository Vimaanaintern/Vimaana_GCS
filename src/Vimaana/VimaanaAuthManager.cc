#include "VimaanaAuthManager.h"

#include <QtCore/QCoreApplication>
#include <QtCore/QDateTime>
#include <QtCore/QJsonDocument>
#include <QtCore/QRandomGenerator>
#include <QtCore/QRegularExpression>
#include <QtCore/QSettings>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>

#include "VimaanaSecureStore.h"

#ifndef VIMAANA_AUTH_STANDALONE_TEST
#include <QtCore/QApplicationStatic>

#include "LinkManager.h"
#include "MAVLinkSigningKeys.h"
#include "QGCLoggingCategory.h"
QGC_LOGGING_CATEGORY(VimaanaAuthLog, "Vimaana.Auth")
#else
Q_LOGGING_CATEGORY(VimaanaAuthLog, "Vimaana.Auth")
#endif

// Build configuration (see src/Vimaana/CMakeLists.txt).
#ifndef VIMAANA_AUTH_SERVER_URL
#define VIMAANA_AUTH_SERVER_URL "https://gcs-auth.vimaanatech.com"
#endif
#ifndef VIMAANA_AUTH_TEST_BUILD
#define VIMAANA_AUTH_TEST_BUILD 0
#endif
#ifndef VIMAANA_SUPPORT_CONTACT
#define VIMAANA_SUPPORT_CONTACT "vimaanatechnologies@gmail.com"
#endif

namespace {
constexpr const char* kApiPrefix = "/api/v1";
constexpr int kRequestTimeoutMs = 20000;
constexpr qint64 kClockToleranceS = 5 * 60;              // allowed clock jitter before treating as "time went back"
constexpr int kLastSeenIntervalMs = 10 * 60 * 1000;      // remember the latest time seen every 10 minutes
constexpr int kOnlineCheckIntervalMs = 6 * 3600 * 1000;  // ask the server whether the session is still valid

constexpr const char* kStoreDeviceId = "device_id";
constexpr const char* kStoreSession = "session";
constexpr const char* kStoreDroneKey = "drone_key";
constexpr const char* kTestServerSetting = "VimaanaAuth/testServerUrl";

QString jsonString(const QJsonObject& obj, const char* key)
{
    return obj.value(QLatin1String(key)).toString();
}
}  // namespace

#ifndef VIMAANA_AUTH_STANDALONE_TEST
Q_APPLICATION_STATIC(VimaanaAuthManager, _vimaanaAuthManagerInstance);

VimaanaAuthManager* VimaanaAuthManager::instance()
{
    return _vimaanaAuthManagerInstance();
}
#endif

VimaanaAuthManager::VimaanaAuthManager(QObject* parent)
    : QObject(parent)
    , _network(new QNetworkAccessManager(this))
{
    clock = [] { return QDateTime::currentSecsSinceEpoch(); };

#ifndef VIMAANA_AUTH_STANDALONE_TEST
    _hooks.loadKey = [](const QString& name, const QString& hex) {
        return MAVLinkSigningKeys::instance()->setVolatileRawKey(name, hex);
    };
    _hooks.unloadKey = [](const QString& name) { MAVLinkSigningKeys::instance()->removeVolatileKey(name); };
    _hooks.setLinkGateOpen = [](bool open) { LinkManager::instance()->setVimaanaLoginGateOpen(open); };
    _hooks.startAutoConnectedLinks = [] { LinkManager::instance()->startAutoConnectedLinks(); };
    _hooks.disconnectAllLinks = [] { LinkManager::instance()->disconnectAll(); };
#endif

    _serverUrl = QStringLiteral(VIMAANA_AUTH_SERVER_URL);
    if (testBuild()) {
        const QString testUrl = QSettings().value(kTestServerSetting).toString();
        if (!testUrl.isEmpty()) {
            _serverUrl = testUrl;
        }
    }

    _lastSeenTimer.setInterval(kLastSeenIntervalMs);
    connect(&_lastSeenTimer, &QTimer::timeout, this, &VimaanaAuthManager::_touchLastSeen);
    _onlineCheckTimer.setInterval(kOnlineCheckIntervalMs);
    connect(&_onlineCheckTimer, &QTimer::timeout, this, &VimaanaAuthManager::_checkSessionOnline);
}

VimaanaAuthManager::~VimaanaAuthManager() = default;

bool VimaanaAuthManager::testBuild() const
{
    return VIMAANA_AUTH_TEST_BUILD != 0;
}

QString VimaanaAuthManager::supportContact() const
{
    return QStringLiteral(VIMAANA_SUPPORT_CONTACT);
}

// ------------------------------------------------------------------------------------------------ session

void VimaanaAuthManager::init()
{
    if (_hooks.setLinkGateOpen) {
        _hooks.setLinkGateOpen(false);
    }

    const QJsonObject session = QJsonDocument::fromJson(VimaanaSecureStore::get(kStoreSession).toUtf8()).object();
    _token = jsonString(session, "token");
    _username = jsonString(session, "username");
    _droneId = jsonString(session, "drone_id");
    _issuedAt = session.value(QStringLiteral("issued_at")).toInteger();
    _expiresAt = session.value(QStringLiteral("expires_at")).toInteger();
    _lastSeen = session.value(QStringLiteral("last_seen")).toInteger();
    emit accountChanged();

    if (_token.isEmpty()) {
        qCDebug(VimaanaAuthLog) << "No stored session";
        return;
    }
    if (!_sessionTimeValid()) {
        qCInfo(VimaanaAuthLog) << "Stored session expired or clock went back; online login needed";
        _token.clear();
        _saveSession();
        return;
    }
    const QString key = _storedKeyForDrone(_droneId);
    if (key.isEmpty() || !_hooks.loadKey || !_hooks.loadKey(_keyName(), key)) {
        qCWarning(VimaanaAuthLog) << "Session found but drone key missing or invalid; login needed";
        _token.clear();
        _saveSession();
        return;
    }
    _touchLastSeen();
    _setLoggedIn(true);
    _checkSessionOnline();
}

void VimaanaAuthManager::appStartupComplete()
{
    _startupComplete = true;
    if (_loggedIn && !_linksStarted && _hooks.startAutoConnectedLinks) {
        _linksStarted = true;
        _hooks.startAutoConnectedLinks();
    }
}

bool VimaanaAuthManager::_sessionTimeValid() const
{
    const qint64 now = clock();
    if (_expiresAt <= 0 || now >= _expiresAt) {
        return false;  // 30 days are over
    }
    if (now + kClockToleranceS < _lastSeen || now + kClockToleranceS < _issuedAt) {
        return false;  // phone clock was moved back
    }
    return true;
}

QString VimaanaAuthManager::_storedKeyForDrone(const QString& droneId) const
{
    const QJsonObject stored = QJsonDocument::fromJson(VimaanaSecureStore::get(kStoreDroneKey).toUtf8()).object();
    if (droneId.isEmpty() || jsonString(stored, "drone_id").compare(droneId, Qt::CaseInsensitive) != 0) {
        return QString();
    }
    return jsonString(stored, "key");
}

QString VimaanaAuthManager::_keyName() const
{
    return QStringLiteral("Vimaana drone %1").arg(_droneId);
}

QString VimaanaAuthManager::_deviceId()
{
    // Cached for the whole app run: every request must carry the same phone ID, even if the
    // secure store cannot be read (the server only lets the phone that verified the OTP write).
    if (!_deviceIdCache.isEmpty()) {
        return _deviceIdCache;
    }
    QString id = VimaanaSecureStore::get(kStoreDeviceId);
    if (id.isEmpty()) {
        quint32 words[4];
        QRandomGenerator::system()->fillRange(words, 4);
        id = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(words), sizeof(words)).toHex());
        if (!VimaanaSecureStore::put(kStoreDeviceId, id)) {
            qCWarning(VimaanaAuthLog) << "Secure store unavailable; phone ID kept in memory only";
        }
    }
    _deviceIdCache = id;
    return id;
}

void VimaanaAuthManager::_saveSession()
{
    QJsonObject session;
    session.insert(QStringLiteral("token"), _token);
    session.insert(QStringLiteral("username"), _username);
    session.insert(QStringLiteral("drone_id"), _droneId);
    session.insert(QStringLiteral("issued_at"), _issuedAt);
    session.insert(QStringLiteral("expires_at"), _expiresAt);
    session.insert(QStringLiteral("last_seen"), _lastSeen);
    VimaanaSecureStore::put(kStoreSession, QString::fromUtf8(QJsonDocument(session).toJson(QJsonDocument::Compact)));
}

void VimaanaAuthManager::_touchLastSeen()
{
    const qint64 now = clock();
    if (_loggedIn && !_sessionTimeValid()) {
        // 30 days ran out (or the clock was moved back) while the app was open.
        _wipeSession(true);
        emit loggedOut(tr("Your 30-day session has ended. Please log in again."));
        return;
    }
    if (now > _lastSeen) {
        _lastSeen = now;
        _saveSession();
    }
}

void VimaanaAuthManager::_wipeSession(bool keepKey)
{
    if (_hooks.unloadKey && !_droneId.isEmpty()) {
        _hooks.unloadKey(_keyName());
    }
    _token.clear();
    _issuedAt = 0;
    _expiresAt = 0;
    if (keepKey) {
        _saveSession();  // keep drone ID + username to pre-fill the login screen
    } else {
        VimaanaSecureStore::remove(kStoreSession);
        VimaanaSecureStore::remove(kStoreDroneKey);
        _username.clear();
        _droneId.clear();
        _lastSeen = 0;
    }
    emit accountChanged();
    _setLoggedIn(false);
}

void VimaanaAuthManager::_setLoggedIn(bool loggedIn)
{
    if (_loggedIn == loggedIn) {
        return;
    }
    _loggedIn = loggedIn;
    if (_hooks.setLinkGateOpen) {
        _hooks.setLinkGateOpen(loggedIn);
    }
    if (loggedIn) {
        _lastSeenTimer.start();
        _onlineCheckTimer.start();
        if (_startupComplete && !_linksStarted && _hooks.startAutoConnectedLinks) {
            _linksStarted = true;
            _hooks.startAutoConnectedLinks();
        }
    } else {
        _lastSeenTimer.stop();
        _onlineCheckTimer.stop();
        _linksStarted = false;
        if (_hooks.disconnectAllLinks) {
            _hooks.disconnectAllLinks();
        }
    }
    emit loggedInChanged();
}

void VimaanaAuthManager::_handleSession(const QJsonObject& reply)
{
    const QJsonObject session = reply.value(QStringLiteral("session")).toObject();
    const QString token = jsonString(session, "token");
    const qint64 issuedAt = session.value(QStringLiteral("issued_at")).toInteger();
    const qint64 expiresAt = session.value(QStringLiteral("expires_at")).toInteger();
    const QString droneId = jsonString(reply, "drone_id");
    if (token.isEmpty() || expiresAt <= 0 || droneId.isEmpty()) {
        emit requestFailed(QStringLiteral("login"), QStringLiteral("bad_reply"),
                           tr("Unexpected reply from the server."));
        return;
    }

    QString key = jsonString(reply, "signing_key");
    if (!key.isEmpty()) {
        static const QRegularExpression hex64(QStringLiteral("^[0-9a-fA-F]{64}$"));
        if (!hex64.match(key).hasMatch()) {
            emit requestFailed(QStringLiteral("login"), QStringLiteral("bad_key"),
                               tr("The server sent an invalid drone key."));
            return;
        }
        QJsonObject stored;
        stored.insert(QStringLiteral("drone_id"), droneId);
        stored.insert(QStringLiteral("key"), key);
        if (!VimaanaSecureStore::put(kStoreDroneKey,
                                     QString::fromUtf8(QJsonDocument(stored).toJson(QJsonDocument::Compact)))) {
            emit requestFailed(QStringLiteral("login"), QStringLiteral("store_failed"),
                               tr("Could not store the drone key securely on this phone."));
            return;
        }
    } else {
        key = _storedKeyForDrone(droneId);
        if (key.isEmpty()) {
            emit requestFailed(QStringLiteral("login"), QStringLiteral("no_key"),
                               tr("This phone does not have the drone key. Please log in again."));
            return;
        }
    }

    if (_loggedIn && _hooks.unloadKey && !_droneId.isEmpty()) {
        _hooks.unloadKey(_keyName());
    }
    _token = token;
    _issuedAt = issuedAt;
    _expiresAt = expiresAt;
    _droneId = droneId;
    _username = jsonString(reply, "username");
    // Use the server's issue time as the earliest valid clock reading, so moving the clock back is caught.
    _lastSeen = qMax(clock(), issuedAt);

    if (!_hooks.loadKey || !_hooks.loadKey(_keyName(), key)) {
        _token.clear();
        emit requestFailed(QStringLiteral("login"), QStringLiteral("bad_key"),
                           tr("The drone key could not be loaded."));
        return;
    }
    key.fill(QLatin1Char('0'));

    _saveSession();
    _writePass.clear();
    _loginTicket.clear();
    _loginPassword.fill(QLatin1Char('0'));
    _loginPassword.clear();
    _setWriteDeadline(0);
    _setOtpTimes(0, 0);
    emit accountChanged();
    _setLoggedIn(true);
    emit loginSucceeded();
}

void VimaanaAuthManager::_checkSessionOnline()
{
    if (_token.isEmpty() || _pendingReply) {
        return;
    }
    QNetworkRequest request(QUrl(_serverUrl + QLatin1String(kApiPrefix) + QStringLiteral("/session/check")));
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    request.setRawHeader("Authorization", "Bearer " + _token.toUtf8());
    request.setTransferTimeout(kRequestTimeoutMs);
    QNetworkReply* reply = _network->post(request, QByteArray("{}"));
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            qCDebug(VimaanaAuthLog) << "Online session check skipped (offline):" << reply->errorString();
            return;  // offline is fine: the 30-day session keeps working
        }
        const QJsonObject obj = QJsonDocument::fromJson(reply->readAll()).object();
        if (obj.value(QStringLiteral("valid")).toBool()) {
            return;
        }
        const QString reason = jsonString(obj, "reason");
        qCInfo(VimaanaAuthLog) << "Server ended the session:" << reason;
        if (!_loggedIn) {
            return;
        }
        if (reason == QLatin1String("blocked")) {
            _wipeSession(false);
            emit loggedOut(tr("This drone has been blocked. Please contact Vimaana support."));
        } else if (reason == QLatin1String("expired")) {
            _wipeSession(true);
            emit loggedOut(tr("Your 30-day session has ended. Please log in again."));
        } else {
            _wipeSession(false);
            emit loggedOut(
                tr("You were logged out by the server (password changed or session ended). Please log in again."));
        }
    });
}

void VimaanaAuthManager::_setWriteDeadline(qint64 ms)
{
    if (_writeDeadlineMs != ms) {
        _writeDeadlineMs = ms;
        emit writeDeadlineChanged();
    }
}

void VimaanaAuthManager::_setOtpTimes(qint64 otpDeadlineMs, qint64 resendAvailableMs)
{
    if (_otpDeadlineMs != otpDeadlineMs || _resendAvailableMs != resendAvailableMs) {
        _otpDeadlineMs = otpDeadlineMs;
        _resendAvailableMs = resendAvailableMs;
        emit otpTimesChanged();
    }
}

void VimaanaAuthManager::_noteOtpSent(const QJsonObject& reply)
{
    // Times come from the server reply, so the screen always matches the server's rules.
    const qint64 ttl = reply.value(QStringLiteral("otp_ttl")).toInteger(15 * 60);
    const qint64 resend = reply.value(QStringLiteral("resend_after")).toInteger(60);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    _setOtpTimes(now + ttl * 1000, now + resend * 1000);
}

// ------------------------------------------------------------------------------------------------ network

void VimaanaAuthManager::_post(const QString& operation, const QString& route, const QJsonObject& body,
                               ReplyHandler onOk, const QString& bearer)
{
    if (_pendingReply) {
        emit requestFailed(operation, QStringLiteral("busy"), tr("Please wait for the current request to finish."));
        return;
    }
    QNetworkRequest request(QUrl(_serverUrl + QLatin1String(kApiPrefix) + route));
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    request.setTransferTimeout(kRequestTimeoutMs);
    if (!bearer.isEmpty()) {
        request.setRawHeader("Authorization", "Bearer " + bearer.toUtf8());
    }
    _pendingReply = _network->post(request, QJsonDocument(body).toJson(QJsonDocument::Compact));
    emit busyChanged();

    QNetworkReply* reply = _pendingReply;
    connect(reply, &QNetworkReply::finished, this, [this, reply, operation, onOk] {
        reply->deleteLater();
        if (_pendingReply != reply) {
            return;  // cancelled
        }
        _pendingReply = nullptr;
        emit busyChanged();

        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QJsonObject obj = QJsonDocument::fromJson(reply->readAll()).object();
        if (status == 0) {
            qCWarning(VimaanaAuthLog) << operation << "network error:" << reply->errorString();
            emit requestFailed(operation, QStringLiteral("network"),
                               tr("Cannot reach the Vimaana server. Check your internet connection and try again."));
            return;
        }
        if (status != 200) {
            const QString code = jsonString(obj, "error");
            QString message = jsonString(obj, "message");
            if (message.isEmpty()) {
                message = tr("Server error (%1). Please try again later.").arg(status);
            }
            qCInfo(VimaanaAuthLog) << operation << "failed:" << status << code;
            if (code == QLatin1String("write_expired") || code == QLatin1String("write_closed")) {
                _writePass.clear();
                _setWriteDeadline(0);
            } else if (code == QLatin1String("otp_expired") || code == QLatin1String("otp_locked") ||
                       code == QLatin1String("otp_invalid")) {
                // The OTP is gone on the server: no countdown, and a new OTP can be requested right away.
                _setOtpTimes(0, 0);
            } else if (code == QLatin1String("otp_cooldown")) {
                const qint64 wait = obj.value(QStringLiteral("retry_after")).toInteger(0);
                if (wait > 0) {
                    _setOtpTimes(_otpDeadlineMs, QDateTime::currentMSecsSinceEpoch() + wait * 1000);
                }
            }
            emit requestFailed(operation, code.isEmpty() ? QStringLiteral("http_%1").arg(status) : code, message);
            return;
        }
        onOk(obj);
    });
}

void VimaanaAuthManager::cancelPending()
{
    if (_pendingReply) {
        QNetworkReply* reply = _pendingReply;
        _pendingReply = nullptr;
        reply->abort();
        emit busyChanged();
    }
    _writePass.clear();
    _loginTicket.clear();
    _loginPassword.fill(QLatin1Char('0'));
    _loginPassword.clear();
    _setWriteDeadline(0);
    _setOtpTimes(0, 0);
}

bool VimaanaAuthManager::setTestServerUrl(const QString& url)
{
    if (!testBuild()) {
        return false;
    }
    const QUrl parsed(url.trimmed());
    if (!parsed.isValid() || (parsed.scheme() != QLatin1String("http") && parsed.scheme() != QLatin1String("https")) ||
        parsed.host().isEmpty()) {
        return false;
    }
    QString clean = parsed.toString(QUrl::StripTrailingSlash);
    while (clean.endsWith(QLatin1Char('/'))) {
        clean.chop(1);
    }
    QSettings().setValue(kTestServerSetting, clean);
    _serverUrl = clean;
    emit serverUrlChanged();
    return true;
}

// ------------------------------------------------------------------------------------------------ flows

void VimaanaAuthManager::startRegistration(const QString& droneId, const QString& email)
{
    _pendingDroneId = droneId.trimmed().toUpper();
    _pendingEmail = email.trimmed();
    emit pendingChanged();
    QJsonObject body{{"drone_id", _pendingDroneId}, {"email", _pendingEmail}, {"device_id", _deviceId()}};
    _post(QStringLiteral("register_start"), QStringLiteral("/register/start"), body, [this](const QJsonObject& obj) {
        _noteOtpSent(obj);
        emit otpSent(QStringLiteral("register"));
    });
}

void VimaanaAuthManager::startRecovery(const QString& purpose, const QString& droneId, const QString& email)
{
    _pendingDroneId = droneId.trimmed().toUpper();
    _pendingEmail = email.trimmed();
    emit pendingChanged();
    QJsonObject body{
        {"drone_id", _pendingDroneId}, {"email", _pendingEmail}, {"purpose", purpose}, {"device_id", _deviceId()}};
    _post(QStringLiteral("recover_start"), QStringLiteral("/recover/start"), body,
          [this, purpose](const QJsonObject& obj) {
              _noteOtpSent(obj);
              emit otpSent(purpose);
          });
}

void VimaanaAuthManager::resendOtp(const QString& purpose)
{
    if (purpose == QLatin1String("register")) {
        startRegistration(_pendingDroneId, _pendingEmail);
    } else if (purpose == QLatin1String("login")) {
        login(_pendingDroneId, _loginUsername, _loginPassword);
    } else {
        startRecovery(purpose, _pendingDroneId, _pendingEmail);
    }
}

void VimaanaAuthManager::verifyOtp(const QString& purpose, const QString& otp)
{
    QJsonObject body{
        {"drone_id", _pendingDroneId}, {"purpose", purpose}, {"otp", otp.trimmed()}, {"device_id", _deviceId()}};
    _post(QStringLiteral("otp_verify"), QStringLiteral("/otp/verify"), body, [this, purpose](const QJsonObject& obj) {
        _writePass = jsonString(obj, "write_pass");
        _setOtpTimes(0, 0);
        const qint64 seconds = obj.value(QStringLiteral("write_expires_in")).toInteger();
        // The server enforces the 5 minutes; this deadline only drives the countdown on screen.
        _setWriteDeadline(QDateTime::currentMSecsSinceEpoch() + seconds * 1000);
        emit otpVerified(purpose);
    });
}

void VimaanaAuthManager::completeRegistration(const QString& username, const QString& password)
{
    QJsonObject body{{"drone_id", _pendingDroneId},
                     {"write_pass", _writePass},
                     {"username", username.trimmed()},
                     {"password", password},
                     {"device_id", _deviceId()}};
    _post(QStringLiteral("register_complete"), QStringLiteral("/register/complete"), body,
          [this](const QJsonObject& obj) { _handleSession(obj); });
}

void VimaanaAuthManager::completeRecovery(const QString& purpose, const QString& newValue)
{
    QJsonObject body{
        {"drone_id", _pendingDroneId}, {"purpose", purpose}, {"write_pass", _writePass}, {"device_id", _deviceId()}};
    body.insert(purpose == QLatin1String("username") ? QStringLiteral("username") : QStringLiteral("password"),
                purpose == QLatin1String("username") ? newValue.trimmed() : newValue);
    _post(QStringLiteral("recover_complete"), QStringLiteral("/recover/complete"), body,
          [this, purpose](const QJsonObject&) {
              _writePass.clear();
              _setWriteDeadline(0);
              emit recoveryCompleted(purpose);
          });
}

void VimaanaAuthManager::login(const QString& droneId, const QString& username, const QString& password)
{
    _pendingDroneId = droneId.trimmed().toUpper();
    _loginUsername = username.trimmed();
    _loginPassword = password;
    emit pendingChanged();
    const bool needKey = _storedKeyForDrone(_pendingDroneId).isEmpty();
    QJsonObject body{{"drone_id", _pendingDroneId},
                     {"username", _loginUsername},
                     {"password", password},
                     {"device_id", _deviceId()},
                     {"need_key", needKey}};
    _post(QStringLiteral("login"), QStringLiteral("/login"), body, [this](const QJsonObject& obj) {
        if (jsonString(obj, "status") == QLatin1String("otp_required")) {
            _loginTicket = jsonString(obj, "login_ticket");
            _noteOtpSent(obj);
            emit otpSent(QStringLiteral("login"));
            return;
        }
        _handleSession(obj);
    });
}

void VimaanaAuthManager::verifyLoginOtp(const QString& otp)
{
    QJsonObject body{{"drone_id", _pendingDroneId},
                     {"login_ticket", _loginTicket},
                     {"otp", otp.trimmed()},
                     {"device_id", _deviceId()}};
    _post(QStringLiteral("login_verify"), QStringLiteral("/login/verify"), body,
          [this](const QJsonObject& obj) { _handleSession(obj); });
}

void VimaanaAuthManager::logout()
{
    const QString token = _token;
    _wipeSession(false);
    emit loggedOut(QString());
    if (!token.isEmpty()) {
        // Best effort: tell the server so the session can't be reused. Works offline too (local wipe above).
        QNetworkRequest request(QUrl(_serverUrl + QLatin1String(kApiPrefix) + QStringLiteral("/logout")));
        request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        request.setRawHeader("Authorization", "Bearer " + token.toUtf8());
        request.setTransferTimeout(kRequestTimeoutMs);
        QNetworkReply* reply = _network->post(request, QByteArray("{}"));
        connect(reply, &QNetworkReply::finished, reply, &QObject::deleteLater);
    }
}
