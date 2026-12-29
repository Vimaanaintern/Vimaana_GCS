#pragma once

#include <QtCore/QJsonObject>
#include <QtCore/QLoggingCategory>
#include <QtCore/QObject>
#include <QtCore/QString>
#include <QtCore/QTimer>
#include <QtCore/QUrl>
#ifndef VIMAANA_AUTH_STANDALONE_TEST
#include <QtQmlIntegration/QtQmlIntegration>
#endif
#include <functional>

class QNetworkAccessManager;
class QNetworkReply;

Q_DECLARE_LOGGING_CATEGORY(VimaanaAuthLog)

/// \brief Vimaana GCS account login.
///
/// Flow (server API: tools/vimaana_auth_server):
///  - Register:  startRegistration(droneId, email) -> verifyOtp("register", otp) -> completeRegistration(user, pass)
///               => 30-day session + the drone's signing key.
///  - Recover:   startRecovery("username"|"password", droneId, email) -> verifyOtp(purpose, otp) ->
///               completeRecovery(purpose, newValue). The next login on this phone receives the key.
///  - Login:     login(droneId, user, pass). If this phone does not hold the drone's key, the server sends an
///               email OTP first: verifyLoginOtp(otp).
///  - The session lasts 30 days and works offline. The key is kept encrypted (Android Keystore) and is
///    loaded into the signing store (memory only) while the session is valid. Logout wipes both.
///  - Until the user is logged in, no drone link can be created (LinkManager login gate).
class VimaanaAuthManager : public QObject
{
    Q_OBJECT
#ifndef VIMAANA_AUTH_STANDALONE_TEST
    QML_ANONYMOUS
#endif

    Q_PROPERTY(bool loggedIn READ loggedIn NOTIFY loggedInChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(QString username READ username NOTIFY accountChanged)
    Q_PROPERTY(QString droneId READ droneId NOTIFY accountChanged)
    Q_PROPERTY(qint64 sessionExpiresAt READ sessionExpiresAt NOTIFY accountChanged)
    Q_PROPERTY(qint64 writeDeadlineMs READ writeDeadlineMs NOTIFY writeDeadlineChanged)
    Q_PROPERTY(qint64 otpDeadlineMs READ otpDeadlineMs NOTIFY otpTimesChanged)
    Q_PROPERTY(qint64 resendAvailableMs READ resendAvailableMs NOTIFY otpTimesChanged)
    Q_PROPERTY(QString serverUrl READ serverUrl NOTIFY serverUrlChanged)
    Q_PROPERTY(bool testBuild READ testBuild CONSTANT)
    Q_PROPERTY(QString supportContact READ supportContact CONSTANT)
    Q_PROPERTY(QString pendingEmail READ pendingEmail NOTIFY pendingChanged)
    Q_PROPERTY(QString pendingDroneId READ pendingDroneId NOTIFY pendingChanged)

public:
    /// Hooks into the rest of the app; replaced by stubs in the standalone test.
    struct Hooks
    {
        std::function<bool(const QString& name, const QString& hexKey)> loadKey;
        std::function<void(const QString& name)> unloadKey;
        std::function<void(bool open)> setLinkGateOpen;
        std::function<void()> startAutoConnectedLinks;
        std::function<void()> disconnectAllLinks;
    };

    static VimaanaAuthManager* instance();

    explicit VimaanaAuthManager(QObject* parent = nullptr);
    ~VimaanaAuthManager() override;

    void setHooks(const Hooks& hooks) { _hooks = hooks; }

    /// Load the stored session (call once at startup, before the UI is created).
    void init();

    /// Call where the app used to start its auto-connected links; they start now or right after login.
    void appStartupComplete();

    bool loggedIn() const { return _loggedIn; }

    bool busy() const { return _pendingReply != nullptr; }

    QString username() const { return _username; }

    QString droneId() const { return _droneId; }

    qint64 sessionExpiresAt() const { return _expiresAt; }

    qint64 writeDeadlineMs() const { return _writeDeadlineMs; }

    /// When the current OTP stops being valid (0 = no OTP pending). Display only: the server decides.
    qint64 otpDeadlineMs() const { return _otpDeadlineMs; }

    /// When "Resend OTP" is allowed again (0 = now).
    qint64 resendAvailableMs() const { return _resendAvailableMs; }

    QString serverUrl() const { return _serverUrl; }

    bool testBuild() const;
    QString supportContact() const;

    QString pendingEmail() const { return _pendingEmail; }

    QString pendingDroneId() const { return _pendingDroneId; }

    Q_INVOKABLE void startRegistration(const QString& droneId, const QString& email);
    Q_INVOKABLE void startRecovery(const QString& purpose, const QString& droneId, const QString& email);
    Q_INVOKABLE void verifyOtp(const QString& purpose, const QString& otp);
    Q_INVOKABLE void resendOtp(const QString& purpose);
    Q_INVOKABLE void completeRegistration(const QString& username, const QString& password);
    Q_INVOKABLE void completeRecovery(const QString& purpose, const QString& newValue);
    Q_INVOKABLE void login(const QString& droneId, const QString& username, const QString& password);
    Q_INVOKABLE void verifyLoginOtp(const QString& otp);
    Q_INVOKABLE void logout();
    Q_INVOKABLE void cancelPending();
    /// Test builds only: point the app at a test server (e.g. http://192.168.1.20:8000).
    Q_INVOKABLE bool setTestServerUrl(const QString& url);

    /// Seconds since epoch; replaceable in the standalone test.
    std::function<qint64()> clock;

signals:
    void loggedInChanged();
    void busyChanged();
    void accountChanged();
    void writeDeadlineChanged();
    void otpTimesChanged();
    void serverUrlChanged();
    void pendingChanged();

    void otpSent(const QString& purpose);      ///< register / username / password / login
    void otpVerified(const QString& purpose);  ///< write window open (see writeDeadlineMs)
    void recoveryCompleted(const QString& purpose);
    void loginSucceeded();
    void requestFailed(const QString& operation, const QString& code, const QString& message);
    void loggedOut(const QString& reason);  ///< empty reason = user pressed Logout

private:
    using ReplyHandler = std::function<void(const QJsonObject&)>;

    void _post(const QString& operation, const QString& route, const QJsonObject& body, ReplyHandler onOk,
               const QString& bearer = QString());
    void _handleSession(const QJsonObject& reply);
    void _setLoggedIn(bool loggedIn);
    void _saveSession();
    void _wipeSession(bool keepKey);
    void _touchLastSeen();
    void _checkSessionOnline();
    void _setWriteDeadline(qint64 ms);
    void _setOtpTimes(qint64 otpDeadlineMs, qint64 resendAvailableMs);
    void _noteOtpSent(const QJsonObject& reply);
    QString _deviceId();
    QString _keyName() const;
    bool _sessionTimeValid() const;
    QString _storedKeyForDrone(const QString& droneId) const;

    Hooks _hooks;
    QNetworkAccessManager* _network = nullptr;
    QNetworkReply* _pendingReply = nullptr;
    QTimer _lastSeenTimer;
    QTimer _onlineCheckTimer;

    bool _loggedIn = false;
    bool _startupComplete = false;
    bool _linksStarted = false;
    QString _serverUrl;
    QString _token;
    QString _username;
    QString _droneId;
    qint64 _issuedAt = 0;
    qint64 _expiresAt = 0;
    qint64 _lastSeen = 0;

    // in-progress flow (memory only)
    QString _pendingDroneId;
    QString _pendingEmail;
    QString _writePass;
    QString _loginTicket;
    QString _loginUsername;
    QString _loginPassword;
    qint64 _writeDeadlineMs = 0;
    qint64 _otpDeadlineMs = 0;
    QString _deviceIdCache;  ///< phone ID, same for every request of this app run
    qint64 _resendAvailableMs = 0;
};
