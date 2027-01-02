// Drives the real VimaanaAuthManager (src/Vimaana) against the real Python test server over HTTP.
// Each "app restart" is a fresh VimaanaAuthManager reading the same encrypted-store settings.

#include <memory>

#include <QtCore/QCoreApplication>
#include <QtCore/QDateTime>
#include <QtCore/QDir>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QProcess>
#include <QtCore/QRegularExpression>
#include <QtCore/QSettings>
#include <QtCore/QStandardPaths>
#include <QtCore/QTemporaryDir>
#include <QtNetwork/QTcpServer>
#include <QtTest/QSignalSpy>
#include <QtTest/QTest>

#include "VimaanaAuthManager.h"
#include "VimaanaSecureStore.h"

namespace {
const QString kDrone = QStringLiteral("VT-7K3F-9QX2");
const QString kEmail = QStringLiteral("buyer@example.com");
const QString kKey = QStringLiteral("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
}  // namespace

struct FakeApp
{
    QString loadedName;
    QString loadedKey;
    bool gateOpen = false;
    int linkStarts = 0;
    int disconnects = 0;
    int loads = 0;
};

class AuthLogicTest : public QObject
{
    Q_OBJECT

private:
    QTemporaryDir _tmp;
    QProcess _server;
    QByteArray _serverOut;
    QString _url;
    QString _db;  ///< PostgreSQL URL of the test database
    FakeApp _app;
    std::unique_ptr<VimaanaAuthManager> _auth;
    qint64 _clockOffset = 0;

    int otpCount() const
    {
        return QString::fromUtf8(_serverOut).count(QRegularExpression(QStringLiteral("is: \\d{6}")));
    }

    QString waitOtp(int before)
    {
        if (!QTest::qWaitFor([&] { return otpCount() > before; }, 5000)) {
            return QString();
        }
        QString last;
        auto it = QRegularExpression(QStringLiteral("is: (\\d{6})")).globalMatch(QString::fromUtf8(_serverOut));
        while (it.hasNext()) {
            last = it.next().captured(1);
        }
        return last;
    }

    void cli(const QStringList& args)
    {
        QProcess p;
        p.start(QStringLiteral("python3"), QStringList{QStringLiteral(VIMAANA_SERVER_DIR "/vimaana_auth_server.py"),
                                                       QStringLiteral("--database-url"), _db} +
                                               args);
        QVERIFY(p.waitForFinished(15000));
        QCOMPARE(p.exitCode(), 0);
    }

    /// Simulates starting the app: new manager, stored session loaded, then startup completes.
    void restartApp(const QString& serverUrl = QString())
    {
        _auth.reset();
        _app = FakeApp{};
        _auth = std::make_unique<VimaanaAuthManager>();
        _auth->clock = [this] { return QDateTime::currentSecsSinceEpoch() + _clockOffset; };
        VimaanaAuthManager::Hooks hooks;
        hooks.loadKey = [this](const QString& name, const QString& hex) {
            _app.loadedName = name;
            _app.loadedKey = hex;
            _app.loads++;
            return hex.size() == 64;
        };
        hooks.unloadKey = [this](const QString& name) {
            if (_app.loadedName == name) {
                _app.loadedName.clear();
                _app.loadedKey.clear();
            }
        };
        hooks.setLinkGateOpen = [this](bool open) { _app.gateOpen = open; };
        hooks.startAutoConnectedLinks = [this] { _app.linkStarts++; };
        hooks.disconnectAllLinks = [this] { _app.disconnects++; };
        _auth->setHooks(hooks);
        QVERIFY(_auth->setTestServerUrl(serverUrl.isEmpty() ? _url : serverUrl));
        _auth->init();
        _auth->appStartupComplete();
    }

    bool waitSignal(QSignalSpy& spy, QSignalSpy& failSpy, int timeout = 8000)
    {
        const bool ok = QTest::qWaitFor([&] { return spy.count() > 0 || failSpy.count() > 0; }, timeout);
        if (failSpy.count() > 0) {
            qWarning() << "requestFailed:" << failSpy.first();
        }
        return ok && spy.count() > 0;
    }

    QString storedSessionJson() const { return VimaanaSecureStore::get(QStringLiteral("session")); }

    void registerAccount(const QString& user, const QString& pass)
    {
        QSignalSpy sent(_auth.get(), &VimaanaAuthManager::otpSent);
        QSignalSpy verified(_auth.get(), &VimaanaAuthManager::otpVerified);
        QSignalSpy done(_auth.get(), &VimaanaAuthManager::loginSucceeded);
        QSignalSpy failed(_auth.get(), &VimaanaAuthManager::requestFailed);
        const int before = otpCount();
        _auth->startRegistration(kDrone.toLower(), kEmail);
        QVERIFY(waitSignal(sent, failed));
        QCOMPARE(sent.first().at(0).toString(), QStringLiteral("register"));
        _auth->verifyOtp(QStringLiteral("register"), waitOtp(before));
        QVERIFY(waitSignal(verified, failed));
        _auth->completeRegistration(user, pass);
        QVERIFY(waitSignal(done, failed));
    }

private slots:

    void initTestCase()
    {
        QVERIFY(_tmp.isValid());
        QCoreApplication::setOrganizationName(QStringLiteral("VimaanaAuthTest"));
        QCoreApplication::setApplicationName(QStringLiteral("VimaanaAuthTest"));
        QStandardPaths::setTestModeEnabled(true);
        QSettings().clear();
        // PostgreSQL test database: wiped at the start of every run.
        _db = qEnvironmentVariable("VIMAANA_TEST_DATABASE_URL",
                                   QStringLiteral("postgresql://vimaana:vimaana-test@localhost:5432/vimaana_gcs_test"));
        cli({QStringLiteral("reset-db"), QStringLiteral("--yes")});
        cli({QStringLiteral("add-drone"), QStringLiteral("--drone-id"), kDrone, QStringLiteral("--email"), kEmail,
             QStringLiteral("--key"), kKey});

        QTcpServer probe;
        QVERIFY(probe.listen(QHostAddress::LocalHost, 0));
        const quint16 port = probe.serverPort();
        probe.close();
        _url = QStringLiteral("http://127.0.0.1:%1").arg(port);

        connect(&_server, &QProcess::readyReadStandardOutput, this,
                [this] { _serverOut += _server.readAllStandardOutput(); });
        _server.setProcessChannelMode(QProcess::MergedChannels);
        _server.start(QStringLiteral("python3"),
                      {QStringLiteral("-u"), QStringLiteral(VIMAANA_SERVER_DIR "/vimaana_auth_server.py"),
                       QStringLiteral("--database-url"), _db, QStringLiteral("serve"), QStringLiteral("--host"),
                       QStringLiteral("127.0.0.1"), QStringLiteral("--port"), QString::number(port)});
        QVERIFY(_server.waitForStarted());
        QVERIFY(QTest::qWaitFor([this] { return _serverOut.contains("TEST server on"); }, 8000));
    }

    void cleanupTestCase()
    {
        _auth.reset();
        _server.kill();
        _server.waitForFinished();
    }

    void t01_firstStartIsLoggedOutAndLinksBlocked()
    {
        restartApp();
        QVERIFY(!_auth->loggedIn());
        QVERIFY(!_app.gateOpen);
        QCOMPARE(_app.linkStarts, 0);
        QVERIFY(_auth->testBuild());
    }

    void t02_wrongEmailAndUnknownDroneRejected()
    {
        QSignalSpy failed(_auth.get(), &VimaanaAuthManager::requestFailed);
        _auth->startRegistration(kDrone, QStringLiteral("someone@else.com"));
        QVERIFY(QTest::qWaitFor([&] { return failed.count() == 1; }, 8000));
        QCOMPARE(failed.first().at(1).toString(), QStringLiteral("no_match"));
    }

    void t03_wrongOtpReportsAttemptsLeft()
    {
        QSignalSpy sent(_auth.get(), &VimaanaAuthManager::otpSent);
        QSignalSpy failed(_auth.get(), &VimaanaAuthManager::requestFailed);
        const int before = otpCount();
        _auth->startRegistration(kDrone, kEmail);
        QVERIFY(waitSignal(sent, failed));
        const QString good = waitOtp(before);
        _auth->verifyOtp(QStringLiteral("register"),
                         good == QLatin1String("000000") ? QStringLiteral("111111") : QStringLiteral("000000"));
        QVERIFY(QTest::qWaitFor([&] { return failed.count() == 1; }, 8000));
        QCOMPARE(failed.first().at(1).toString(), QStringLiteral("otp_wrong"));
        QVERIFY(failed.first().at(2).toString().contains(QStringLiteral("4 attempt")));
        // the right code still works and opens the 5-minute window
        failed.clear();
        QSignalSpy verified(_auth.get(), &VimaanaAuthManager::otpVerified);
        _auth->verifyOtp(QStringLiteral("register"), good);
        QVERIFY(waitSignal(verified, failed));
        const qint64 left = _auth->writeDeadlineMs() - QDateTime::currentMSecsSinceEpoch();
        QVERIFY2(left > 290000 && left <= 300000, qPrintable(QString::number(left)));
        // weak password is refused by the server, window stays usable
        failed.clear();
        _auth->completeRegistration(QStringLiteral("pilot01"), QStringLiteral("short"));
        QVERIFY(QTest::qWaitFor([&] { return failed.count() == 1; }, 8000));
        QCOMPARE(failed.first().at(1).toString(), QStringLiteral("bad_password"));
        failed.clear();
        QSignalSpy done(_auth.get(), &VimaanaAuthManager::loginSucceeded);
        _auth->completeRegistration(QStringLiteral("pilot01"), QStringLiteral("Secret123"));
        QVERIFY(waitSignal(done, failed));
    }

    void t04_registrationLogsInLoadsKeyAndStartsLinks()
    {
        QVERIFY(_auth->loggedIn());
        QCOMPARE(_app.loadedKey, kKey);
        QCOMPARE(_app.loadedName, QStringLiteral("Vimaana drone ") + kDrone);
        QVERIFY(_app.gateOpen);
        QCOMPARE(_app.linkStarts, 1);
        QCOMPARE(_auth->username(), QStringLiteral("pilot01"));
        QCOMPARE(_auth->droneId(), kDrone);
        const qint64 days = (_auth->sessionExpiresAt() - QDateTime::currentSecsSinceEpoch()) / 86400;
        QVERIFY2(days == 29 || days == 30, qPrintable(QString::number(days)));
        QCOMPARE(_auth->writeDeadlineMs(), qint64(0));
        // welcome mail with username, drone ID and email; no password, no key
        const QString out = QString::fromUtf8(_serverOut);
        QVERIFY(out.contains(QStringLiteral("Username: pilot01")));
        QVERIFY(!out.contains(QStringLiteral("Secret123")));
        QVERIFY(!out.contains(kKey));
    }

    void t05_registeringSameDroneAgainIsRefused()
    {
        QSignalSpy failed(_auth.get(), &VimaanaAuthManager::requestFailed);
        _auth->startRegistration(kDrone, kEmail);
        QVERIFY(QTest::qWaitFor([&] { return failed.count() == 1; }, 8000));
        QCOMPARE(failed.first().at(1).toString(), QStringLiteral("already_registered"));
    }

    void t06_restartOfflineStaysLoggedIn()
    {
        restartApp(QStringLiteral("http://127.0.0.1:1"));  // server unreachable
        QTest::qWait(500);
        QVERIFY(_auth->loggedIn());
        QCOMPARE(_app.loadedKey, kKey);
        QVERIFY(_app.gateOpen);
        QCOMPARE(_app.linkStarts, 1);
        QVERIFY(!storedSessionJson().contains(kKey));  // key not inside the session record
    }

    void t07_clockMovedBackNeedsOnlineLogin()
    {
        _clockOffset = -2 * 86400;
        restartApp();
        QVERIFY(!_auth->loggedIn());
        QVERIFY(!_app.gateOpen);
        QCOMPARE(_app.linkStarts, 0);
        QCOMPARE(_auth->username(), QStringLiteral("pilot01"));  // pre-filled for the login screen
        _clockOffset = 0;
    }

    void t08_after30DaysLoginOnlineWithoutOtpUsesStoredKey()
    {
        _clockOffset = 31 * 86400;
        restartApp();
        QVERIFY(!_auth->loggedIn());
        _clockOffset = 0;
        QSignalSpy done(_auth.get(), &VimaanaAuthManager::loginSucceeded);
        QSignalSpy sent(_auth.get(), &VimaanaAuthManager::otpSent);
        QSignalSpy failed(_auth.get(), &VimaanaAuthManager::requestFailed);
        _auth->login(kDrone, QStringLiteral("pilot01"), QStringLiteral("Secret123"));
        QVERIFY(waitSignal(done, failed));
        QCOMPARE(sent.count(), 0);  // key already on this phone: no OTP
        QCOMPARE(_app.loadedKey, kKey);
        QVERIFY(_app.gateOpen);
        QCOMPARE(_app.linkStarts, 1);
    }

    void t09_wrongPasswordFails()
    {
        restartApp();
        _auth->logout();
        QSignalSpy failed(_auth.get(), &VimaanaAuthManager::requestFailed);
        _auth->login(kDrone, QStringLiteral("pilot01"), QStringLiteral("Wrong999"));
        QVERIFY(QTest::qWaitFor([&] { return failed.count() == 1; }, 8000));
        QCOMPARE(failed.first().at(1).toString(), QStringLiteral("bad_credentials"));
    }

    void t10_logoutWipesKeyAndClosesGate_thenLoginNeedsEmailOtp()
    {
        QVERIFY(!_auth->loggedIn());
        QVERIFY(_app.loadedKey.isEmpty());
        QVERIFY(!_app.gateOpen);
        QVERIFY(_app.disconnects >= 1);
        QVERIFY(VimaanaSecureStore::get(QStringLiteral("drone_key")).isEmpty());
        QVERIFY(storedSessionJson().isEmpty());

        QSignalSpy sent(_auth.get(), &VimaanaAuthManager::otpSent);
        QSignalSpy done(_auth.get(), &VimaanaAuthManager::loginSucceeded);
        QSignalSpy failed(_auth.get(), &VimaanaAuthManager::requestFailed);
        const int before = otpCount();
        _auth->login(kDrone, QStringLiteral("pilot01"), QStringLiteral("Secret123"));
        QVERIFY(waitSignal(sent, failed));
        QCOMPARE(sent.first().at(0).toString(), QStringLiteral("login"));
        QVERIFY(!_auth->loggedIn());
        _auth->verifyLoginOtp(waitOtp(before));
        QVERIFY(waitSignal(done, failed));
        QCOMPARE(_app.loadedKey, kKey);
        QVERIFY(_app.gateOpen);
    }

    void t11_forgotPasswordThenLoginGetsKeyWithoutSecondOtp()
    {
        _auth->logout();
        QSignalSpy sent(_auth.get(), &VimaanaAuthManager::otpSent);
        QSignalSpy verified(_auth.get(), &VimaanaAuthManager::otpVerified);
        QSignalSpy recovered(_auth.get(), &VimaanaAuthManager::recoveryCompleted);
        QSignalSpy failed(_auth.get(), &VimaanaAuthManager::requestFailed);
        int before = otpCount();
        _auth->startRecovery(QStringLiteral("password"), kDrone, kEmail);
        QVERIFY(waitSignal(sent, failed));
        _auth->verifyOtp(QStringLiteral("password"), waitOtp(before));
        QVERIFY(waitSignal(verified, failed));
        _auth->completeRecovery(QStringLiteral("password"), QStringLiteral("NewPass456"));
        QVERIFY(waitSignal(recovered, failed));
        QCOMPARE(_auth->writeDeadlineMs(), qint64(0));

        QSignalSpy done(_auth.get(), &VimaanaAuthManager::loginSucceeded);
        sent.clear();
        before = otpCount();
        _auth->login(kDrone, QStringLiteral("pilot01"), QStringLiteral("NewPass456"));
        QVERIFY(waitSignal(done, failed));
        QCOMPARE(sent.count(), 0);
        QCOMPARE(_app.loadedKey, kKey);
    }

    void t12_forgotUsername()
    {
        QSignalSpy sent(_auth.get(), &VimaanaAuthManager::otpSent);
        QSignalSpy verified(_auth.get(), &VimaanaAuthManager::otpVerified);
        QSignalSpy recovered(_auth.get(), &VimaanaAuthManager::recoveryCompleted);
        QSignalSpy failed(_auth.get(), &VimaanaAuthManager::requestFailed);
        const int before = otpCount();
        _auth->startRecovery(QStringLiteral("username"), kDrone, kEmail);
        QVERIFY(waitSignal(sent, failed));
        _auth->verifyOtp(QStringLiteral("username"), waitOtp(before));
        QVERIFY(waitSignal(verified, failed));
        _auth->completeRecovery(QStringLiteral("username"), QStringLiteral("pilot02"));
        QVERIFY(waitSignal(recovered, failed));
        QSignalSpy done(_auth.get(), &VimaanaAuthManager::loginSucceeded);
        _auth->login(kDrone, QStringLiteral("pilot02"), QStringLiteral("NewPass456"));
        QVERIFY(waitSignal(done, failed));
        QCOMPARE(_auth->username(), QStringLiteral("pilot02"));
    }

    void t13_blockedDroneIsLoggedOutAtNextOnlineCheck()
    {
        QVERIFY(_auth->loggedIn());
        cli({QStringLiteral("block"), QStringLiteral("--drone-id"), kDrone});
        restartApp();
        QSignalSpy out(_auth.get(), &VimaanaAuthManager::loggedOut);
        QVERIFY(QTest::qWaitFor([&] { return out.count() == 1; }, 8000));
        QVERIFY(out.first().at(0).toString().contains(QStringLiteral("blocked")));
        QVERIFY(!_auth->loggedIn());
        QVERIFY(_app.loadedKey.isEmpty());
        QVERIFY(!_app.gateOpen);
        QVERIFY(VimaanaSecureStore::get(QStringLiteral("drone_key")).isEmpty());
        cli({QStringLiteral("unblock"), QStringLiteral("--drone-id"), kDrone});
    }

    void t14_serverDownShowsNetworkError()
    {
        restartApp(QStringLiteral("http://127.0.0.1:1"));
        QSignalSpy failed(_auth.get(), &VimaanaAuthManager::requestFailed);
        _auth->login(kDrone, QStringLiteral("pilot02"), QStringLiteral("NewPass456"));
        QVERIFY(QTest::qWaitFor([&] { return failed.count() == 1; }, 25000));
        QCOMPARE(failed.first().at(1).toString(), QStringLiteral("network"));
    }

    void t15_testServerUrlValidation()
    {
        QVERIFY(!_auth->setTestServerUrl(QStringLiteral("ftp://x")));
        QVERIFY(!_auth->setTestServerUrl(QStringLiteral("not a url")));
        QVERIFY(_auth->setTestServerUrl(QStringLiteral("http://192.168.1.20:8000/")));
        QCOMPARE(_auth->serverUrl(), QStringLiteral("http://192.168.1.20:8000"));
    }
};

QTEST_GUILESS_MAIN(AuthLogicTest)
#include "vimaana_auth_logic_test.moc"
