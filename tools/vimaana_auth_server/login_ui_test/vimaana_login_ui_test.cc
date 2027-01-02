// End-to-end UI test: real VimaanaLoginScreen.qml + real VimaanaAuthManager + Python test server.
// QGC controls are replaced by simple stand-ins (mocks/), so the screenshots show layout and flow, not the exact
// Vimaana styling. Usage: QT_QPA_PLATFORM=offscreen ./vimaana_login_ui_test <screenshot-dir>

#include <cstdio>

#include <QtCore/QDir>
#include <QtCore/QProcess>
#include <QtCore/QRegularExpression>
#include <QtCore/QSettings>
#include <QtCore/QStandardPaths>
#include <QtGui/QColor>
#include <QtGui/QGuiApplication>
#include <QtGui/QImage>
#include <QtNetwork/QTcpServer>
#include <QtQml/QQmlAbstractUrlInterceptor>
#include <QtQml/QQmlEngine>
#include <QtQuick/QQuickItem>
#include <QtQuick/QQuickView>
#include <QtTest/QTest>

#include "VimaanaAuthManager.h"

class MockGlobal : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QObject* vimaanaAuth READ vimaanaAuth CONSTANT)
public:
    explicit MockGlobal(QObject* auth)
        : _auth(auth)
    {}

    QObject* vimaanaAuth() const { return _auth; }

private:
    QObject* _auth;
};

class ResInterceptor : public QQmlAbstractUrlInterceptor
{
public:
    QUrl intercept(const QUrl& url, DataType) override
    {
        if (url.isLocalFile() && url.path().startsWith(QLatin1String("/res/"))) {
            return QUrl::fromLocalFile(QStringLiteral(VIMAANA_REPO_DIR "/resources/") + url.path().mid(5));
        }
        return url;
    }
};

static int g_failures = 0;
#define CHECK(cond, what)                                                 \
    do {                                                                  \
        if (cond) {                                                       \
            std::printf("PASS  %s\n", what);                              \
        } else {                                                          \
            std::printf("FAIL  %s  (%s:%d)\n", what, __FILE__, __LINE__); \
            ++g_failures;                                                 \
        }                                                                 \
    } while (0)

int main(int argc, char* argv[])
{
    QQuickWindow::setGraphicsApi(QSGRendererInterface::Software);
    QGuiApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("VimaanaUiTest"));
    QCoreApplication::setApplicationName(QStringLiteral("VimaanaUiTest"));
    QStandardPaths::setTestModeEnabled(true);
    QSettings().clear();
    const QString outDir = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("screens");
    QDir().mkpath(outDir);

    // ---- test server
    // PostgreSQL test database: wiped at the start of every run.
    const QString db =
        qEnvironmentVariable("VIMAANA_TEST_DATABASE_URL",
                             QStringLiteral("postgresql://vimaana:vimaana-test@localhost:5432/vimaana_gcs_test"));
    const QString script = QStringLiteral(VIMAANA_REPO_DIR "/tools/vimaana_auth_server/vimaana_auth_server.py");
    {
        QProcess p;
        p.start(QStringLiteral("python3"),
                {script, QStringLiteral("--database-url"), db, QStringLiteral("reset-db"), QStringLiteral("--yes")});
        p.waitForFinished(15000);
    }
    {
        QProcess p;
        p.start(QStringLiteral("python3"), {script, QStringLiteral("--database-url"), db, QStringLiteral("add-drone"),
                                            QStringLiteral("--drone-id"), QStringLiteral("VT-7K3F-9QX2"),
                                            QStringLiteral("--email"), QStringLiteral("buyer@example.com")});
        p.waitForFinished(15000);
    }
    QTcpServer probe;
    probe.listen(QHostAddress::LocalHost, 0);
    const quint16 port = probe.serverPort();
    probe.close();
    QByteArray serverOut;
    QProcess server;
    server.setProcessChannelMode(QProcess::MergedChannels);
    QObject::connect(&server, &QProcess::readyReadStandardOutput, [&] { serverOut += server.readAllStandardOutput(); });
    server.start(
        QStringLiteral("python3"),
        {QStringLiteral("-u"), script, QStringLiteral("--database-url"), db, QStringLiteral("serve"),
         QStringLiteral("--host"), QStringLiteral("127.0.0.1"), QStringLiteral("--port"), QString::number(port)});
    (void) QTest::qWaitFor([&] { return serverOut.contains("TEST server on"); }, 8000);

    auto otpCount = [&] {
        return QString::fromUtf8(serverOut).count(QRegularExpression(QStringLiteral("is: \\d{6}")));
    };
    auto lastOtp = [&](int before) {
        (void) QTest::qWaitFor([&] { return otpCount() > before; }, 5000);
        QString last;
        auto it = QRegularExpression(QStringLiteral("is: (\\d{6})")).globalMatch(QString::fromUtf8(serverOut));
        while (it.hasNext()) {
            last = it.next().captured(1);
        }
        return last;
    };

    // ---- app pieces
    VimaanaAuthManager auth;
    bool gateOpen = false;
    VimaanaAuthManager::Hooks hooks;
    hooks.loadKey = [](const QString&, const QString& hex) { return hex.size() == 64; };
    hooks.unloadKey = [](const QString&) {};
    hooks.setLinkGateOpen = [&](bool open) { gateOpen = open; };
    hooks.startAutoConnectedLinks = [] {};
    hooks.disconnectAllLinks = [] {};
    auth.setHooks(hooks);
    auth.setTestServerUrl(QStringLiteral("http://127.0.0.1:%1").arg(port));
    auth.init();
    auth.appStartupComplete();

    MockGlobal global(&auth);
    qmlRegisterSingletonInstance("QGroundControl", 1, 0, "QGroundControl", &global);

    QQuickView view;
    ResInterceptor interceptor;
    view.engine()->addUrlInterceptor(&interceptor);
    view.engine()->addImportPath(QStringLiteral(VIMAANA_MOCKS_DIR));
    view.setResizeMode(QQuickView::SizeRootObjectToView);
    view.resize(960, 540);  // landscape, like a 7" 1920x1080 smart RC at 2x density
    view.setSource(QUrl::fromLocalFile(QStringLiteral(VIMAANA_REPO_DIR "/src/MainWindow/VimaanaLoginScreen.qml")));
    if (view.status() != QQuickView::Ready) {
        for (const auto& e : view.errors()) {
            std::printf("QML error: %s\n", qPrintable(e.toString()));
        }
        return 2;
    }
    view.show();
    QQuickItem* root = view.rootObject();

    auto obj = [&](const char* name) {
        QObject* o = root->findChild<QObject*>(QStringLiteral("vimaana_") + QLatin1String(name));
        if (!o) {
            std::printf("missing control %s\n", name);
        }
        return o;
    };
    auto setText = [&](const char* name, const QString& text) {
        if (QObject* o = obj(name)) {
            o->setProperty("text", text);
        }
    };
    auto click = [&](const char* name) {
        if (QObject* o = obj(name)) {
            if (!o->property("enabled").toBool()) {
                std::printf("note: %s is disabled\n", name);
            }
            QMetaObject::invokeMethod(o, "clicked");
        }
    };
    auto page = [&] { return root->property("page").toString(); };
    auto waitPage = [&](const char* p) { return QTest::qWaitFor([&] { return page() == QLatin1String(p); }, 8000); };
    auto fits = [&](const char* what) {
        QTest::qWait(150);
        QObject* f = obj("flick");
        const double content = f->property("contentHeight").toDouble();
        const double visible = f->property("height").toDouble();
        CHECK(content <= visible + 1,
              qPrintable(QStringLiteral("%1 fits the landscape screen without scrolling (%2 / %3 px)")
                             .arg(QLatin1String(what))
                             .arg(content)
                             .arg(visible)));
    };
    auto shot = [&](const char* name) {
        QTest::qWait(150);
        view.grabWindow().save(outDir + QLatin1Char('/') + QLatin1String(name) + QStringLiteral(".png"));
    };

    // ---- 1. first start: login page, links blocked
    QTest::qWait(300);
    CHECK(page() == QLatin1String("login"), "first start shows the login page");
    CHECK(!gateOpen, "drone links are blocked before login");
    fits("login page");
    shot("01_login");

    // ---- 2. register: email + drone ID
    click("registerButton");
    CHECK(waitPage("registerStart"), "Register opens the email + drone ID page");
    setText("regEmail", QStringLiteral("not-an-email"));
    setText("regDroneId", QStringLiteral("VT-7K3F-9QX2"));
    click("sendRegOtpButton");
    CHECK(root->property("errorText").toString().contains(QStringLiteral("valid email")),
          "invalid email is caught on the phone");
    setText("regEmail", QStringLiteral("buyer@example.com"));
    fits("register page");
    shot("02_register");
    int before = otpCount();
    click("sendRegOtpButton");
    CHECK(waitPage("otp"), "valid email + drone ID sends an OTP");
    QTest::qWait(700);
    {
        const int otpLeft = root->property("otpSecondsLeft").toInt();
        const int resend = root->property("resendSeconds").toInt();
        CHECK(otpLeft > 890 && otpLeft <= 900 && obj("otpTimerLabel")->property("visible").toBool(),
              qPrintable(QStringLiteral("OTP page shows 15:00 OTP timer from the server (%1 s left)").arg(otpLeft)));
        CHECK(resend > 50 && resend <= 60, qPrintable(QStringLiteral("resend wait from server (%1 s)").arg(resend)));
    }
    fits("OTP page");
    shot("03_otp");

    // ---- 3. OTP -> set username/password (5:00 timer)
    setText("otpField", lastOtp(before));
    click("verifyButton");
    CHECK(waitPage("setCredentials"), "correct OTP opens username/password page");
    QTest::qWait(700);
    const int secs = root->property("writeSecondsLeft").toInt();
    CHECK(secs > 290 && secs <= 300, qPrintable(QStringLiteral("5:00 countdown running (%1 s left)").arg(secs)));
    setText("newUsername", QStringLiteral("pilot01"));
    setText("newPassword", QStringLiteral("Secret123"));
    setText("newPasswordConfirm", QStringLiteral("Secret999"));
    click("createAccountButton");
    CHECK(root->property("errorText").toString().contains(QStringLiteral("do not match")),
          "password mismatch is caught");
    fits("username/password page");
    shot("04_set_credentials_mismatch");
    setText("newPasswordConfirm", QStringLiteral("Secret123"));
    click("createAccountButton");
    CHECK(QTest::qWaitFor([&] { return auth.loggedIn(); }, 8000), "account created and logged in");
    CHECK(gateOpen, "drone links allowed after login");
    CHECK(serverOut.contains("Username: pilot01"), "welcome email sent with username");

    // ---- 4. logout
    auth.logout();
    CHECK(waitPage("login") && !auth.loggedIn() && !gateOpen, "logout returns to login and blocks links");
    CHECK(obj("loginDroneId")->property("text").toString() == QLatin1String("VT-7K3F-9QX2") &&
              obj("loginUsername")->property("text").toString() == QLatin1String("pilot01"),
          "after logout drone ID and username stay filled in");
    shot("05_logged_out");

    // ---- 5. forgot password
    click("forgotButton");
    CHECK(waitPage("forgotChoice"), "Forgot opens the choice page");
    fits("forgot choice page");
    shot("06_forgot_choice");
    click("forgotPasswordButton");
    CHECK(waitPage("forgotStart"), "Forgot password asks for drone ID + email");
    setText("forgotDroneId", QStringLiteral("VT-7K3F-9QX2"));
    setText("forgotEmail", QStringLiteral("buyer@example.com"));
    before = otpCount();
    click("sendRecoveryOtpButton");
    CHECK(waitPage("otp"), "recovery OTP sent");
    setText("otpField", lastOtp(before));
    click("verifyButton");
    CHECK(waitPage("setPassword"), "OTP opens new password page with timer");
    setText("resetPassword", QStringLiteral("NewPass456"));
    setText("resetPasswordConfirm", QStringLiteral("NewPass456"));
    fits("new password page");
    shot("07_set_new_password");
    click("savePasswordButton");
    CHECK(QTest::qWaitFor(
              [&] {
                  return page() == QLatin1String("login") &&
                         root->property("infoText").toString().contains(QStringLiteral("Password updated"));
              },
              8000),
          "password updated, back to login");
    shot("08_password_updated");

    // ---- 6. login after recovery on the same phone: key delivered without a second OTP
    setText("loginDroneId", QStringLiteral("VT-7K3F-9QX2"));
    setText("loginUsername", QStringLiteral("pilot01"));
    setText("loginPassword", QStringLiteral("NewPass456"));
    click("loginButton");
    CHECK(QTest::qWaitFor([&] { return auth.loggedIn(); }, 8000), "login after recovery works without second OTP");

    // ---- 7. new phone / after logout: login needs email OTP
    auth.logout();
    (void) waitPage("login");
    setText("loginPassword", QStringLiteral("NewPass456"));
    before = otpCount();
    click("loginButton");
    CHECK(waitPage("otp") && root->property("otpPurpose").toString() == QLatin1String("login"),
          "login without key asks for email OTP");
    shot("09_new_device_otp");
    setText("otpField", lastOtp(before));
    click("verifyButton");
    CHECK(QTest::qWaitFor([&] { return auth.loggedIn(); }, 8000), "new device OTP logs in");

    // ---- 8. wrong password message, support page
    auth.logout();
    (void) waitPage("login");
    setText("loginPassword", QStringLiteral("Wrong0000"));
    click("loginButton");
    CHECK(
        QTest::qWaitFor([&] { return root->property("errorText").toString().contains(QStringLiteral("wrong")); }, 8000),
        "wrong password shows an error");
    shot("10_wrong_password");
    {
        QObject* label = obj("errorLabel");
        CHECK(label && label->property("visible").toBool() &&
                  label->property("color").value<QColor>() == QColor(QStringLiteral("#D32F2F")),
              "error message is shown in red");
        QObject* field = obj("loginUsername");
        QObject* bg = field ? field->property("background").value<QObject*>() : nullptr;
        QObject* border = bg ? bg->property("border").value<QObject*>() : nullptr;
        CHECK(border && border->property("color").value<QColor>() == QColor(Qt::black) &&
                  border->property("width").toReal() >= 1,
              "text boxes have a black outline");
    }
    click("forgotButton");
    (void) waitPage("forgotChoice");
    click("supportButton");
    CHECK(waitPage("support"), "forgot-everything shows contact page");
    fits("support page");
    shot("11_support");

    // ---- 9. Back buttons on the OTP page and on every "set" page
    click("supportButton");
    root->setProperty("page", QStringLiteral("login"));
    click("forgotButton");
    (void) waitPage("forgotChoice");
    click("forgotUsernameButton");
    (void) waitPage("forgotStart");
    setText("forgotDroneId", QStringLiteral("VT-7K3F-9QX2"));
    setText("forgotEmail", QStringLiteral("buyer@example.com"));
    before = otpCount();
    click("sendRecoveryOtpButton");
    CHECK(waitPage("otp"), "forgot username: OTP sent");
    click("otpBackButton");
    CHECK(waitPage("forgotStart") &&
              obj("forgotEmail")->property("text").toString() == QLatin1String("buyer@example.com"),
          "OTP page Back returns to drone ID + email page (fields kept)");
    std::printf("      (waiting 61 s for the resend limit)\n");
    QTest::qWait(61000);
    before = otpCount();
    click("sendRecoveryOtpButton");
    CHECK(waitPage("otp"), "new OTP after going back");
    QTest::qWait(700);
    CHECK(root->property("otpSecondsLeft").toInt() > 890, "new OTP gets a fresh 15:00 OTP timer");
    setText("otpField", lastOtp(before));
    click("verifyButton");
    CHECK(waitPage("setUsername"), "OTP opens new username page");
    CHECK(obj("setUsernameBackButton")->property("visible").toBool() &&
              obj("setUsernameBackButton")->property("text").toString() == QLatin1String("Back"),
          "new username page has a Back button");
    shot("12_set_username_back");
    click("setUsernameBackButton");
    CHECK(waitPage("forgotStart") && auth.writeDeadlineMs() == 0,
          "Back from new username page closes the write window");
    root->setProperty("otpPurpose", QStringLiteral("password"));
    root->setProperty("page", QStringLiteral("setPassword"));
    click("setPasswordBackButton");
    CHECK(waitPage("forgotStart"), "Back from new password page returns to drone ID + email page");
    root->setProperty("page", QStringLiteral("setCredentials"));
    click("setCredentialsBackButton");
    CHECK(waitPage("registerStart"), "Back from username/password page returns to register page");
    root->setProperty("otpPurpose", QStringLiteral("register"));
    root->setProperty("page", QStringLiteral("otp"));
    click("otpBackButton");
    CHECK(waitPage("registerStart"), "OTP page Back (register) returns to register page");
    root->setProperty("otpPurpose", QStringLiteral("login"));
    root->setProperty("page", QStringLiteral("otp"));
    click("otpBackButton");
    CHECK(waitPage("login"), "OTP page Back (new phone login) returns to login");

    // ---- 10. smaller landscape phone and portrait fallback (desktop / tall windows)
    root->setProperty("page", QStringLiteral("setCredentials"));
    view.resize(800, 400);
    shot("13_small_phone_landscape");
    root->setProperty("page", QStringLiteral("login"));
    view.resize(560, 1000);
    shot("14_portrait_fallback");

    server.kill();
    server.waitForFinished();
    std::printf("\n%s: %d failure(s)\n", g_failures ? "FAILED" : "ALL PASSED", g_failures);
    return g_failures ? 1 : 0;
}

#include "vimaana_login_ui_test.moc"
