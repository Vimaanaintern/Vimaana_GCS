import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import QGroundControl
import QGroundControl.Controls

/// Vimaana GCS: full-screen login gate. Covers the whole app until the user is logged in.
/// Pages: login, registerStart, otp, setCredentials, forgotChoice, forgotStart, setUsername, setPassword, support.
Rectangle {
    id:     root
    color:  qgcPal.window

    property var    auth:           QGroundControl.vimaanaAuth
    property string page:           "login"
    property string otpPurpose:     ""      // register / username / password / login
    property string errorText:      ""
    property string infoText:       ""
    property int    resendSeconds:  0      // seconds until "Resend OTP" is allowed (from the server's times)
    property int    otpSecondsLeft: 0      // seconds the current OTP is still valid
    property int    writeSecondsLeft: 0

    readonly property real  _margin:        ScreenTools.defaultFontPixelWidth * 2
    readonly property real  _fieldWidth:    Math.min(ScreenTools.defaultFontPixelWidth * 42, width - _margin * 4)
    // The app is locked to landscape on Android (sensorLandscape), e.g. phones and smart RCs.
    readonly property bool  _landscape:     width > height * 1.15
    readonly property real  _headerWidth:   _landscape ? Math.min(ScreenTools.defaultFontPixelWidth * 38, width * 0.34) : _fieldWidth
    readonly property real  _formWidth:     _landscape ? Math.min(ScreenTools.defaultFontPixelWidth * 48, width * 0.52) : _fieldWidth
    readonly property real  _spacing:       ScreenTools.defaultFontPixelHeight * (_landscape ? 0.35 : 0.6)
    readonly property bool  _busy:          auth.busy
    readonly property bool  _writePage:     page === "setCredentials" || page === "setUsername" || page === "setPassword"
    readonly property bool  _timeUp:        _writePage && writeSecondsLeft <= 0
    readonly property bool  _otpExpired:    page === "otp" && otpSecondsLeft <= 0

    readonly property color _errorColor:    "#D32F2F"   // red
    readonly property color _infoColor:     "#2E7D32"   // green

    QGCPalette { id: qgcPal; colorGroupEnabled: true }

    // Blue buttons for the login screens: solid blue for the main action, light blue for the others.
    component LoginButton: QGCButton {
        showBorder:         false
        backgroundColor:    !enabled ? "#B0BEC5" : (primary ? "#1565C0" : "#E3F2FD")
        textColor:          !enabled ? "white" : ((primary || pressed) ? "white" : "#1565C0")
    }

    // Text boxes with a black outline.
    component LoginTextField: QGCTextField {
        Component.onCompleted: {
            if (background && background.border !== undefined) {
                background.border.width = Math.max(1, Math.round(ScreenTools.defaultFontPixelHeight / 14))
                background.border.color = "black"
            }
        }
    }

    // Swallow all input so nothing behind the login screen can be used.
    MouseArea { anchors.fill: parent; hoverEnabled: true; preventStealing: true; onWheel: (wheel) => wheel.accepted = true }

    function showPage(name) {
        errorText = ""
        page = name
    }

    function showError(message) {
        infoText = ""
        errorText = message
    }

    function mmss(seconds) {
        const s = Math.max(0, seconds)
        return Math.floor(s / 60) + ":" + ("0" + (s % 60)).slice(-2)
    }

    function validUsername(u) { return /^[A-Za-z0-9_.-]{4,32}$/.test(u) }
    function validPassword(p) { return p.length >= 8 && /[A-Za-z]/.test(p) && /[0-9]/.test(p) }
    function validEmail(e)    { return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e) }

    // OTP valid-for and resend countdowns, both taken from the server's reply (see VimaanaAuthManager).
    // They only change when the server says so: a new OTP restarts them, an expired OTP stops them.
    function updateOtpTimes() {
        const now = Date.now()
        otpSecondsLeft = auth.otpDeadlineMs > 0 ? Math.max(0, Math.ceil((auth.otpDeadlineMs - now) / 1000)) : 0
        resendSeconds  = auth.resendAvailableMs > 0 ? Math.max(0, Math.ceil((auth.resendAvailableMs - now) / 1000)) : 0
    }

    // Page that comes before the OTP / "set" pages for each purpose (used by the Back buttons).
    function previousPageFor(purpose) {
        if (purpose === "register") { return "registerStart" }
        if (purpose === "username" || purpose === "password") { return "forgotStart" }
        return "login"
    }

    Component.onCompleted: {
        loginDroneId.text  = auth.droneId
        loginUsername.text = auth.username
    }

    Timer {
        interval:           500
        running:            root.visible && root.page === "otp"
        repeat:             true
        triggeredOnStart:   true
        onTriggered:        root.updateOtpTimes()
    }

    // Countdown for the 5-minute write window. Display only: the server refuses writes after the deadline.
    Timer {
        interval:       500
        running:        root.visible && root._writePage
        repeat:         true
        triggeredOnStart: true
        onTriggered:    root.writeSecondsLeft = root.auth.writeDeadlineMs > 0
                                                ? Math.max(0, Math.ceil((root.auth.writeDeadlineMs - Date.now()) / 1000)) : 0
    }

    Connections {
        target: root.auth

        function onOtpTimesChanged() { root.updateOtpTimes() }

        function onOtpSent(purpose) {
            root.otpPurpose = purpose
            otpField.text = ""
            root.updateOtpTimes()
            root.infoText = purpose === "login"
                    ? qsTr("This phone does not have the drone key yet. An OTP was sent to the email registered for this drone.")
                    : qsTr("An OTP was sent to %1.").arg(root.auth.pendingEmail)
            root.showPage("otp")
        }

        function onOtpVerified(purpose) {
            root.infoText = ""
            root.writeSecondsLeft = Math.ceil((root.auth.writeDeadlineMs - Date.now()) / 1000)
            newUsername.text = ""; newPassword.text = ""; newPasswordConfirm.text = ""
            resetUsername.text = ""; resetPassword.text = ""; resetPasswordConfirm.text = ""
            root.showPage(purpose === "register" ? "setCredentials" : (purpose === "username" ? "setUsername" : "setPassword"))
        }

        function onRecoveryCompleted(purpose) {
            loginDroneId.text = root.auth.pendingDroneId
            if (purpose === "username") {
                loginUsername.text = resetUsername.text
            }
            loginPassword.text = ""
            root.showPage("login")
            root.infoText = purpose === "username" ? qsTr("Username updated. Please log in.")
                                                   : qsTr("Password updated. Please log in.")
        }

        function onLoginSucceeded() {
            // Keep drone ID + username filled in, so after a logout only the password is needed.
            loginDroneId.text = root.auth.droneId
            loginUsername.text = root.auth.username
            loginPassword.text = ""; newPassword.text = ""; newPasswordConfirm.text = ""
            resetPassword.text = ""; resetPasswordConfirm.text = ""; otpField.text = ""
            root.errorText = ""; root.infoText = ""
            root.page = "login"
        }

        function onRequestFailed(operation, code, message) {
            if (code === "write_expired" || code === "write_closed" || code === "write_denied") {
                root.showError(qsTr("Time is up (5 minutes). Please request a new OTP."))
                return
            }
            root.showError(message)
        }

        function onLoggedOut(reason) {
            loginDroneId.text  = root.auth.droneId !== "" ? root.auth.droneId : loginDroneId.text
            loginUsername.text = root.auth.username !== "" ? root.auth.username : loginUsername.text
            loginPassword.text = ""
            root.page = "login"
            root.errorText = reason
            root.infoText = reason === "" ? qsTr("You have been logged out.") : ""
        }
    }

    QGCFlickable {
        id:             flick
        objectName:     "vimaana_flick"
        anchors.fill:   parent
        contentHeight:  Math.max(height, mainGrid.height + root._margin * 2)
        contentWidth:   width
        clip:           true

        // Landscape (phone / smart RC): header on the left, form on the right. Tall screens: one column.
        GridLayout {
            id:                         mainGrid
            anchors.horizontalCenter:   parent.horizontalCenter
            y:                          Math.max(root._margin, (flick.height - height) / 2)
            columns:                    root._landscape ? 2 : 1
            columnSpacing:              root._margin * 3
            rowSpacing:                 root._spacing

            // ---------------------------------------------------------------- header (left)
            ColumnLayout {
                Layout.preferredWidth:  root._headerWidth
                Layout.maximumWidth:    root._headerWidth
                Layout.alignment:       root._landscape ? Qt.AlignVCenter : Qt.AlignTop
                spacing:                root._spacing

                Image {
                    Layout.alignment:       Qt.AlignHCenter
                    source:                 "/res/QGCLogoFull.svg"
                    sourceSize.height:      ScreenTools.defaultFontPixelHeight * (root._landscape ? 7 : 5)
                    fillMode:               Image.PreserveAspectFit
                    Layout.preferredHeight: ScreenTools.defaultFontPixelHeight * (root._landscape ? 7 : 5)
                }

                // OTP page: how long the OTP is still valid. Stops at "OTP expired"; only a new OTP restarts it.
                QGCLabel {
                    objectName:         "vimaana_otpTimerLabel"
                    Layout.alignment:   Qt.AlignHCenter
                    Layout.fillWidth:   true
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode:           Text.WordWrap
                    visible:            root.page === "otp"
                    font.pointSize:     ScreenTools.largeFontPointSize
                    font.bold:          true
                    color:              root.otpSecondsLeft <= 60 ? root._errorColor : qgcPal.text
                    text:               root._otpExpired ? qsTr("OTP expired. Tap Resend OTP.")
                                                         : qsTr("OTP valid for %1").arg(root.mmss(root.otpSecondsLeft))
                }

                // Countdown shown on every "set" page: the server closes the write window after 5 minutes.
                QGCLabel {
                    Layout.alignment:   Qt.AlignHCenter
                    visible:            root._writePage
                    font.pointSize:     ScreenTools.largeFontPointSize
                    font.bold:          true
                    color:              root.writeSecondsLeft <= 60 ? root._errorColor : qgcPal.text
                    text:               root._timeUp ? qsTr("Time is up") : qsTr("Time left: %1").arg(root.mmss(root.writeSecondsLeft))
                }

            }

            // ---------------------------------------------------------------- form (right)
            ColumnLayout {
                id:                     formColumn
                Layout.preferredWidth:  root._formWidth
                Layout.maximumWidth:    root._formWidth
                Layout.alignment:       Qt.AlignTop
                spacing:                root._spacing

                // Error (red) and info (green) messages, right above the text boxes.
                QGCLabel {
                    objectName:         "vimaana_errorLabel"
                    Layout.fillWidth:   true
                    visible:            root.errorText !== ""
                    text:               root.errorText
                    color:              root._errorColor
                    font.bold:          true
                    wrapMode:           Text.WordWrap
                }

                QGCLabel {
                    objectName:         "vimaana_infoLabel"
                    Layout.fillWidth:   true
                    visible:            root.infoText !== "" && root.errorText === ""
                    text:               root.infoText
                    color:              root._infoColor
                    wrapMode:           Text.WordWrap
                }

                // ---------------------------------------------------------------- login
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "login"
                    spacing:            parent.spacing

                    QGCLabel { text: qsTr("Drone ID") }
                    LoginTextField {
                        id:                 loginDroneId
                        objectName:         "vimaana_loginDroneId"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhUppercaseOnly | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Username") }
                    LoginTextField {
                        id:                 loginUsername
                        objectName:         "vimaana_loginUsername"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Password") }
                    LoginTextField {
                        id:                 loginPassword
                        objectName:         "vimaana_loginPassword"
                        Layout.fillWidth:   true
                        echoMode:           TextInput.Password
                        inputMethodHints:   Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                        onAccepted:         loginButton.clicked()
                    }
                    LoginButton {
                        id:                 loginButton
                        objectName:         "vimaana_loginButton"
                        Layout.fillWidth:   true
                        primary:            true
                        text:               root._busy ? qsTr("Please wait...") : qsTr("Login")
                        enabled:            !root._busy
                        onClicked: {
                            if (loginDroneId.text.trim() === "" || loginUsername.text.trim() === "" || loginPassword.text === "") {
                                root.showError(qsTr("Enter drone ID, username and password."))
                                return
                            }
                            root.errorText = ""; root.infoText = ""
                            root.auth.login(loginDroneId.text, loginUsername.text, loginPassword.text)
                        }
                    }
                    GridLayout {
                        Layout.fillWidth:   true
                        columns:            root._landscape ? 2 : 1
                        columnSpacing:      root._margin
                        rowSpacing:         root._spacing

                        LoginButton {
                            Layout.fillWidth:   true
                            objectName:         "vimaana_registerButton"
                            text:               qsTr("Register")
                            enabled:            !root._busy
                            onClicked: {
                                regDroneId.text = loginDroneId.text
                                root.infoText = ""
                                root.showPage("registerStart")
                            }
                        }
                        LoginButton {
                            Layout.fillWidth:   true
                            objectName:         "vimaana_forgotButton"
                            text:               qsTr("Forgot username / password")
                            enabled:            !root._busy
                            onClicked:          { root.infoText = ""; root.showPage("forgotChoice") }
                        }
                    }

                    // Test builds only: choose the test server (e.g. the laptop running vimaana_auth_server.py).
                    ColumnLayout {
                        Layout.fillWidth:   true
                        visible:            root.auth.testBuild
                        spacing:            parent.spacing
                        QGCLabel { text: qsTr("Test server address"); Layout.topMargin: ScreenTools.defaultFontPixelHeight }
                        RowLayout {
                            Layout.fillWidth: true
                            LoginTextField {
                                id:                 serverField
                                objectName:         "vimaana_serverField"
                                Layout.fillWidth:   true
                                text:               root.auth.serverUrl
                                inputMethodHints:   Qt.ImhUrlCharactersOnly | Qt.ImhNoAutoUppercase
                            }
                            LoginButton {
                                text:       qsTr("Save")
                                onClicked: {
                                    if (root.auth.setTestServerUrl(serverField.text)) {
                                        root.errorText = ""
                                        root.infoText = qsTr("Test server saved.")
                                    } else {
                                        root.showError(qsTr("Enter an address like http://192.168.1.20:8000"))
                                    }
                                }
                            }
                        }
                    }
                }

                // ---------------------------------------------------------------- register: email + drone ID
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "registerStart"
                    spacing:            parent.spacing

                    QGCLabel {
                        Layout.fillWidth:   true
                        wrapMode:           Text.WordWrap
                        text:               qsTr("Enter the email given at purchase and your drone ID. We will send an OTP to that email.")
                    }
                    QGCLabel { text: qsTr("Email") }
                    LoginTextField {
                        id:                 regEmail
                        objectName:         "vimaana_regEmail"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhEmailCharactersOnly | Qt.ImhNoAutoUppercase
                    }
                    QGCLabel { text: qsTr("Drone ID") }
                    LoginTextField {
                        id:                 regDroneId
                        objectName:         "vimaana_regDroneId"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhUppercaseOnly | Qt.ImhNoPredictiveText
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        primary:            true
                        objectName:         "vimaana_sendRegOtpButton"
                        text:               root._busy ? qsTr("Please wait...") : qsTr("Check and send OTP")
                        enabled:            !root._busy
                        onClicked: {
                            if (!root.validEmail(regEmail.text.trim()) || regDroneId.text.trim() === "") {
                                root.showError(qsTr("Enter a valid email and drone ID."))
                                return
                            }
                            root.errorText = ""
                            root.auth.startRegistration(regDroneId.text, regEmail.text)
                        }
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        text:               qsTr("Back to login")
                        enabled:            !root._busy
                        onClicked:          { root.auth.cancelPending(); root.showPage("login") }
                    }
                }

                // ---------------------------------------------------------------- OTP
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "otp"
                    spacing:            parent.spacing

                    QGCLabel { text: qsTr("Enter the 6-digit OTP") }
                    LoginTextField {
                        id:                 otpField
                        objectName:         "vimaana_otpField"
                        Layout.fillWidth:   true
                        numericValuesOnly:  true
                        maximumLength:      6
                        inputMethodHints:   Qt.ImhDigitsOnly
                        onAccepted:         verifyButton.clicked()
                    }
                    LoginButton {
                        id:                 verifyButton
                        objectName:         "vimaana_verifyButton"
                        Layout.fillWidth:   true
                        primary:            true
                        text:               root._busy ? qsTr("Please wait...") : qsTr("Verify")
                        enabled:            !root._busy && otpField.text.length === 6 && !root._otpExpired
                        onClicked: {
                            root.errorText = ""
                            if (root.otpPurpose === "login") {
                                root.auth.verifyLoginOtp(otpField.text)
                            } else {
                                root.auth.verifyOtp(root.otpPurpose, otpField.text)
                            }
                        }
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_resendButton"
                        text:               root.resendSeconds > 0 ? qsTr("Resend OTP in %1 s").arg(root.resendSeconds)
                                                                   : qsTr("Resend OTP")
                        enabled:            !root._busy && root.resendSeconds <= 0
                        onClicked:          { root.errorText = ""; root.auth.resendOtp(root.otpPurpose) }
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_otpBackButton"
                        text:               qsTr("Back")
                        enabled:            !root._busy
                        onClicked: {
                            root.auth.cancelPending()
                            root.infoText = ""
                            root.showPage(root.previousPageFor(root.otpPurpose))
                        }
                    }
                }

                // ---------------------------------------------------------------- register: username + password
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "setCredentials"
                    spacing:            parent.spacing

                    QGCLabel { text: qsTr("Username (4-32 letters, numbers, . _ -)") }
                    LoginTextField {
                        id:                 newUsername
                        objectName:         "vimaana_newUsername"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Password (at least 8, letters and numbers)") }
                    LoginTextField {
                        id:                 newPassword
                        objectName:         "vimaana_newPassword"
                        Layout.fillWidth:   true
                        echoMode:           TextInput.Password
                        inputMethodHints:   Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Confirm password") }
                    LoginTextField {
                        id:                 newPasswordConfirm
                        objectName:         "vimaana_newPasswordConfirm"
                        Layout.fillWidth:   true
                        echoMode:           TextInput.Password
                        inputMethodHints:   Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        primary:            true
                        objectName:         "vimaana_createAccountButton"
                        text:               root._busy ? qsTr("Please wait...") : qsTr("Create account")
                        enabled:            !root._busy && !root._timeUp
                        onClicked: {
                            if (!root.validUsername(newUsername.text.trim())) {
                                root.showError(qsTr("Username must be 4-32 characters: letters, numbers, '.', '_' or '-'."))
                            } else if (!root.validPassword(newPassword.text)) {
                                root.showError(qsTr("Password must be at least 8 characters with letters and numbers."))
                            } else if (newPassword.text !== newPasswordConfirm.text) {
                                root.showError(qsTr("Passwords do not match."))
                            } else {
                                root.errorText = ""
                                root.auth.completeRegistration(newUsername.text, newPassword.text)
                            }
                        }
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_setCredentialsBackButton"
                        text:               root._timeUp ? qsTr("Request a new OTP") : qsTr("Back")
                        enabled:            !root._busy
                        onClicked:          { root.auth.cancelPending(); root.showPage("registerStart") }
                    }
                }

                // ---------------------------------------------------------------- forgot: choose
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "forgotChoice"
                    spacing:            parent.spacing

                    LoginButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_forgotUsernameButton"
                        text:               qsTr("Forgot username")
                        onClicked:          { root.otpPurpose = "username"; forgotDroneId.text = loginDroneId.text; root.showPage("forgotStart") }
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_forgotPasswordButton"
                        text:               qsTr("Forgot password")
                        onClicked:          { root.otpPurpose = "password"; forgotDroneId.text = loginDroneId.text; root.showPage("forgotStart") }
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_supportButton"
                        text:               qsTr("Forgot username, email and password")
                        onClicked:          root.showPage("support")
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        text:               qsTr("Back to login")
                        onClicked:          root.showPage("login")
                    }
                }

                // ---------------------------------------------------------------- forgot: drone ID + email
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "forgotStart"
                    spacing:            parent.spacing

                    QGCLabel { text: qsTr("Drone ID") }
                    LoginTextField {
                        id:                 forgotDroneId
                        objectName:         "vimaana_forgotDroneId"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhUppercaseOnly | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Registered email") }
                    LoginTextField {
                        id:                 forgotEmail
                        objectName:         "vimaana_forgotEmail"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhEmailCharactersOnly | Qt.ImhNoAutoUppercase
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        primary:            true
                        objectName:         "vimaana_sendRecoveryOtpButton"
                        text:               root._busy ? qsTr("Please wait...") : qsTr("Send OTP")
                        enabled:            !root._busy
                        onClicked: {
                            if (!root.validEmail(forgotEmail.text.trim()) || forgotDroneId.text.trim() === "") {
                                root.showError(qsTr("Enter a valid drone ID and email."))
                                return
                            }
                            root.errorText = ""
                            root.auth.startRecovery(root.otpPurpose, forgotDroneId.text, forgotEmail.text)
                        }
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        text:               qsTr("Back")
                        enabled:            !root._busy
                        onClicked:          { root.auth.cancelPending(); root.showPage("forgotChoice") }
                    }
                }

                // ---------------------------------------------------------------- forgot: new username
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "setUsername"
                    spacing:            parent.spacing

                    QGCLabel { text: qsTr("New username (4-32 letters, numbers, . _ -)") }
                    LoginTextField {
                        id:                 resetUsername
                        objectName:         "vimaana_resetUsername"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        primary:            true
                        objectName:         "vimaana_saveUsernameButton"
                        text:               root._busy ? qsTr("Please wait...") : qsTr("Save username")
                        enabled:            !root._busy && !root._timeUp
                        onClicked: {
                            if (!root.validUsername(resetUsername.text.trim())) {
                                root.showError(qsTr("Username must be 4-32 characters: letters, numbers, '.', '_' or '-'."))
                                return
                            }
                            root.errorText = ""
                            root.auth.completeRecovery("username", resetUsername.text)
                        }
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_setUsernameBackButton"
                        text:               root._timeUp ? qsTr("Request a new OTP") : qsTr("Back")
                        enabled:            !root._busy
                        onClicked:          { root.auth.cancelPending(); root.showPage("forgotStart") }
                    }
                }

                // ---------------------------------------------------------------- forgot: new password
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "setPassword"
                    spacing:            parent.spacing

                    QGCLabel { text: qsTr("New password (at least 8, letters and numbers)") }
                    LoginTextField {
                        id:                 resetPassword
                        objectName:         "vimaana_resetPassword"
                        Layout.fillWidth:   true
                        echoMode:           TextInput.Password
                        inputMethodHints:   Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Confirm new password") }
                    LoginTextField {
                        id:                 resetPasswordConfirm
                        objectName:         "vimaana_resetPasswordConfirm"
                        Layout.fillWidth:   true
                        echoMode:           TextInput.Password
                        inputMethodHints:   Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        primary:            true
                        objectName:         "vimaana_savePasswordButton"
                        text:               root._busy ? qsTr("Please wait...") : qsTr("Save password")
                        enabled:            !root._busy && !root._timeUp
                        onClicked: {
                            if (!root.validPassword(resetPassword.text)) {
                                root.showError(qsTr("Password must be at least 8 characters with letters and numbers."))
                            } else if (resetPassword.text !== resetPasswordConfirm.text) {
                                root.showError(qsTr("Passwords do not match."))
                            } else {
                                root.errorText = ""
                                root.auth.completeRecovery("password", resetPassword.text)
                            }
                        }
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_setPasswordBackButton"
                        text:               root._timeUp ? qsTr("Request a new OTP") : qsTr("Back")
                        enabled:            !root._busy
                        onClicked:          { root.auth.cancelPending(); root.showPage("forgotStart") }
                    }
                }

                // ---------------------------------------------------------------- support
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "support"
                    spacing:            parent.spacing

                    QGCLabel {
                        Layout.fillWidth:   true
                        wrapMode:           Text.WordWrap
                        text: qsTr("If you have forgotten your username, email and password, the account can only be restored by Vimaana after you prove your identity.\n\nPlease contact: %1\n\nInclude your drone ID and proof of purchase.").arg(root.auth.supportContact)
                    }
                    LoginButton {
                        Layout.fillWidth:   true
                        text:               qsTr("Back to login")
                        onClicked:          root.showPage("login")
                    }
                }

                BusyIndicator {
                    Layout.alignment:   Qt.AlignHCenter
                    running:            root._busy
                    visible:            root._busy
                }
            }
        }
    }
}
