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
    property int    resendSeconds:  0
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

    QGCPalette { id: qgcPal; colorGroupEnabled: true }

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

    function purposeTitle(purpose) {
        switch (purpose) {
        case "register": return qsTr("Verify your email")
        case "username": return qsTr("Forgot username")
        case "password": return qsTr("Forgot password")
        case "login":    return qsTr("New device verification")
        }
        return ""
    }

    function startResendCooldown() { resendSeconds = 60 }

    Component.onCompleted: {
        loginDroneId.text  = auth.droneId
        loginUsername.text = auth.username
    }

    // "Resend OTP" is allowed once a minute (the server enforces it too).
    Timer {
        interval:       1000
        running:        root.resendSeconds > 0
        repeat:         true
        onTriggered:    root.resendSeconds = Math.max(0, root.resendSeconds - 1)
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

        function onOtpSent(purpose) {
            root.otpPurpose = purpose
            otpField.text = ""
            root.startResendCooldown()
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


                Rectangle {
                    Layout.fillWidth:   true
                    visible:            root.auth.testBuild
                    color:              qgcPal.colorRed
                    radius:             ScreenTools.defaultBorderRadius
                    implicitHeight:     testLabel.implicitHeight + ScreenTools.defaultFontPixelHeight / 2
                    QGCLabel {
                        id:                     testLabel
                        anchors.left:           parent.left
                        anchors.right:          parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.margins:        ScreenTools.defaultFontPixelWidth / 2
                        color:                  "white"
                        text:                   qsTr("TEST BUILD\nserver: %1").arg(root.auth.serverUrl)
                        font.bold:              true
                        wrapMode:               Text.WrapAnywhere
                        horizontalAlignment:    Text.AlignHCenter
                    }
                }

                Image {
                    Layout.alignment:       Qt.AlignHCenter
                    source:                 "/res/QGCLogoFull.svg"
                    sourceSize.height:      ScreenTools.defaultFontPixelHeight * (root._landscape ? 7 : 5)
                    fillMode:               Image.PreserveAspectFit
                    Layout.preferredHeight: ScreenTools.defaultFontPixelHeight * (root._landscape ? 7 : 5)
                }

                QGCLabel {
                    Layout.fillWidth:       true
                    horizontalAlignment:    Text.AlignHCenter
                    font.pointSize:         ScreenTools.largeFontPointSize
                    font.bold:              true
                    text: {
                        switch (root.page) {
                        case "login":           return qsTr("Login")
                        case "registerStart":   return qsTr("Register")
                        case "otp":             return root.purposeTitle(root.otpPurpose)
                        case "setCredentials":  return qsTr("Create username and password")
                        case "forgotChoice":    return qsTr("Forgot username / password")
                        case "forgotStart":     return root.otpPurpose === "username" ? qsTr("Forgot username") : qsTr("Forgot password")
                        case "setUsername":     return qsTr("Set a new username")
                        case "setPassword":     return qsTr("Set a new password")
                        case "support":         return qsTr("Contact Vimaana")
                        }
                        return ""
                    }
                }

                QGCLabel {
                    Layout.fillWidth:   true
                    visible:            root.errorText !== ""
                    text:               root.errorText
                    color:              qgcPal.colorRed
                    wrapMode:           Text.WordWrap
                    horizontalAlignment: Text.AlignHCenter
                }

                QGCLabel {
                    Layout.fillWidth:   true
                    visible:            root.infoText !== "" && root.errorText === ""
                    text:               root.infoText
                    color:              qgcPal.colorGreen
                    wrapMode:           Text.WordWrap
                    horizontalAlignment: Text.AlignHCenter
                }

                // Countdown shown on every "set" page: the server closes the write window after 5 minutes.
                QGCLabel {
                    Layout.alignment:   Qt.AlignHCenter
                    visible:            root._writePage
                    font.pointSize:     ScreenTools.largeFontPointSize
                    font.bold:          true
                    color:              root.writeSecondsLeft <= 60 ? qgcPal.colorRed : qgcPal.text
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

                // ---------------------------------------------------------------- login
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "login"
                    spacing:            parent.spacing

                    QGCLabel { text: qsTr("Drone ID") }
                    QGCTextField {
                        id:                 loginDroneId
                        objectName:         "vimaana_loginDroneId"
                        Layout.fillWidth:   true
                        placeholderText:    qsTr("e.g. VT-7K3F-9QX2")
                        inputMethodHints:   Qt.ImhUppercaseOnly | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Username") }
                    QGCTextField {
                        id:                 loginUsername
                        objectName:         "vimaana_loginUsername"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Password") }
                    QGCTextField {
                        id:                 loginPassword
                        objectName:         "vimaana_loginPassword"
                        Layout.fillWidth:   true
                        echoMode:           TextInput.Password
                        inputMethodHints:   Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                        onAccepted:         loginButton.clicked()
                    }
                    QGCButton {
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

                        QGCButton {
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
                        QGCButton {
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
                            QGCTextField {
                                id:                 serverField
                                objectName:         "vimaana_serverField"
                                Layout.fillWidth:   true
                                text:               root.auth.serverUrl
                                inputMethodHints:   Qt.ImhUrlCharactersOnly | Qt.ImhNoAutoUppercase
                            }
                            QGCButton {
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
                    QGCTextField {
                        id:                 regEmail
                        objectName:         "vimaana_regEmail"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhEmailCharactersOnly | Qt.ImhNoAutoUppercase
                    }
                    QGCLabel { text: qsTr("Drone ID") }
                    QGCTextField {
                        id:                 regDroneId
                        objectName:         "vimaana_regDroneId"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhUppercaseOnly | Qt.ImhNoPredictiveText
                    }
                    QGCButton {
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
                    QGCButton {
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
                    QGCTextField {
                        id:                 otpField
                        objectName:         "vimaana_otpField"
                        Layout.fillWidth:   true
                        numericValuesOnly:  true
                        maximumLength:      6
                        inputMethodHints:   Qt.ImhDigitsOnly
                        onAccepted:         verifyButton.clicked()
                    }
                    QGCButton {
                        id:                 verifyButton
                        objectName:         "vimaana_verifyButton"
                        Layout.fillWidth:   true
                        primary:            true
                        text:               root._busy ? qsTr("Please wait...") : qsTr("Verify")
                        enabled:            !root._busy && otpField.text.length === 6
                        onClicked: {
                            root.errorText = ""
                            if (root.otpPurpose === "login") {
                                root.auth.verifyLoginOtp(otpField.text)
                            } else {
                                root.auth.verifyOtp(root.otpPurpose, otpField.text)
                            }
                        }
                    }
                    QGCButton {
                        Layout.fillWidth:   true
                        text:               root.resendSeconds > 0 ? qsTr("Resend OTP in %1 s").arg(Math.ceil(root.resendSeconds))
                                                                   : qsTr("Resend OTP")
                        enabled:            !root._busy && root.resendSeconds <= 0
                        onClicked:          { root.errorText = ""; root.auth.resendOtp(root.otpPurpose) }
                    }
                    QGCButton {
                        Layout.fillWidth:   true
                        text:               qsTr("Cancel")
                        enabled:            !root._busy
                        onClicked:          { root.auth.cancelPending(); root.infoText = ""; root.showPage("login") }
                    }
                }

                // ---------------------------------------------------------------- register: username + password
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "setCredentials"
                    spacing:            parent.spacing

                    QGCLabel { text: qsTr("Username (4-32 letters, numbers, . _ -)") }
                    QGCTextField {
                        id:                 newUsername
                        objectName:         "vimaana_newUsername"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Password (at least 8, letters and numbers)") }
                    QGCTextField {
                        id:                 newPassword
                        objectName:         "vimaana_newPassword"
                        Layout.fillWidth:   true
                        echoMode:           TextInput.Password
                        inputMethodHints:   Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Confirm password") }
                    QGCTextField {
                        id:                 newPasswordConfirm
                        objectName:         "vimaana_newPasswordConfirm"
                        Layout.fillWidth:   true
                        echoMode:           TextInput.Password
                        inputMethodHints:   Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                    }
                    QGCButton {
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
                    QGCButton {
                        Layout.fillWidth:   true
                        visible:            root._timeUp
                        text:               qsTr("Request a new OTP")
                        onClicked:          { root.auth.cancelPending(); root.showPage("registerStart") }
                    }
                }

                // ---------------------------------------------------------------- forgot: choose
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "forgotChoice"
                    spacing:            parent.spacing

                    QGCButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_forgotUsernameButton"
                        text:               qsTr("Forgot username")
                        onClicked:          { root.otpPurpose = "username"; forgotDroneId.text = loginDroneId.text; root.showPage("forgotStart") }
                    }
                    QGCButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_forgotPasswordButton"
                        text:               qsTr("Forgot password")
                        onClicked:          { root.otpPurpose = "password"; forgotDroneId.text = loginDroneId.text; root.showPage("forgotStart") }
                    }
                    QGCButton {
                        Layout.fillWidth:   true
                        objectName:         "vimaana_supportButton"
                        text:               qsTr("Forgot username, email and password")
                        onClicked:          root.showPage("support")
                    }
                    QGCButton {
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
                    QGCTextField {
                        id:                 forgotDroneId
                        objectName:         "vimaana_forgotDroneId"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhUppercaseOnly | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Registered email") }
                    QGCTextField {
                        id:                 forgotEmail
                        objectName:         "vimaana_forgotEmail"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhEmailCharactersOnly | Qt.ImhNoAutoUppercase
                    }
                    QGCButton {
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
                    QGCButton {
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
                    QGCTextField {
                        id:                 resetUsername
                        objectName:         "vimaana_resetUsername"
                        Layout.fillWidth:   true
                        inputMethodHints:   Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                    }
                    QGCButton {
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
                    QGCButton {
                        Layout.fillWidth:   true
                        visible:            root._timeUp
                        text:               qsTr("Request a new OTP")
                        onClicked:          { root.auth.cancelPending(); root.showPage("forgotStart") }
                    }
                }

                // ---------------------------------------------------------------- forgot: new password
                ColumnLayout {
                    Layout.fillWidth:   true
                    visible:            root.page === "setPassword"
                    spacing:            parent.spacing

                    QGCLabel { text: qsTr("New password (at least 8, letters and numbers)") }
                    QGCTextField {
                        id:                 resetPassword
                        objectName:         "vimaana_resetPassword"
                        Layout.fillWidth:   true
                        echoMode:           TextInput.Password
                        inputMethodHints:   Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                    }
                    QGCLabel { text: qsTr("Confirm new password") }
                    QGCTextField {
                        id:                 resetPasswordConfirm
                        objectName:         "vimaana_resetPasswordConfirm"
                        Layout.fillWidth:   true
                        echoMode:           TextInput.Password
                        inputMethodHints:   Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                    }
                    QGCButton {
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
                    QGCButton {
                        Layout.fillWidth:   true
                        visible:            root._timeUp
                        text:               qsTr("Request a new OTP")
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
                    QGCButton {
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
