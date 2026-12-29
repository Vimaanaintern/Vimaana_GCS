import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import QGroundControl
import QGroundControl.Controls

/// Vimaana GCS: account details and Logout, shown on Settings > General.
SettingsGroupLayout {
    id:                 accountPanel
    Layout.fillWidth:   true
    heading:            qsTr("Vimaana Account")
    headingDescription: qsTr("Logging out removes the drone key from this phone. Next login needs internet and an email OTP.")

    property var    _auth:      QGroundControl.vimaanaAuth
    property int    _daysLeft:  Math.max(0, Math.ceil((_auth.sessionExpiresAt - Date.now() / 1000) / 86400))

    RowLayout {
        Layout.fillWidth: true
        QGCLabel { text: qsTr("Username"); Layout.fillWidth: true }
        QGCLabel { text: _auth.username }
    }

    RowLayout {
        Layout.fillWidth: true
        QGCLabel { text: qsTr("Drone ID"); Layout.fillWidth: true }
        QGCLabel { text: _auth.droneId }
    }

    RowLayout {
        Layout.fillWidth: true
        QGCLabel { text: qsTr("Session valid for"); Layout.fillWidth: true }
        QGCLabel { text: qsTr("%1 day(s)").arg(_daysLeft) }
    }

    QGCButton {
        Layout.alignment:   Qt.AlignRight
        text:               qsTr("Logout")
        onClicked: QGroundControl.showMessageDialog(accountPanel, qsTr("Logout"),
                       qsTr("Log out of Vimaana GCS? The drone connection will close and the drone key will be removed from this phone."),
                       Dialog.Yes | Dialog.No,
                       function() { _auth.logout() })
    }
}
