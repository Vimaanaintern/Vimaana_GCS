import QtQuick
import QtQuick.Controls
// Stand-in for QGCButton: red "primary" buttons like the Vimaana theme.
Button {
    id: b
    property bool primary: false
    font.pointSize: 11
    background: Rectangle { radius: 4; color: !b.enabled ? "#dddddd" : (b.primary ? "#C62828" : "white"); border.color: "#C62828" }
    contentItem: Text { text: b.text; font: b.font; color: b.primary && b.enabled ? "white" : (b.enabled ? "#C62828" : "#999999"); horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter }
}
