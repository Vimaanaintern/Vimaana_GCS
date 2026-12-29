import QtQuick
import QtQuick.Controls
// Stand-in for QGCButton with the same colour properties (backgroundColor, textColor, showBorder).
Button {
    id: b
    property bool primary: false
    property bool showBorder: true
    property color backgroundColor: primary ? "#C62828" : "white"
    property color textColor: primary ? "white" : "#C62828"
    font.pointSize: 11
    background: Rectangle { radius: 4; color: b.backgroundColor; border.width: b.showBorder ? 1 : 0; border.color: "#C62828"
        Rectangle { anchors.fill: parent; radius: 4; color: "#0D47A1"; opacity: b.pressed ? 0.35 : 0 } }
    contentItem: Text { text: b.text; font: b.font; color: b.textColor; horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter }
}
