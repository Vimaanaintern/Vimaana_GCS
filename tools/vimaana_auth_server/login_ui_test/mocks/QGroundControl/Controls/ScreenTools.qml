pragma Singleton
import QtQuick
// Stand-in for QGC's ScreenTools (phone-like sizes).
QtObject {
    property real defaultFontPointSize: 11
    property real largeFontPointSize: 16
    property real mediumFontPointSize: 13
    property real defaultFontPixelHeight: 18
    property real defaultFontPixelWidth: 9
    property real defaultBorderRadius: 4
    property bool isMobile: true
}
