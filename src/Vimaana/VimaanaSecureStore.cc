#include "VimaanaSecureStore.h"

#include <QtCore/QSettings>

#ifdef Q_OS_ANDROID
#include <QtCore/QCoreApplication>
#include <QtCore/QJniEnvironment>
#include <QtCore/QJniObject>

namespace {
constexpr const char* kJavaClass = "org/mavlink/qgroundcontrol/VimaanaSecureStore";

QJniObject androidContext()
{
    return QJniObject(QNativeInterface::QAndroidApplication::context());
}

void clearJavaException()
{
    QJniEnvironment env;
    if (env->ExceptionCheck()) {
        env->ExceptionDescribe();
        env->ExceptionClear();
    }
}
}  // namespace

bool VimaanaSecureStore::put(const QString& name, const QString& value)
{
    const jboolean ok = QJniObject::callStaticMethod<jboolean>(
        kJavaClass, "put", "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z",
        androidContext().object(), QJniObject::fromString(name).object<jstring>(),
        QJniObject::fromString(value).object<jstring>());
    clearJavaException();
    return ok;
}

QString VimaanaSecureStore::get(const QString& name)
{
    const QJniObject result = QJniObject::callStaticObjectMethod(
        kJavaClass, "get", "(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;", androidContext().object(),
        QJniObject::fromString(name).object<jstring>());
    clearJavaException();
    return result.isValid() ? result.toString() : QString();
}

void VimaanaSecureStore::remove(const QString& name)
{
    QJniObject::callStaticMethod<void>(kJavaClass, "remove", "(Landroid/content/Context;Ljava/lang/String;)V",
                                       androidContext().object(), QJniObject::fromString(name).object<jstring>());
    clearJavaException();
}

bool VimaanaSecureStore::isHardwareBacked()
{
    return true;
}

#else  // desktop test builds

namespace {
constexpr const char* kGroup = "VimaanaSecureStoreInsecureDesktop";
}

bool VimaanaSecureStore::put(const QString& name, const QString& value)
{
    QSettings settings;
    settings.beginGroup(kGroup);
    settings.setValue(name, value);
    settings.endGroup();
    settings.sync();
    return settings.status() == QSettings::NoError;
}

QString VimaanaSecureStore::get(const QString& name)
{
    QSettings settings;
    settings.beginGroup(kGroup);
    return settings.value(name).toString();
}

void VimaanaSecureStore::remove(const QString& name)
{
    QSettings settings;
    settings.beginGroup(kGroup);
    settings.remove(name);
    settings.endGroup();
    settings.sync();
}

bool VimaanaSecureStore::isHardwareBacked()
{
    return false;
}

#endif
