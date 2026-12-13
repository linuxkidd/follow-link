# Follow Link for Android

Adds **Follow redirects** to Android's Share menu. Share a page or a link from your browser
(or any app) and the app opens your self-hosted Follow Link page tracing it, in your default
browser.

- The first `http://` or `https://` URL in the shared text is followed, so shares like
  "Page title https://…" work. Text like `host.tld/path` with no scheme is accepted too.
- The trace opens in your **default browser** by package name, so an app that claims your
  server's domain can't take the link. With no default browser set, Android asks which to use.
- Opening the app from its icon shows help, a link to this repository, and the
  **Follow Link page URL** setting, with **Save** and **Test** buttons.
- If you share a link before setting the address, the app opens its settings and follows that
  link as soon as you save.

## Sign-in

The app stores no password. It only opens pages in your browser, so sign in to the Follow Link
page once in that browser (tick "Keep me signed in") and the pages the app opens use that
sign-in. The browser also answers HTTP basic-auth prompts for a page behind web-server login.

## Build

Needs JDK 17+ (a full JDK with `javac`, not only a runtime) and the Android SDK with
platform 36. Point Gradle at the SDK with `ANDROID_HOME` or a `local.properties` file holding
`sdk.dir=/path/to/Android/Sdk`, then:

    cd android
    ./gradlew assembleDebug

The APK is `app/build/outputs/apk/debug/app-debug.apk`. Install it with
`adb install app/build/outputs/apk/debug/app-debug.apk`, or copy it to the phone and open it.

`./gradlew assembleRelease` builds a smaller, unsigned `app-release-unsigned.apk`. Sign it with
your own key (`apksigner sign --ks my.jks app-release-unsigned.apk`) before installing. A debug
build and a release build are signed with different keys, so uninstall one before installing the other.

Requires Android 6.0 (API 23) or newer. No libraries, no permissions.
