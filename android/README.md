# Follow Link for Android

Adds **Follow redirects** to Android's Share menu. Share a page or a link from your browser
(or any app) and the app opens your self-hosted Follow Link page tracing it, in your default
browser.

- It's also in the menu that appears when you select text, so a link written as plain text
  (in a page, a message, a PDF) can be followed without copying it. On some phones it's under ⋮.
- The first `http://` or `https://` URL in the shared or selected text is followed, so shares like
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

## Releases

Publishing a GitHub release attaches the APK to it (see the main README). The app's version
comes from the tag: `v1.2.3` becomes versionName `1.2.3` and versionCode `10203`, so minor and
patch numbers must stay below 100.

Android only installs an update if it's signed with the same key as the installed app, so the
workflow signs with a key you keep in the repository's secrets
(**Settings → Secrets and variables → Actions**):

| Secret | Value |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | The keystore file, base64-encoded: `base64 -w0 release.jks` |
| `ANDROID_KEYSTORE_PASSWORD` | The keystore password |
| `ANDROID_KEY_ALIAS` | The key's alias |
| `ANDROID_KEY_PASSWORD` | The key's password, if different from the keystore password |

Make the keystore once, and keep a backup somewhere safe. If you lose it, users have to
uninstall the app before they can install a build signed with a new key:

    keytool -genkeypair -keystore release.jks -alias followlink -keyalg RSA -keysize 4096 -validity 10000

Without `ANDROID_KEYSTORE_BASE64` the workflow still attaches an APK, `followlink-<version>-debug.apk`,
signed with a throwaway debug key and marked with a warning. It installs, but it can't update an
install from any other release.

To sign a local release build with the same key, set the same values as environment variables,
with `ANDROID_KEYSTORE_FILE` holding the path to the `.jks` file in place of the base64 secret,
then run `./gradlew assembleRelease`.

