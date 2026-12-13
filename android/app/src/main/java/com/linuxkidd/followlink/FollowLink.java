// Copyright (c) 2026 Michael J. Kidd
// SPDX-License-Identifier: AGPL-3.0-only
package com.linuxkidd.followlink;

import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Shared helpers: the saved server address, URL handling, and opening the default browser. */
final class FollowLink {
    static final String REPO_URL = "https://github.com/linuxkidd/follow-link";
    private static final String PREFS = "settings";
    private static final String KEY_SERVER = "serverUrl";

    private FollowLink() {}

    static String getServerUrl(Context ctx) {
        return prefs(ctx).getString(KEY_SERVER, "");
    }

    static void setServerUrl(Context ctx, String url) {
        prefs(ctx).edit().putString(KEY_SERVER, url).apply();
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** Returns a cleaned http(s) URL, or null if the input isn't one. Mirrors the extension's options page. */
    static String normalizeServer(String value) {
        String v = value == null ? "" : value.trim();
        if (v.isEmpty()) return null;
        if (!v.matches("(?i)^[a-z][a-z0-9+.-]*://.*")) v = "https://" + v;
        Uri u = Uri.parse(v);
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) return null;
        if (u.getHost() == null || u.getHost().isEmpty()) return null;
        String path = u.getEncodedPath() == null ? "" : u.getEncodedPath();
        // A bare directory like /follow would 301 to /follow/: save the slash to skip that hop.
        if (u.getEncodedQuery() == null && !path.endsWith("/") && !path.matches("(?i).*\\.[a-z0-9]+$")) {
            u = u.buildUpon().encodedPath(path + "/").build();
        }
        return u.buildUpon().scheme(scheme).build().toString();
    }

    /** Server base + url=<link>, respecting any query string already in the base. */
    static String buildFollowUrl(String base, String link) {
        String sep;
        if (base.contains("?")) sep = (base.endsWith("?") || base.endsWith("&")) ? "" : "&";
        else sep = "?";
        return base + sep + "url=" + Uri.encode(link);
    }

    private static final Pattern HTTP_URL = Pattern.compile("(?i)\\bhttps?://[^\\s<>\"']+");
    private static final Pattern BARE_HOST = Pattern.compile(
            "(?i)^[a-z0-9-]+(\\.[a-z0-9-]+)*\\.[a-z]{2,}(:\\d+)?([/?#]\\S*)?$");

    /**
     * Find the link in shared text. Browsers usually share just the URL, but some apps share
     * "Page title https://…" or several lines; the first http(s) URL wins. Failing that, text
     * that looks like "host.tld/…" is accepted, as in the extension. Returns null if neither.
     */
    static String extractUrl(String text) {
        if (text == null) return null;
        Matcher m = HTTP_URL.matcher(text);
        if (m.find()) return trimTrailing(m.group());
        String t = text.trim()
                .replaceAll("^[<\"'“‘]+", "")
                .replaceAll("[>\"'”’.,;:!]+$", "");
        if (!t.isEmpty() && BARE_HOST.matcher(t).matches()) return t;
        return null;
    }

    /** Drop sentence punctuation and an unbalanced closing bracket stuck to the end of a URL. */
    private static String trimTrailing(String url) {
        String u = url.replaceAll("[.,;:!?”’]+$", "");
        if (u.endsWith(")") && count(u, '(') < count(u, ')')) u = u.substring(0, u.length() - 1);
        return u;
    }

    private static int count(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) == c) n++;
        return n;
    }

    /**
     * Open the URL in the default browser. Asking for the browser by package keeps another app
     * that claims the server's domain from taking the link. With no default set (or the system
     * chooser as "default"), Android shows its usual picker.
     */
    static void openInBrowser(Context ctx, String url) {
        Intent view = new Intent(Intent.ACTION_VIEW, Uri.parse(url))
                .addCategory(Intent.CATEGORY_BROWSABLE)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        String browser = defaultBrowser(ctx);
        if (browser != null) {
            try {
                ctx.startActivity(new Intent(view).setPackage(browser));
                return;
            } catch (ActivityNotFoundException ignored) {
                // fall through to the unrestricted intent
            }
        }
        ctx.startActivity(view);
    }

    private static String defaultBrowser(Context ctx) {
        Intent probe = new Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com/"))
                .addCategory(Intent.CATEGORY_BROWSABLE);
        ResolveInfo ri = ctx.getPackageManager().resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY);
        if (ri == null || ri.activityInfo == null) return null;
        String pkg = ri.activityInfo.packageName;
        // "android" is the system chooser: no default browser is set.
        if (pkg == null || pkg.equals("android") || pkg.equals(ctx.getPackageName())) return null;
        return pkg;
    }
}
