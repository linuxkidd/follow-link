// Copyright (c) 2026 Michael J. Kidd
// SPDX-License-Identifier: AGPL-3.0-only
package com.linuxkidd.followlink;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.graphics.Insets;
import android.os.Build;
import android.os.Bundle;
import android.text.method.LinkMovementMethod;
import android.view.View;
import android.view.WindowInsets;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

/** Opened from the launcher icon: how to use the app, a link to the repository, and the server setting. */
public class MainActivity extends Activity {
    /** A link shared before a server was set; it is followed once the address is saved. */
    static final String EXTRA_PENDING_LINK = "pendingLink";
    private static final String TEST_LINK = "http://github.com";

    private EditText server;
    private TextView status;
    private String pendingLink;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        applyInsets(findViewById(R.id.root));

        server = findViewById(R.id.server);
        status = findViewById(R.id.status);
        Button save = findViewById(R.id.save);
        Button test = findViewById(R.id.test);
        TextView repo = findViewById(R.id.repo);

        repo.setMovementMethod(LinkMovementMethod.getInstance());

        String saved = FollowLink.getServerUrl(this);
        server.setText(saved);

        pendingLink = getIntent().getStringExtra(EXTRA_PENDING_LINK);
        if (saved.isEmpty()) {
            show(pendingLink != null ? R.string.status_pending : R.string.status_unset, true);
        }

        save.setOnClickListener(v -> save());
        test.setOnClickListener(v -> test());
        server.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                save();
                return true;
            }
            return false;
        });
    }

    private void save() {
        String url = FollowLink.normalizeServer(server.getText().toString());
        if (url == null) {
            show(R.string.status_invalid, true);
            return;
        }
        server.setText(url);
        server.setSelection(url.length());
        FollowLink.setServerUrl(this, url);
        if (url.startsWith("http:")) show(R.string.status_saved_http, true);
        else show(R.string.status_saved, false);

        if (pendingLink != null) {
            String link = pendingLink;
            pendingLink = null;
            open(FollowLink.buildFollowUrl(url, link));
        }
    }

    private void test() {
        String url = FollowLink.normalizeServer(server.getText().toString());
        if (url == null) {
            show(R.string.status_invalid, true);
            return;
        }
        open(FollowLink.buildFollowUrl(url, TEST_LINK));
    }

    private void open(String url) {
        try {
            FollowLink.openInBrowser(this, url);
        } catch (ActivityNotFoundException e) {
            show(R.string.no_browser, true);
        }
    }

    private void show(int msg, boolean error) {
        status.setText(msg);
        status.setTextColor(getColor(error ? R.color.err : R.color.ok));
    }

    /**
     * Android 15+ draws apps edge to edge: pad the content clear of the status, navigation and
     * keyboard bars. Older versions already lay the window out between the bars.
     */
    private static void applyInsets(View root) {
        if (Build.VERSION.SDK_INT < 35) return;
        final int l = root.getPaddingLeft(), t = root.getPaddingTop(), r = root.getPaddingRight(), b = root.getPaddingBottom();
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets i = insets.getInsets(
                    WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            v.setPadding(l + i.left, t + i.top, r + i.right, b + i.bottom);
            return insets;
        });
    }
}
