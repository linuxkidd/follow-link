// Copyright (c) 2026 Michael J. Kidd
// SPDX-License-Identifier: AGPL-3.0-only
package com.linuxkidd.followlink;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.os.Bundle;
import android.widget.Toast;

/**
 * Receives a link, from the Share menu or from the text-selection menu, and opens the Follow
 * Link page for it in the default browser.
 */
public class ShareActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        handle(getIntent());
        finish();
    }

    private void handle(Intent intent) {
        if (intent == null) return;
        CharSequence text;
        if (Intent.ACTION_SEND.equals(intent.getAction())) {
            text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
        } else if (Intent.ACTION_PROCESS_TEXT.equals(intent.getAction())) {
            // Selected text. Finishing without a result leaves the selection unchanged.
            text = intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT);
        } else {
            return;
        }

        String link = FollowLink.extractUrl(text == null ? null : text.toString());
        if (link == null) {
            Toast.makeText(this, R.string.no_link, Toast.LENGTH_LONG).show();
            return;
        }

        String server = FollowLink.getServerUrl(this);
        if (server.isEmpty()) {
            Toast.makeText(this, R.string.set_server_first, Toast.LENGTH_LONG).show();
            startActivity(new Intent(this, MainActivity.class)
                    .putExtra(MainActivity.EXTRA_PENDING_LINK, link)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
            return;
        }

        try {
            FollowLink.openInBrowser(this, FollowLink.buildFollowUrl(server, link));
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, R.string.no_browser, Toast.LENGTH_LONG).show();
        }
    }
}
