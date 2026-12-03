<?php
/**
 * Copyright (c) 2026 Michael J. Kidd
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Follow Link accounts. Copy this file to config.php (next to index.php) and add your users.
 *
 * Make a password hash on the server with either of:
 *     htpasswd -nB alice        (prints "alice:<hash>", so copy the part after the colon)
 *     openssl passwd -6         (prints just the hash)
 *
 * Keep the single quotes: hashes contain $ signs, which double quotes would mangle.
 * Changing a user's hash signs that user out of every browser.
 */
$AUTH_USERS = [
    // 'alice' => '$2y$05$replace.this.with.the.hash.from.htpasswd.or.openssl',
];
