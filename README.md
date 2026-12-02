# Alumni Historiek
Repository: https://github.com/screenager/alumni_historiek

This project supports 2 runtime modes.

1. **WordPress Plugin Mode**
- Plugin file: `alumni-historiek.php`
- Public page URL: `/historiek`
- Admin page URL: `/wp-admin/admin.php?page=alumni-historiek`
- Auth: WordPress login + capability checks
- Theme wrapper: selectable in plugin settings
  - In WordPress thema (header/footer van BeTheme)
  - Volledige standalone pagina (zonder BeTheme)
- Storage:
  - Preferred: plugin directory (if writable)
  - Fallback: `/wp-content/uploads/alumni-historiek/`
- Frontend dev nav (hamburger/menu links): hidden in WordPress mode
- Media inventory: open **Historiek > Media**, or use **Media en verweesde bestanden beheren**
  on the plugin configuration page.
  - Lists images, concert/video posters and videos recursively from the **active**
    `concerts/` storage directory (plugin directory or uploads fallback).
  - Shows the relative filename, extension, size in KB/MB, and concert-card/lightbox usage.
  - Click a filename to view the media in a new tab. Links use the active WordPress
    storage URL (plugin or uploads), or a relative concert URL in standalone mode,
    so they work on localhost and production without a hardcoded hostname.
  - Files still referenced by concert data but not displayed are marked separately and
    cannot be deleted. Full-resolution images, thumbnails and all lightbox videos/posters
    are protected.
  - Only unreferenced files offer **Verwijderen**, followed by an explicit confirmation.
    Orphan-only checkboxes and **Geselecteerde bestanden verwijderen** also support
    confirmed bulk deletion in both modes; the header checkbox selects all orphans.
    All selected files are checked before deletion starts, and usage is rechecked
    for each deletion. Any partial failures report which files failed.
  - Click any data-column header (including **Actie**) to toggle ascending/descending
    sorting. Sizes sort by bytes, not formatted KB/MB text. The selection column
    is reserved for select-all. Sorting preserves selections and announces its
    direction to screen readers.
    Deletion requires WordPress administrator permissions and a nonce-protected POST;
    current concert references are checked again before deleting.
  - Unreadable/invalid concert data blocks deletion. Symbolic links, other WordPress media,
    static design assets and inactive storage locations are excluded.
  - The table supports keyboard navigation, screen readers and horizontal scrolling on mobile.
  - Deletion is permanent; download a plugin backup from the configuration page first if needed.

2. **Standalone Local Mode**
- Public page URL: `/postcards7.html`
- Admin page URL: `/admin/`
- Auth: local login using `private/passwd`
- Storage: local files in this project directory
  - `concertData.json`
  - `concerts/`
  - `private/`
- Frontend dev nav (hamburger/menu links): visible
- Media inventory: log in at `/admin/index.html` and select **Media beheren**.
  The same inventory and orphan-protection rules as WordPress apply, using local
  `concertData.json` and `concerts/`. Deletion requires confirmation and the
  standalone session's CSRF token. The media table supports mobile scrolling and
  accessible headings, status messages and keyboard controls.

In the concert editor, each image and video has an optional **Beschrijving / copyright**
field. It appears at the lower left of the media in the lightbox, not on thumbnails;
symbols such as © are supported. Image alternative text and video titles remain
separate accessibility labels.
Drag images and videos by their handle to change their order. Double-click a
media text field to select its entire value; a single click places the cursor.

The concert editor's **Zichtbaar** checkbox is enabled by default, including for
existing concerts. Hidden concerts remain in the admin and are shown on the public
page to logged-in WordPress administrators (users with `manage_options`), but not
to other visitors or on the standalone frontend. Hidden concerts' media remains
protected from orphan deletion. This is a display setting, not access control:
concert data and media URLs remain publicly accessible. Shared page caches must
not serve administrator pages to other visitors or vice versa.

## Versioned HTML Rule
- `postcards.html`, `postcards2.html`, `postcards3.html`, ... are versioned.
- The highest-numbered postcards file is the current version.
- Current working frontend version: `postcards7.html`.
- Do not edit older versions unless explicitly requested.

## GitHub Update Flow (WordPress)
- The plugin checks the latest commit on GitHub for updates from:
  - `https://github.com/screenager/alumni_historiek`
- Default tracked branch: `main` (can be overridden with filter `alumni_historiek_github_updater_config`).
- To publish an update:
  1. Commit and push to GitHub.
  2. In WordPress admin, run update checks and update like a normal plugin.
- For private repositories, define `ALUMNI_HISTORIEK_GITHUB_TOKEN` in `wp-config.php`:
  - `define('ALUMNI_HISTORIEK_GITHUB_TOKEN', 'ghp_...');`
- Optional: override repository/branch/token via filter `alumni_historiek_github_updater_config`.

### Update not showing? GitHub API cache
The GitHub API response is cached for 1 hour (3600 seconds), so a freshly pushed version
may not appear immediately on the WordPress Plugins page.
**Fix:** Go to `wp-admin/admin.php?page=alumni-historiek` and click **"Check for updates now"** —
that forces a cache refresh and the new version should appear on the Plugins page right away.

### Renaming the plugin directory
The plugin directory is currently `alumni_historiek_postcards7` (installed from a ZIP with that name).
To rename it (e.g. to `alumni-historiek`) without losing settings:
1. **Deactivate** the plugin from the WordPress Plugins page.
2. **Rename** the folder on disk:
   ```bash
   mv wp-content/plugins/alumni_historiek_postcards7 wp-content/plugins/alumni-historiek
   ```
3. **Re-activate** the plugin from the Plugins page — WordPress will register the new path.
4. WordPress stores the active plugin path (`old-dir/plugin-file.php`) in `wp_options`.
   Deactivating + reactivating updates it automatically.
5. Plugin-specific options (stored by option name, not by directory) are unaffected.
> Note: any hardcoded references to the old directory path (e.g. in `wp-config.php` or custom code) must be updated manually.

## Notes
- In WordPress mode, `concertData.json` is cache-busted with a version query string.
- If plugin ZIP upload fails due memory/security scanner limits, install by copying
  the plugin folder directly into `wp-content/plugins` and activate from WP admin.

## Media regression checks
Run `php scripts/test-media.php` to check inventory, card/lightbox references,
orphan deletion, confirmation markup and WordPress permission/nonce guards.
Run `php scripts/test-media-api.php` for standalone HTTP API checks, including
authentication, CSRF validation and deletion, using an isolated temporary server.
These CLI-only checks use temporary fixtures and WordPress function stubs; they do
not change project media or replace a smoke test in a real WordPress admin.
