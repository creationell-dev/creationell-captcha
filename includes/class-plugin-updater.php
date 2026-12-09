<?php
/**
 * Creationell Plugin Updater – GitHub Self-Hosted Updates
 *
 * Self-hosted update mechanism for the WordPress plugins of creationell® that
 * are released through `github.com/creationell-dev`. It integrates with the
 * WordPress plugin update system and provides:
 *
 * - SHA256 checksum verification of downloaded packages (fail closed); the
 *   verified file is the file that gets installed
 * - Size, depth and schema checks of the remote manifest, before it is cached
 *   AND after it is read back from the cache
 * - URL validation and sanitization of all remote data; packages over https only
 * - Race condition prevention for manifest fetching, negative caching, a
 *   host-wide breaker and a fetch budget for interactive requests
 * - Site-transient caching with a ~24-hour TTL (one cache per multisite network)
 * - Family updates: one loaded copy serves every installed Creationell plugin,
 *   including inactive ones whose own code never runs
 * - Comprehensive error logging in WP_DEBUG mode
 *
 * Origin: the Creationell family line of this class starts at 2.0.0. It is the
 * JPKCom Plugin Updater 1.5.1 (family election, strip-before-store, checksum
 * gate at a late priority, frozen VCS checkouts) combined with the hardening
 * the earlier Creationell copies carried (manifest bounds and schema, https-only
 * packages, validated contributor URLs, type-safe field handling). Every
 * Creationell plugin carries an identical copy that differs only in namespace,
 * class name and text domain.
 *
 * Deliberate differences from JPKCom 1.5.1:
 * - Own registry, cache keys, host-breaker key and log prefix, so the two
 *   families never elect each other or share a cache entry.
 * - Identity: Plugin URI `https://github.com/creationell-dev/<slug>`. There is
 *   no slug prefix, so discovery reads the first 8 KiB of each canonical main
 *   file and only parses the headers of files that mention the organisation.
 * - Install claim: the asset file name only for known slugs, or any release
 *   asset path of the organisation on github.com.
 * - Manifest: body cap, JSON depth limit and validate_manifest() on fetch and on
 *   cache read; a cached value that fails is deleted. Checksum format is checked
 *   before anything is downloaded.
 * - https-only packages after a claim, also for installs by URL
 *   (`insecure_package_url`).
 * - Contributor URLs are validated, default URLs rawurlencode the name.
 * - clear_cache() also drops the failure marker of an updated member.
 * - Deleting a plugin also deletes the cache, failure marker and fetch lock
 *   of its slug, unless a member of that slug is still installed.
 * - A loaded, unregistered plugin counts as "runs an old copy" only when an
 *   updater file of that plugin is loaded; one without any updater is served.
 * - The per-plugin failure marker holds back reads only; a clicked update,
 *   install or details modal fetches again (like the host breaker).
 * - An install by URL is checked against a freshly fetched manifest, and a
 *   tagged release URL whose tag is not the manifest's version is refused with
 *   its own error (`release_not_current`) instead of a checksum mismatch.
 * - Six messages instead of four (the https refusal and the refused release
 *   tag have their own).
 * - No dead `$cache_key` property, PHPStan-clean property access on `object`.
 *
 * PHP Version: 8.3+
 * WordPress Version: 6.9+
 *
 * @package Creationell\Captcha\GitUpdate
 * @since 2.0.0 Creationell family: leader election across all Creationell
 *              plugins (active and inactive), based on JPKCom updater 1.5.1
 *              plus the hardening of the Creationell copies before it
 */

declare(strict_types=1);

namespace Creationell\Captcha\GitUpdate;

if ( ! defined( 'ABSPATH' ) ) {
    exit; // Exit if accessed directly
}

/**
 * Class CreationellCaptchaGitPluginUpdater
 *
 * Handles plugin updates from GitHub-hosted JSON manifests.
 *
 * Why a family: WordPress only runs the code of ACTIVE plugins, so a copy of this
 * class inside an inactive plugin never hooks anything and that plugin would never
 * be offered an update. Every Creationell plugin therefore registers its copy in
 * a shared registry, and the copy with the highest UPDATER_VERSION (ties: the
 * first registered) does the work for every installed Creationell plugin. All
 * other 2.0+ copies stay passive. Copies older than 2.0 do not know the registry
 * and keep serving their own plugin; the leader leaves plugins whose old copy is
 * loaded alone, so the two never disagree about a manifest or a package. A
 * loaded plugin that carries no updater at all (Creationell plugins were
 * released without one) is served like any other member.
 *
 * @package Creationell\Captcha\GitUpdate
 */
final class CreationellCaptchaGitPluginUpdater {

    /**
     * Version of this updater implementation. Decides the leader election, so it
     * must be raised with every change to the family logic.
     */
    public const UPDATER_VERSION = '2.0.0';

    /**
     * Global registry shared by all copies (each copy lives in its own namespace,
     * so class statics are not shared). Entries are plain arrays with the scalar
     * keys v, id, file, slug, manifest, version. Later versions may add keys but
     * must never rename or retype these.
     */
    private const REGISTRY = 'creationell_git_updater_registry';

    /**
     * A Creationell plugin is recognised by its Plugin URI together with the
     * canonical file <slug>/<slug>.php. The `~` delimiter matters: none of these
     * patterns may contain it.
     */
    private const PLUGIN_URI_PATTERN = '~^https://github\.com/creationell-dev/([a-z0-9][a-z0-9-]*)/?\z~';

    /**
     * Cheap pre-filter for discovery: a main file whose first HEADER_BYTES do not
     * contain this string cannot carry a matching Plugin URI, so its headers are
     * never parsed. get_plugin_data() reads the same 8 KiB window.
     */
    private const PLUGIN_URI_NEEDLE = 'github.com/creationell-dev/';

    /** Bytes of a main file that hold its headers (as in get_file_data()). */
    private const HEADER_BYTES = 8192;

    /**
     * Release assets are published as <slug>.zip on the plugin's own repository.
     * The organisation is matched case-insensitively because GitHub resolves it
     * that way: a hand-typed lowercase URL must not slip past the checksum gate.
     */
    private const PACKAGE_PATTERN = '~^https://github\.com/(?i:creationell-dev)/([a-z0-9][a-z0-9-]*)/releases/download/[^/?#]+/\1\.zip\z~';

    /**
     * Path of a release asset of the organisation on github.com, lower-cased and
     * rawurldecoded, as the install gate claims it: a tagged or a "latest" asset.
     * Group 1 is the slug, group 2 the tag ('' for "latest").
     */
    private const RELEASE_PATH_PATTERN = '~^/creationell-dev/([a-z0-9][a-z0-9-]*)/releases/(?:download/([^/]+)|latest/download)/\1\.zip\z~';

    /** A release tag that names a version: `v1.3.0` or `1.3.0`, lower-cased. */
    private const VERSION_TAG_PATTERN = '~^v?([0-9][0-9a-z._+-]*)\z~';

    /** File name of every earlier updater copy inside a Creationell plugin. */
    private const UPDATER_FILE_NAME = 'class-plugin-updater.php';

    /** File name of a release asset, lower-cased, as the install gate claims it. */
    private const ASSET_PATTERN = '~^([a-z0-9][a-z0-9-]*)\.zip\z~';

    /** Slug of a plugin, as used for folder and main file. */
    private const SLUG_PATTERN = '~^[a-z0-9][a-z0-9-]*\z~';

    /**
     * Slugs whose release asset name is claimed by an install even when the
     * plugin is neither installed nor registered (a fresh install by URL).
     */
    private const KNOWN_SLUGS = [ 'creationell-captcha', 'crea-bootstrap-blocks' ];

    /** Manifest location of a plugin; registry entries must use exactly this. */
    private const MANIFEST_URL_FORMAT = 'https://creationell-dev.github.io/%1$s/plugin_%1$s.json';

    /** Host-wide breaker: one dead or slow github.io must not cost a timeout per plugin. */
    private const HOST_FAIL_KEY = 'creationell_git_update_host_fail';

    /** Uncached manifest fetches allowed per request while rendering update data. */
    private const READ_FETCH_BUDGET = 5;

    /** A successful fetch slower than this (seconds) also trips the host breaker. */
    private const SLOW_FETCH_SECONDS = 3.0;

    /**
     * Largest manifest body that is accepted, in bytes.
     *
     * The decoded manifest is cached as a site transient (`wp_options`, on
     * multisite `wp_sitemeta`) for a day, so its size is the site's problem, not
     * the host's. A real manifest measured 180 KB (README-derived `readme_html`
     * is the bulk of it); 1 MiB only has to bound the transient, not track it.
     */
    private const MAX_MANIFEST_BYTES = 1048576;

    /** Maximum nesting depth accepted from the manifest JSON. */
    private const MANIFEST_JSON_DEPTH = 32;

    /** @var string Plugin slug (directory name) */
    private string $plugin_slug;

    /** @var string Path to main plugin file */
    private string $plugin_file;

    /** @var string Current plugin version */
    private string $current_version;

    /** @var string Remote manifest URL */
    private string $manifest_url;

    /** @var array<string, array{slug: string, folder: string, file: string, version: string, manifest: string, frozen: bool}>|null Per-request scan of installed Creationell plugins */
    private ?array $discovered = null;

    /** @var array<string, array{slug: string, folder: string, file: string, version: string, manifest: string, frozen: bool}>|null Per-request family member cache */
    private ?array $members = null;

    /** @var string Registry signature the member cache was built for */
    private string $members_signature = '';

    /** @var int Registry size the cached election result belongs to */
    private int $leader_for_size = -1;

    /** @var int|null Object id of the elected leader */
    private ?int $leader_id = null;

    /** @var int Uncached manifest fetches made by the read filter in this request */
    private int $read_fetches = 0;

    /** @var array<string, bool> Per-request memo of wp_http_validate_url() results */
    private array $validated_urls = [];

    /**
     * Constructor
     *
     * @param string $plugin_file      Absolute path to the main plugin file (__FILE__).
     * @param string $current_version  Current plugin version.
     * @param string $manifest_url     Full URL to the remote JSON manifest.
     */
    public function __construct( string $plugin_file, string $current_version, string $manifest_url ) {
        global $wp_version;

        // Environment check
        if ( version_compare( version1: PHP_VERSION, version2: '8.3', operator: '<' ) || ! is_string( value: $wp_version ) || version_compare( version1: $wp_version, version2: '6.9', operator: '<' ) ) {
            return;
        }

        // Security: Validate and sanitize manifest URL
        $manifest_url = esc_url_raw( $manifest_url );
        if ( ! wp_http_validate_url( $manifest_url ) ) {
            $this->log( sprintf( 'Invalid manifest URL provided: %s', $manifest_url ) );
            return; // Invalid URL, abort initialization
        }

        $this->plugin_file     = $plugin_file;
        $this->plugin_slug     = dirname( path: plugin_basename( $plugin_file ) );
        $this->current_version = $current_version;
        $this->manifest_url    = $manifest_url;

        $this->register();

        // Hook into WordPress update system. Every copy registers every hook; each
        // callback returns early unless this copy is the elected leader, which is
        // decided per call because copies register one by one during init.
        add_filter( 'plugins_api', [ $this, 'plugin_info' ], 20, 3 );
        add_filter( 'site_transient_update_plugins', [ $this, 'check_update' ] );
        add_filter( 'pre_set_site_transient_update_plugins', [ $this, 'strip_packages' ], PHP_INT_MAX );
        add_action( 'upgrader_process_complete', [ $this, 'clear_cache' ], 10, 2 );
        add_action( 'deleted_plugin', [ $this, 'forget_members' ] );
        // Late priority: the gate must see what earlier callbacks returned (an old
        // copy's verified file, or a third party's cached package) and verify it,
        // and as little as possible should run after it.
        add_filter( 'upgrader_pre_download', [ $this, 'verify_download_checksum' ], PHP_INT_MAX - 100, 4 );
    }

    /**
     * Add this copy to the shared registry.
     *
     * @return void
     */
    private function register(): void {
        // phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- the key is self::REGISTRY, shared by every copy of this class.
        if ( ! isset( $GLOBALS[ self::REGISTRY ] ) || ! is_array( value: $GLOBALS[ self::REGISTRY ] ) ) {
            $GLOBALS[ self::REGISTRY ] = [];
        }

        $GLOBALS[ self::REGISTRY ][] = [
            'v'        => self::UPDATER_VERSION,
            'id'       => spl_object_id( $this ),
            'file'     => plugin_basename( $this->plugin_file ),
            'slug'     => $this->plugin_slug,
            'manifest' => $this->manifest_url,
            'version'  => $this->current_version,
        ];
        // phpcs:enable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
    }

    /**
     * Valid registry entries, in registration order.
     *
     * Malformed entries and entries that do not describe a Creationell plugin
     * (main file <slug>.php, manifest on creationell-dev.github.io for that slug)
     * are skipped, also for the member list. No method is ever called on an
     * entry, so a broken entry cannot break this copy.
     *
     * @return array<int, array{v: string, id: int, file: string, slug: string, manifest: string, version: string}>
     */
    private function registry(): array {
        $entries = $GLOBALS[ self::REGISTRY ] ?? [];
        if ( ! is_array( value: $entries ) ) {
            return [];
        }

        $valid = [];
        foreach ( $entries as $entry ) {
            if ( ! is_array( value: $entry )
                || ! is_string( value: $entry['v'] ?? null ) || 1 !== preg_match( '~^\d+\.\d+\.\d+\z~', $entry['v'] )
                || ! is_int( value: $entry['id'] ?? null )
                || ! is_string( value: $entry['file'] ?? null )
                || ! is_string( value: $entry['manifest'] ?? null )
                || ! is_string( value: $entry['version'] ?? null ) ) {
                continue;
            }
            $slug = basename( path: $entry['file'], suffix: '.php' );
            if ( 1 !== preg_match( self::SLUG_PATTERN, $slug ) || $entry['manifest'] !== sprintf( self::MANIFEST_URL_FORMAT, $slug ) ) {
                continue;
            }
            $valid[] = [
                'v'        => $entry['v'],
                'id'       => $entry['id'],
                'file'     => $entry['file'],
                'slug'     => $slug,
                'manifest' => $entry['manifest'],
                'version'  => $entry['version'],
            ];
        }

        return $valid;
    }

    /**
     * Whether this copy is the elected leader.
     *
     * Highest UPDATER_VERSION wins, ties go to the first registered copy. Not
     * memoised: a transient read at init priority 5 can happen before every copy
     * has registered, and the answer must settle once they have.
     *
     * @return bool
     */
    private function is_leader(): bool {
        if ( ! isset( $this->plugin_slug ) ) {
            return false; // Constructor bailed out (environment or manifest URL).
        }

        // The registry only ever grows, so its size says whether a copy has
        // registered since the last election.
        $entries = $GLOBALS[ self::REGISTRY ] ?? [];
        $size    = is_array( value: $entries ) ? count( value: $entries ) : 0;
        if ( $size !== $this->leader_for_size ) {
            $this->leader_for_size = $size;
            $this->leader_id       = $this->elect( is_array( value: $entries ) ? $entries : [] );
        }

        return $this->leader_id === spl_object_id( $this );
    }

    /**
     * Elect the leader among the registered copies.
     *
     * Deliberately looser than registry(): any copy with a plugin-like main file
     * and a comparable version takes part, so a future copy that changes its
     * manifest location or the shape of its entry still wins over this one
     * instead of leaving two leaders.
     *
     * @param array<mixed> $entries Raw registry.
     * @return int|null Object id of the leader.
     */
    private function elect( array $entries ): ?int {
        $best_id      = null;
        $best_version = '';
        foreach ( $entries as $entry ) {
            if ( ! is_array( value: $entry )
                || ! is_int( value: $entry['id'] ?? null )
                || ! is_string( value: $entry['v'] ?? null ) || 1 !== preg_match( '/^\d+(\.\d+)*([-+._~][0-9A-Za-z.-]*)?\z/', $entry['v'] )
                || ! is_string( value: $entry['file'] ?? null ) || 1 !== preg_match( self::SLUG_PATTERN, basename( path: $entry['file'], suffix: '.php' ) ) ) {
                continue;
            }
            if ( null === $best_id || version_compare( version1: $entry['v'], version2: $best_version, operator: '>' ) ) {
                $best_id      = $entry['id'];
                $best_version = $entry['v'];
            }
        }

        return $best_id;
    }

    /**
     * Every installed plugin in the canonical <slug>/<slug>.php layout whose
     * Plugin URI is its Creationell repository, keyed by plugin file.
     *
     * Runs on every read of the update transient (once per request, memoised).
     * Creationell slugs have no common prefix, so every canonical main file is a
     * candidate; the first 8 KiB are read and searched for the organisation
     * before the headers are parsed. get_plugin_data() reads the same window, so
     * the pre-filter never drops a plugin the header check would accept.
     *
     * @return array<string, array{slug: string, folder: string, file: string, version: string, manifest: string, frozen: bool}>
     */
    private function discovered(): array {
        if ( null !== $this->discovered ) {
            return $this->discovered;
        }

        if ( ! function_exists( 'get_plugin_data' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $found = [];
        // scandir(), not glob(): a plugins path containing [ or ] would turn a
        // glob pattern into a character class and silently find nothing.
        $entries = is_dir( WP_PLUGIN_DIR ) ? scandir( WP_PLUGIN_DIR ) : false;
        foreach ( is_array( value: $entries ) ? $entries : [] as $slug ) {
            $slug = (string) $slug;
            $path = WP_PLUGIN_DIR . '/' . $slug . '/' . $slug . '.php';
            if ( 1 !== preg_match( self::SLUG_PATTERN, $slug ) || ! is_file( $path ) ) {
                continue;
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local plugin file, same read as get_file_data().
            $head = file_get_contents( $path, false, null, 0, self::HEADER_BYTES );
            if ( ! is_string( value: $head ) || ! str_contains( haystack: $head, needle: self::PLUGIN_URI_NEEDLE ) ) {
                continue;
            }

            $data = get_plugin_data( $path, false, false );
            $uri  = is_string( value: $data['PluginURI'] ?? null ) ? $data['PluginURI'] : '';
            if ( 1 !== preg_match( self::PLUGIN_URI_PATTERN, $uri, $match ) || $match[1] !== $slug ) {
                continue;
            }

            $file           = $slug . '/' . $slug . '.php';
            $found[ $file ] = [
                'slug'     => $slug,
                'folder'   => $slug,
                'file'     => $file,
                'version'  => is_string( value: $data['Version'] ?? null ) ? $data['Version'] : '',
                'manifest' => sprintf( self::MANIFEST_URL_FORMAT, $slug ),
                'frozen'   => $this->is_vcs_checkout( dirname( path: $path ) ),
            ];
        }

        $this->discovered = $found;

        return $found;
    }

    /**
     * The Creationell plugins this leader serves, keyed by plugin file.
     *
     * Members are (a) every loaded 2.0+ copy from the registry and (b) every
     * discovered Creationell plugin, except one that runs an older updater copy
     * in this request (loaded, not registered, and an updater file of its own is
     * loaded): that copy serves it against its own cache, and the leader stays
     * out of its way. A loaded plugin without any updater is served like an
     * inactive one; nobody else would offer it an update.
     *
     * A member is "frozen" (only ever listed as up to date, never offered a
     * package) when it is a version-control checkout, which an update would wipe,
     * or when its folder is not named after its slug (e.g. <slug>-main from a
     * GitHub source download): the release ZIP unpacks into <slug>/, so an
     * update would delete the renamed folder and leave the active plugin missing.
     *
     * The cache is tied to the registry, because copies register one by one
     * during init and a transient read can happen in between.
     *
     * @return array<string, array{slug: string, folder: string, file: string, version: string, manifest: string, frozen: bool}>
     */
    private function members(): array {
        $registry  = $this->registry();
        $signature = implode( separator: '|', array: array_column( array: $registry, column_key: 'id' ) );

        if ( null !== $this->members && $signature === $this->members_signature ) {
            return $this->members;
        }

        $members = [];

        foreach ( $registry as $entry ) {
            $path = WP_PLUGIN_DIR . '/' . $entry['file'];
            if ( ! file_exists( $path ) ) {
                continue;
            }
            $folder = dirname( path: $entry['file'] );
            $members[ $entry['file'] ] = [
                'slug'     => $entry['slug'],
                'folder'   => $folder,
                'file'     => $entry['file'],
                'version'  => $entry['version'],
                'manifest' => $entry['manifest'],
                'frozen'   => $folder !== $entry['slug'] || $this->is_vcs_checkout( dirname( path: $path ) ),
            ];
        }

        foreach ( $this->discovered() as $file => $member ) {
            if ( isset( $members[ $file ] ) || $this->runs_old_copy( $file ) ) {
                continue;
            }
            $members[ $file ] = $member;
        }

        $this->members_signature = $signature;
        $this->members           = $members;

        return $members;
    }

    /**
     * Whether a plugin's main file was actually included in this request.
     *
     * Asks PHP, not the active_plugins option: `wp --skip-plugins=<slug>` keeps
     * the option but never loads the file, and a plugin listed as active but not
     * loaded must be served like an inactive one.
     *
     * Separator-safe as it stands: get_included_files() lists resolved paths, the
     * same form realpath() returns (backslashes on Windows), and the first
     * comparison is only the fast path for systems with forward slashes.
     *
     * @param string $file Plugin file relative to the plugins directory.
     * @return bool
     */
    private function is_plugin_loaded( string $file ): bool {
        $path = WP_PLUGIN_DIR . '/' . $file;
        $real = realpath( $path );
        $seen = get_included_files();

        return in_array( needle: $path, haystack: $seen, strict: true )
            || ( false !== $real && in_array( needle: $real, haystack: $seen, strict: true ) );
    }

    /**
     * Whether an updater file from a plugin's own folder was included in this
     * request.
     *
     * Every earlier Creationell copy lives in `<folder>/includes/` under this
     * file name; any depth inside the folder counts. A plugin released without
     * an updater (loaded, but nothing of this name from its folder) is not
     * served by anyone else, so the leader must not leave it alone.
     *
     * Paths are compared with forward slashes: on Windows realpath() and
     * get_included_files() answer with backslashes while WP_PLUGIN_DIR is built
     * with forward ones, and no prefix would ever match.
     *
     * @param string $file Plugin file relative to the plugins directory.
     * @return bool
     */
    private function old_updater_loaded( string $file ): bool {
        $dir      = WP_PLUGIN_DIR . '/' . dirname( path: $file );
        $real     = realpath( $dir );
        $prefixes = [ $this->normalize_path( $dir ) . '/' ];
        if ( false !== $real ) {
            $prefixes[] = $this->normalize_path( $real ) . '/';
        }

        foreach ( get_included_files() as $included ) {
            // Cheap pre-filter on the raw path: the file name holds no separator.
            if ( ! str_ends_with( haystack: $included, needle: self::UPDATER_FILE_NAME ) ) {
                continue;
            }
            $included = $this->normalize_path( $included );
            if ( self::UPDATER_FILE_NAME !== basename( path: $included ) ) {
                continue;
            }
            foreach ( $prefixes as $prefix ) {
                if ( str_starts_with( haystack: $included, needle: $prefix ) ) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * A path with forward slashes, as WordPress compares paths.
     *
     * wp_normalize_path() when it is loaded (always, once plugins run); the
     * fallback only swaps the separators, which is all a prefix comparison of
     * two paths from the same request needs.
     *
     * @param string $path Path.
     * @return string
     */
    private function normalize_path( string $path ): string {
        return function_exists( 'wp_normalize_path' ) ? wp_normalize_path( $path ) : str_replace( search: '\\', replace: '/', subject: $path );
    }

    /**
     * Whether a plugin directory is a version-control checkout.
     *
     * Updating one replaces the directory and deletes the working tree, so such a
     * member is never offered an update. Same markers and filter as core's
     * automatic updater, checked with file_exists() like core since WordPress
     * 7.2: in a Git worktree or submodule `.git` is a file ("gitdir: …"), and
     * is_dir() would miss it. Unlike core, the parent directories are not
     * searched: a site repository that contains wp-content is updated through
     * WordPress like any other install; only the plugin's own checkout is
     * protected.
     *
     * @param string $dir Absolute plugin directory.
     * @return bool
     */
    private function is_vcs_checkout( string $dir ): bool {
        $is_vcs = false;
        foreach ( [ '.git', '.svn', '.hg', '.bzr' ] as $vcs_dir ) {
            if ( file_exists( $dir . '/' . $vcs_dir ) ) {
                $is_vcs = true;
                break;
            }
        }

        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own filter, applied with core's arguments.
        return (bool) apply_filters( 'automatic_updates_is_vcs_checkout', $is_vcs, $dir );
    }

    /**
     * Drop the plugin scan and member cache after a plugin was deleted or updated.
     *
     * On `deleted_plugin` (core passes the plugin file; the files are already
     * gone) the leader also deletes the manifest cache, failure marker and
     * fetch lock of the deleted plugin's slug. A member without a 2.0 copy of
     * its own was served from this cache, and its own uninstall.php, if it has
     * one, does not know these keys. Nothing is deleted while a member of that
     * slug is still installed (the deletion failed, or a renamed copy went and
     * the canonical plugin stays). The shared host breaker is never touched.
     * A plugin that was uninstalled first (its uninstall.php ran) may have
     * deleted the same keys already, and `wp plugin delete` can remove the
     * leader's own plugin, whose copy is still in memory; deleting a missing
     * site transient is a no-op either way.
     *
     * @param mixed $plugin_file Plugin file from `deleted_plugin`; null after an update.
     * @return void
     */
    public function forget_members( mixed $plugin_file = null ): void {
        $this->discovered = null;
        $this->members    = null;

        if ( ! is_string( value: $plugin_file ) || ! $this->is_leader() ) {
            return;
        }

        $slug = basename( path: $plugin_file, suffix: '.php' );
        if ( 1 !== preg_match( self::SLUG_PATTERN, $slug ) ) {
            return;
        }
        foreach ( $this->members() as $member ) {
            if ( $member['slug'] === $slug ) {
                return;
            }
        }

        $cache_key = $this->cache_key_for( $slug );
        delete_site_transient( $cache_key );
        delete_site_transient( $cache_key . '_fail' );
        delete_site_transient( $cache_key . '_lock' );
    }

    /**
     * Find a member by its folder name (the slug WordPress uses for it).
     *
     * @param string $folder Plugin folder.
     * @return array{slug: string, folder: string, file: string, version: string, manifest: string, frozen: bool}|null
     */
    private function member_by_folder( string $folder ): ?array {
        foreach ( $this->members() as $member ) {
            if ( $member['folder'] === $folder ) {
                return $member;
            }
        }

        return null;
    }

    /**
     * Slugs whose release asset name an install may claim.
     *
     * @return array<int, string>
     */
    private function known_slugs(): array {
        $slugs = self::KNOWN_SLUGS;
        foreach ( $this->registry() as $entry ) {
            $slugs[] = $entry['slug'];
        }
        foreach ( $this->discovered() as $member ) {
            $slugs[] = $member['slug'];
        }

        return array_values( array_unique( $slugs ) );
    }

    /**
     * A manifest value as plain text, or the fallback when it is not a scalar.
     *
     * Manifests are remote data and are cached for a day; an object or array
     * where a string belongs must not turn into a fatal error on every admin page.
     *
     * @param mixed  $value    Manifest value.
     * @param string $fallback Value for a missing or non-scalar field.
     * @return string
     */
    private function text( mixed $value, string $fallback = '' ): string {
        return ( is_string( value: $value ) || is_int( value: $value ) || is_float( value: $value ) )
            ? sanitize_text_field( (string) $value )
            : $fallback;
    }

    /**
     * A manifest value as a sanitised URL, or the fallback.
     *
     * `esc_url_raw()` is not type-safe (`esc_url()` calls `ltrim()` on its
     * argument: a TypeError for an array or object), hence the string test.
     *
     * @param mixed  $value    Manifest value.
     * @param string $fallback Value for a missing or non-string field.
     * @return string
     */
    private function url( mixed $value, string $fallback = '' ): string {
        return is_string( value: $value ) ? esc_url_raw( $value ) : $fallback;
    }

    /**
     * A manifest field as a string, or the fallback when the manifest carried
     * something else (array, object, number, bool, null).
     *
     * For sinks that are not type-safe: `trim()`, `wp_kses_post()` (an object is
     * a TypeError in `wp_kses_no_null()`, an array comes back AS AN ARRAY) and
     * `esc_url_raw()`. `sanitize_text_field()` and `sanitize_key()` return '' for
     * arrays and objects by themselves.
     *
     * @param mixed  $value    Raw value from the manifest.
     * @param string $fallback Value to use when $value is not a string.
     * @return string
     */
    private function manifest_string( mixed $value, string $fallback = '' ): string {
        return is_string( value: $value ) ? $value : $fallback;
    }

    /**
     * Whether a URL is usable as a package source: valid per WordPress' own
     * rules *and* https.
     *
     * `wp_http_validate_url()` accepts plain http, and the file behind this URL
     * is unpacked into wp-content/plugins and executed as PHP on the next
     * request; a downgrade to http is not something a manifest or a link gets to
     * choose.
     *
     * @param string $url Candidate URL.
     * @return bool
     */
    private function is_https_url( string $url ): bool {
        if ( '' === $url || ! wp_http_validate_url( $url ) ) {
            return false;
        }

        $scheme = wp_parse_url( $url, PHP_URL_SCHEME );

        return is_string( value: $scheme ) && 'https' === strtolower( $scheme );
    }

    /**
     * Manifest cache key of a plugin.
     *
     * @param string $slug Plugin slug.
     * @return string
     */
    private function cache_key_for( string $slug ): string {
        return 'creationell_git_update_' . md5( string: $slug );
    }

    /**
     * Whether rendering update data may fetch an uncached manifest.
     *
     * Only for users who can act on updates, cron and WP-CLI. An anonymous front
     * end request never fetches; installs, updates and the details modal always
     * may (they pass $context 'action').
     *
     * @return bool
     */
    private function may_fetch_on_read(): bool {
        return $this->is_background()
            || ( function_exists( 'current_user_can' ) && current_user_can( 'update_plugins' ) );
    }

    /**
     * Whether this request is cron or WP-CLI, where latency does not matter.
     *
     * @return bool
     */
    private function is_background(): bool {
        return wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI );
    }

    /**
     * Fetch and decode a remote manifest file.
     *
     * Uses a locking mechanism to prevent race conditions when multiple requests
     * try to fetch the manifest simultaneously.
     *
     * @param string $slug         Plugin slug.
     * @param string $manifest_url Manifest URL.
     * @param string $context      'read' (rendering update data: may be denied a
     *                             fetch, counts against the request budget of an
     *                             interactive request, honours the failure marker
     *                             and the host breaker) or 'action' (install,
     *                             update, details modal).
     * @param bool   $refresh      Skip the cache and fetch (action context only).
     *                             On failure the cached value stays in place.
     * @return ?object Decoded and validated manifest or null on failure.
     */
    private function get_remote_manifest( string $slug, string $manifest_url, string $context = 'action', bool $refresh = false ): ?object {
        $cache_key = $this->cache_key_for( $slug );
        $is_read   = 'read' === $context;

        if ( $is_read || ! $refresh ) {
            $remote = $this->cached_manifest( $slug );
            if ( null !== $remote ) {
                return $remote;
            }
        }

        if ( $is_read && ( ! $this->may_fetch_on_read() || ( ! $this->is_background() && $this->read_fetches >= self::READ_FETCH_BUDGET ) ) ) {
            return null;
        }

        // Negative caching: if a recent fetch failed, stay quiet for a while.
        // Without this guard a slow or unreachable manifest host costs one
        // blocking request per plugin on every admin request that reads the
        // update transient. Both the plugin's failure marker (1 h) and the host
        // breaker (15 min) only hold back rendering; an update, install or
        // details modal someone just clicked still tries the network.
        // Cron and WP-CLI ignore a breaker tripped only by a slow answer: they
        // are not latency-bound, and honouring it would let them refresh one
        // manifest per run on a slow host.
        $host_fail = $is_read ? get_site_transient( self::HOST_FAIL_KEY ) : false;
        if ( ( $is_read && get_site_transient( $cache_key . '_fail' ) ) || ( $host_fail && ! ( 'slow' === $host_fail && $this->is_background() ) ) ) {
            return null;
        }

        // Race condition prevention: Check if another request is already fetching
        $lock_key = $cache_key . '_lock';
        if ( get_site_transient( $lock_key ) ) {
            // Another request is fetching, return null to avoid duplicate API calls
            return null;
        }

        // Acquire lock for 30 seconds
        set_site_transient( $lock_key, true, 30 );

        if ( $is_read ) {
            ++$this->read_fetches;
        }

        $started  = microtime( true );
        $response = wp_safe_remote_get( $manifest_url, [
            'timeout' => 10,
            'headers' => [ 'Accept' => 'application/json' ],
        ] );
        $elapsed  = microtime( true ) - $started;

        // Release lock
        delete_site_transient( $lock_key );

        // Error handling with logging
        if ( is_wp_error( $response ) ) {
            $this->log( sprintf( 'Failed to fetch manifest from %s - Error: %s', $manifest_url, $response->get_error_message() ) );
            $this->remember_failure( $cache_key, true );
            return null;
        }

        $response_code = (int) wp_remote_retrieve_response_code( $response );
        if ( 200 !== $response_code ) {
            $this->log( sprintf( 'Invalid response code %d from %s', $response_code, $manifest_url ) );
            // A 404 is about this plugin; a 429 or 5xx is about the host.
            $this->remember_failure( $cache_key, 429 === $response_code || $response_code >= 500 );
            return null;
        }

        // Bound the input before decoding it: whatever comes back is cached as a
        // site transient for a day, and `readme_html` alone could carry
        // megabytes if the source were compromised.
        $body = wp_remote_retrieve_body( $response );
        if ( strlen( $body ) > self::MAX_MANIFEST_BYTES ) {
            $this->log( sprintf( 'Manifest too large (%d bytes, limit %d) at %s', strlen( $body ), self::MAX_MANIFEST_BYTES, $manifest_url ) );
            $this->remember_failure( $cache_key, false );
            return null;
        }

        $decoded = json_decode( json: $body, associative: false, depth: self::MANIFEST_JSON_DEPTH );
        if ( json_last_error() !== JSON_ERROR_NONE ) {
            $this->log( sprintf( 'JSON decode error: %s', json_last_error_msg() ) );
            $this->remember_failure( $cache_key, false );
            return null;
        }

        $remote = $this->validate_manifest( $decoded );
        if ( null === $remote ) {
            $this->remember_failure( $cache_key, false );
            return null;
        }

        if ( $is_read && ! $this->is_background() && $elapsed > self::SLOW_FETCH_SECONDS ) {
            set_site_transient( self::HOST_FAIL_KEY, 'slow', 15 * MINUTE_IN_SECONDS );
        }

        // Spread the expiry per plugin so the whole family does not go cold in
        // the same request once a day.
        set_site_transient( $cache_key, $remote, DAY_IN_SECONDS + ( crc32( $slug ) % ( 6 * HOUR_IN_SECONDS ) ) );

        return $remote;
    }

    /**
     * The cached manifest of a plugin, or null.
     *
     * The cached value is no more trustworthy than the answer it came from: it
     * lives for a day and outlives an update of the plugin itself, so a value
     * written by a copy without these checks can still be read here. It goes
     * through the same check as a fresh one; a value that fails is deleted.
     *
     * @param string $slug Plugin slug.
     * @return ?object
     */
    private function cached_manifest( string $slug ): ?object {
        $cache_key = $this->cache_key_for( $slug );
        $cached    = get_site_transient( $cache_key );
        if ( false === $cached ) {
            return null;
        }

        $remote = $this->validate_manifest( $cached );
        if ( null === $remote ) {
            delete_site_transient( $cache_key );
        }

        return $remote;
    }

    /**
     * Back off after a failed manifest fetch.
     *
     * Keeps a short-lived marker so the next requests skip the remote call
     * instead of re-running it (and its timeout) on every page load.
     *
     * @param string $cache_key Manifest cache key.
     * @param bool   $host_wide Whether the failure concerns the host, not the plugin.
     * @return void
     */
    private function remember_failure( string $cache_key, bool $host_wide ): void {
        set_site_transient( $cache_key . '_fail', true, HOUR_IN_SECONDS );
        if ( $host_wide ) {
            set_site_transient( self::HOST_FAIL_KEY, 'error', 15 * MINUTE_IN_SECONDS );
        }
    }

    /**
     * Structural check of a decoded manifest.
     *
     * Only the three fields the updater *acts* on are validated: version (drives
     * the update decision and reaches version_compare(), whose parameters are
     * string-typed), download_url (becomes the package URL) and checksum_sha256
     * (is the gate). Every other field keeps whatever type the JSON carried and
     * is dealt with at the point of use. A manifest that fails is discarded
     * whole: a half-trusted manifest is worse than none, and a present but
     * malformed checksum must never degrade into the "no checksum" branch.
     *
     * @param mixed $remote Decoded manifest.
     * @return ?object The manifest, or null when it does not match the schema.
     */
    private function validate_manifest( mixed $remote ): ?object {
        if ( ! is_object( value: $remote ) ) {
            $this->log( 'Manifest rejected - not a JSON object' );
            return null;
        }

        $fields = get_object_vars( $remote );

        if ( isset( $fields['version'] )
            && ( ! is_string( value: $fields['version'] )
                || 1 !== preg_match( '/^[0-9A-Za-z][0-9A-Za-z._\-+]{0,31}$/', $fields['version'] ) ) ) {
            $this->log( 'Manifest rejected - unusable version field' );
            return null;
        }

        if ( isset( $fields['download_url'] )
            && ( ! is_string( value: $fields['download_url'] ) || strlen( $fields['download_url'] ) > 2048 ) ) {
            $this->log( 'Manifest rejected - unusable download_url field' );
            return null;
        }

        if ( isset( $fields['checksum_sha256'] )
            && ( ! is_string( value: $fields['checksum_sha256'] )
                || 1 !== preg_match( '/^[0-9a-fA-F]{64}$/', trim( $fields['checksum_sha256'] ) ) ) ) {
            $this->log( 'Manifest rejected - checksum_sha256 is not a SHA-256 hex digest' );
            return null;
        }

        return $remote;
    }

    /**
     * The manifest's download URL, if it is a release asset of this very plugin.
     *
     * Anything else is never handed to WordPress, so the checksum gate always
     * recognises what this class emits. The pattern requires https.
     *
     * @param object $remote Manifest.
     * @param string $slug   Plugin slug.
     * @return string Validated URL or ''.
     */
    private function package_url( object $remote, string $slug ): string {
        $url = $this->manifest_string( $remote->download_url ?? null );
        if ( 1 !== preg_match( self::PACKAGE_PATTERN, $url, $match ) || $match[1] !== $slug ) {
            return '';
        }

        if ( ! isset( $this->validated_urls[ $url ] ) ) {
            $this->validated_urls[ $url ] = (bool) wp_http_validate_url( $url );
        }

        return $this->validated_urls[ $url ] ? $url : '';
    }

    /**
     * Icon URLs from the manifest as an array (core indexes it with []).
     *
     * @param object $remote Manifest.
     * @param string $slug   Plugin slug.
     * @return array<string, string>
     */
    private function icons( object $remote, string $slug ): array {
        $icons = [];
        $raw   = $remote->icons ?? null;
        $icon  = $this->manifest_string( $remote->icon ?? null );
        if ( is_object( value: $raw ) || is_array( value: $raw ) ) {
            foreach ( (array) $raw as $key => $url ) {
                if ( is_string( value: $url ) && str_starts_with( haystack: $url, needle: 'https://' ) ) {
                    $icons[ sanitize_key( (string) $key ) ] = esc_url_raw( $url );
                }
            }
        } elseif ( str_starts_with( haystack: $icon, needle: 'https://' ) ) {
            $icons['default'] = esc_url_raw( $icon );
        }

        if ( [] === $icons ) {
            $icons['default'] = esc_url_raw( "https://s.w.org/plugins/geopattern-icon/{$slug}.svg" );
        }

        return $icons;
    }

    /**
     * The wordpress.org profile URL used when the manifest supplies none.
     *
     * Positional sprintf() arguments only: 'values' is sprintf()'s variadic
     * parameter, and PHP rejects named arguments bound to a variadic with an
     * ArgumentCountError. `rawurlencode()` keeps a manifest-supplied name inside
     * the path segment it belongs to.
     *
     * @param string $username Contributor name from the manifest.
     * @return string
     */
    private function default_profile_url( string $username ): string {
        return sprintf( 'https://profiles.wordpress.org/%s', rawurlencode( $username ) );
    }

    /**
     * The wordpress.org avatar URL used when the manifest supplies none.
     *
     * @param string $username Contributor name from the manifest.
     * @return string
     */
    private function default_avatar_url( string $username ): string {
        return sprintf( 'https://wordpress.org/grav-redirect.php?user=%s&s=36', rawurlencode( $username ) );
    }

    /**
     * A manifest-supplied URL if WordPress considers it a valid http(s) URL,
     * otherwise the given default. These end up as href/src in the admin's
     * browser, so a `javascript:` or loopback URL must not pass.
     *
     * @param mixed  $url      Raw value from the manifest.
     * @param string $fallback Fallback URL built by this class.
     * @return string
     */
    private function manifest_url_or_default( mixed $url, string $fallback ): string {
        if ( is_string( value: $url ) && '' !== $url && wp_http_validate_url( $url ) ) {
            return esc_url_raw( $url );
        }

        return $fallback;
    }

    /**
     * Provide detailed plugin info in the “View Details” modal.
     *
     * Answers for every family member, so the modal of an inactive plugin works
     * and never falls through to wordpress.org, where a squatted slug would show
     * someone else's plugin.
     *
     * @param mixed  $result Default response.
     * @param mixed  $action Current action.
     * @param mixed  $args   API request arguments.
     * @return mixed
     */
    public function plugin_info( mixed $result, mixed $action, mixed $args ): mixed {
        if ( false !== $result || 'plugin_information' !== $action || ! is_object( value: $args ) ) {
            return $result;
        }

        $requested = get_object_vars( $args )['slug'] ?? null;
        if ( ! is_string( value: $requested ) || '' === $requested || ! $this->is_leader() ) {
            return $result;
        }

        $member = $this->member_by_folder( $requested );
        if ( null === $member ) {
            return $result;
        }

        $remote = $this->get_remote_manifest( $member['slug'], $member['manifest'] );
        if ( ! $remote ) {
            // Never fall through to wordpress.org for a member.
            return $this->manifest_unavailable_error();
        }

        // Non-string sections are dropped: trim() on an array is a TypeError,
        // i.e. a blank "View details" modal.
        $sections     = [];
        $raw_sections = $remote->sections ?? null;
        $raw_sections = is_object( value: $raw_sections ) ? get_object_vars( $raw_sections ) : [];
        foreach ( [ 'description', 'installation', 'changelog', 'faq' ] as $key ) {
            $section = trim( $this->manifest_string( $raw_sections[ $key ] ?? null ) );
            if ( '' !== $section ) {
                $sections[ $key ] = wp_kses_post( $section );
            }
        }

        $readme_html = $this->manifest_string( $remote->readme_html ?? null );
        if ( '' !== $readme_html ) {
            $sections['readme'] = wp_kses_post( $readme_html );
        }

        $info = new \stdClass();
        $info->name             = $this->text( $remote->name ?? null );
        $info->display_name     = $this->text( $remote->display_name ?? null, $info->name );
        // The installed folder, never the manifest's slug: core matches it
        // against the update transient and the folder on disk.
        $info->slug             = $member['folder'];
        // Same version as the update row; a frozen member gets no download link
        // below, so the modal offers no install button.
        $info->version          = $this->text( $remote->version ?? null, $member['version'] );
        $info->author           = wp_kses_post( $this->manifest_string( $remote->author ?? null ) );
        $info->author_profile   = $this->url( $remote->author_profile ?? null );

        $contributors = $remote->contributors ?? [];

        if ( is_object( value: $contributors ) ) {
            $contributors = get_object_vars( $contributors );
        } elseif ( is_string( value: $contributors ) ) {
            $contributors = [ $contributors ];
        } elseif ( ! is_array( value: $contributors ) ) {
            $contributors = [];
        }

        $wp_contributors = [];
        foreach ( $contributors as $key => $value ) {
            if ( is_string( value: $value ) ) {
                $wp_contributors[ $value ] = [
                    'display_name' => sanitize_text_field( $value ),
                    'profile'      => $this->default_profile_url( $value ),
                    'avatar'       => $this->default_avatar_url( $value ),
                ];
            } elseif ( is_array( value: $value ) || is_object( value: $value ) ) {
                $value = is_object( value: $value ) ? get_object_vars( $value ) : $value;
                $wp_contributors[ $key ] = [
                    // `??` only catches null/missing; an empty-string display_name falls through to WP core's own username fallback.
                    'display_name' => $this->text( $value['display_name'] ?? null, (string) $key ),
                    'profile'      => $this->manifest_url_or_default( $value['profile'] ?? null, $this->default_profile_url( (string) $key ) ),
                    'avatar'       => $this->manifest_url_or_default( $value['avatar'] ?? null, $this->default_avatar_url( (string) $key ) ),
                ];
            }
        }

        $info->contributors     = $wp_contributors;

        $info->homepage         = $this->url( $remote->homepage ?? null );
        $info->download_link    = $member['frozen'] ? '' : $this->package_url( $remote, $member['slug'] );
        // Fallbacks only apply when the manifest omits these fields; keep them
        // in sync with the plugin header (Requires at least / Tested up to).
        $info->requires         = $this->text( $remote->requires ?? null, '6.9' );
        $info->tested           = $this->text( $remote->tested ?? null, '7.2' );
        $info->requires_php     = $this->text( $remote->requires_php ?? null, '8.3' );
        $info->license          = $this->text( $remote->license ?? null, 'GPL-2.0-or-later' );
        $info->license_uri      = $this->url( $remote->license_uri ?? null, 'https://www.gnu.org/licenses/gpl-2.0.html' );

        $tags = $remote->tags ?? [];
        if ( ! is_array( value: $tags ) ) {
            $tags = [ $tags ];
        }
        $info->tags             = array_values( array_map( callback: 'sanitize_text_field', array: array_map( callback: 'trim', array: array_map( callback: 'strval', array: array_filter( array: $tags, callback: 'is_scalar' ) ) ) ) );

        $info->network          = (bool) ( $remote->network ?? false );
        // Resolve once: applying `?? []` only to the is_array() test and then
        // passing the raw property to array_map() fatals the modal for a
        // manifest without the field.
        $requires_plugins       = $remote->requires_plugins ?? [];
        $info->requires_plugins = is_array( value: $requires_plugins )
            ? array_values( array_map( callback: 'sanitize_text_field', array: array_map( callback: 'strval', array: array_filter( array: $requires_plugins, callback: 'is_scalar' ) ) ) )
            : [];
        $info->text_domain      = $this->text( $remote->text_domain ?? null );
        $info->domain_path      = $this->text( $remote->domain_path ?? null );
        $info->last_updated     = $this->text( $remote->last_updated ?? null );
        $info->sections         = $sections;

        // Sanitize banner URLs
        $banners = $remote->banners ?? [];
        $info->banners = [];
        foreach ( ( is_object( value: $banners ) || is_array( value: $banners ) ) ? (array) $banners : [] as $key => $url ) {
            if ( is_string( value: $url ) && wp_http_validate_url( $url ) ) {
                $info->banners[ sanitize_key( (string) $key ) ] = esc_url_raw( $url );
            }
        }

        $info->icons = $this->icons( $remote, $member['slug'] );

        return $info;
    }

    /**
     * Inject update information for every family member.
     *
     * Runs on every read of the update_plugins site transient. Entries are built
     * fresh on each read (so the package that strip_packages() removed before
     * storage is back for the upgrader) and never carry `autoupdate` (core would
     * treat it as a forced auto-update) or `translations` (installed unverified).
     *
     * @param mixed $transient WordPress transient data.
     * @return mixed
     */
    public function check_update( mixed $transient ): mixed {
        if ( ! $this->is_leader() ) {
            return $transient;
        }

        // Defensive initialisation (WordPress may pass false on first run). Only
        // response and no_update: writing `checked` or `last_checked` would make
        // core believe it had already asked wordpress.org and skip its own check.
        // The result is a new stdClass with the same public fields (core's own
        // type for this transient); the object passed in is left untouched.
        $fields    = is_object( value: $transient ) ? get_object_vars( $transient ) : [];
        $response  = is_array( value: $fields['response'] ?? null ) ? $fields['response'] : [];
        $no_update = is_array( value: $fields['no_update'] ?? null ) ? $fields['no_update'] : [];

        foreach ( $this->members() as $file => $member ) {
            $remote = $this->get_remote_manifest( $member['slug'], $member['manifest'], 'read' );

            if ( ! $remote ) {
                // No manifest at hand: keep whatever is there, but drop an update
                // row the installed version has already caught up with (for
                // example after a deploy), so it does not linger uninstallable.
                $stale         = $response[ $file ] ?? null;
                $stale_version = is_object( value: $stale ) ? ( get_object_vars( $stale )['new_version'] ?? null ) : null;
                if ( $member['frozen'] || ( is_string( value: $stale_version )
                    && version_compare( version1: $stale_version, version2: $member['version'], operator: '<=' ) ) ) {
                    unset( $response[ $file ] );
                }
                if ( $member['frozen'] ) {
                    $no_update[ $file ] = $this->entry( $member, $member['version'], '', [], '', '', '' );
                }
                continue;
            }

            $new_version = $this->text( $remote->version ?? null );
            if ( '' === $new_version ) {
                continue;
            }

            $tested       = $this->text( $remote->tested ?? null );
            $requires     = $this->text( $remote->requires ?? null );
            $requires_php = $this->text( $remote->requires_php ?? null );
            $icons        = $this->icons( $remote, $member['slug'] );

            if ( version_compare( version1: $member['version'], version2: $new_version, operator: '<' ) ) {
                // A frozen member (version-control checkout, renamed folder) is
                // told about the release but gets no package: core then shows
                // "Automatic update is unavailable for this plugin", and the
                // working tree or the renamed folder stays untouched.
                $package = $member['frozen'] ? '' : $this->package_url( $remote, $member['slug'] );
                if ( '' === $package && ! $member['frozen'] ) {
                    $this->log( sprintf( 'Invalid download URL in manifest for %s (https release asset required)', $member['slug'] ) );
                    continue; // Never offer an update the checksum gate would not recognise.
                }
                unset( $no_update[ $file ] );
                $response[ $file ] = $this->entry( $member, $new_version, $package, $icons, $tested, $requires, $requires_php );
            } else {
                unset( $response[ $file ] );
                $no_update[ $file ] = $this->entry( $member, $new_version, '', $icons, $tested, $requires, $requires_php );
            }
        }

        $fields['response']  = $response;
        $fields['no_update'] = $no_update;

        return (object) $fields;
    }

    /**
     * Build one update entry.
     *
     * @param array{slug: string, folder: string, file: string, version: string, manifest: string, frozen: bool} $member Member.
     * @param string                $new_version  Manifest version.
     * @param string                $package      Validated package URL or ''.
     * @param array<string, string> $icons        Icons.
     * @param string                $tested       Tested up to.
     * @param string                $requires     Requires at least.
     * @param string                $requires_php Requires PHP.
     * @return object
     */
    private function entry( array $member, string $new_version, string $package, array $icons, string $tested, string $requires, string $requires_php ): object {
        return (object) [
            'slug'         => $member['folder'],
            'plugin'       => $member['file'],
            'new_version'  => $new_version,
            'url'          => sprintf( 'https://github.com/creationell-dev/%s', $member['slug'] ),
            'package'      => $package,
            'tested'       => $tested,
            'requires'     => $requires,
            'requires_php' => $requires_php,
            'icons'        => $icons,
        ];
    }

    /**
     * Remove Creationell package URLs before the update transient is stored.
     *
     * The leader re-injects them on every read. A request in which no 2.0+ copy
     * is loaded (every Creationell plugin deactivated, WP-CLI --skip-plugins, a
     * multisite main site without Creationell code) then finds an empty package,
     * which core refuses ("Automatic update is unavailable"), instead of a URL it
     * would install without any checksum. Best effort: a third party that writes
     * the option directly bypasses this filter.
     *
     * @param mixed $value Transient value about to be stored.
     * @return mixed
     */
    public function strip_packages( mixed $value ): mixed {
        if ( ! $this->is_leader() || ! is_object( value: $value ) ) {
            return $value;
        }

        $response = get_object_vars( $value )['response'] ?? null;
        if ( ! is_array( value: $response ) || [] === $response ) {
            return $value;
        }

        $members = $this->members();
        foreach ( $response as $file => $entry ) {
            if ( ! is_object( value: $entry ) ) {
                continue;
            }
            $fields  = get_object_vars( $entry );
            $package = is_string( value: $fields['package'] ?? null ) ? $fields['package'] : '';
            if ( isset( $members[ $file ] ) || ( '' !== $package && 1 === preg_match( self::PACKAGE_PATTERN, $package ) ) ) {
                $fields['package'] = '';
                $response[ $file ] = (object) $fields;
            }
        }
        // A new object: the caller may keep using the one it passed in.
        $fields             = get_object_vars( $value );
        $fields['response'] = $response;

        return (object) $fields;
    }

    /**
     * Clear cached manifests (and their failure markers) after an update.
     *
     * Single updates pass `plugin`, bulk updates (AJAX, update-core, WP-CLI) pass
     * `plugins`.
     *
     * @param mixed $upgrader WordPress upgrader instance.
     * @param mixed $options  Upgrade options.
     * @return void
     */
    public function clear_cache( mixed $upgrader, mixed $options ): void {
        if ( ! $this->is_leader()
            || ! is_array( value: $options )
            || ( $options['action'] ?? '' ) !== 'update'
            || ( $options['type'] ?? '' ) !== 'plugin' ) {
            return;
        }

        $files = [];
        if ( isset( $options['plugin'] ) && is_string( value: $options['plugin'] ) ) {
            $files[] = $options['plugin'];
        }
        if ( isset( $options['plugins'] ) && is_array( value: $options['plugins'] ) ) {
            $files = array_merge( $files, array_filter( $options['plugins'], 'is_string' ) );
        }

        $members = $this->members();
        foreach ( $files as $file ) {
            if ( isset( $members[ $file ] ) ) {
                $cache_key = $this->cache_key_for( $members[ $file ]['slug'] );
                delete_site_transient( $cache_key );
                // After an update the next check should be free to hit the
                // network again.
                delete_site_transient( $cache_key . '_fail' );
            }
        }

        $this->forget_members();
    }

    /**
     * The slug an install by URL belongs to, '' when it is not ours, null when
     * the URL could not be examined.
     *
     * Two ways to be claimed: the asset file name `<slug>.zip` of a known
     * Creationell slug, on any host (a mirror or a renamed link still has to
     * meet the checksum), or a release asset path of the organisation on
     * github.com, in any spelling GitHub serves it (owner and repository in any
     * case, `www.`, `releases/latest/download/`, a query string). Claiming too
     * much is safe, a ZIP that does not match the manifest is refused; claiming
     * an unknown `<name>.zip` would refuse every foreign install whose name has
     * no Creationell manifest, so file names alone count only for known slugs.
     *
     * @param string $package Package URL.
     * @param string $tag     Set to the release tag the URL names (lower-cased), or ''.
     * @return string|null
     */
    private function claimed_slug( string $package, string &$tag = '' ): ?string {
        $tag   = '';
        $parts = wp_parse_url( $package );
        if ( ! is_array( value: $parts ) ) {
            return '';
        }

        $scheme = strtolower( is_string( value: $parts['scheme'] ?? null ) ? $parts['scheme'] : '' );
        if ( ! in_array( needle: $scheme, haystack: [ 'http', 'https' ], strict: true ) ) {
            return '';
        }

        $host = rtrim( strtolower( is_string( value: $parts['host'] ?? null ) ? $parts['host'] : '' ), '.' );
        $path = strtolower( rawurldecode( is_string( value: $parts['path'] ?? null ) ? $parts['path'] : '' ) );

        if ( in_array( needle: $host, haystack: [ 'github.com', 'www.github.com' ], strict: true ) ) {
            $matched = preg_match( self::RELEASE_PATH_PATTERN, $path, $match );
            if ( false === $matched ) {
                return null;
            }
            if ( 1 === $matched ) {
                $tag = $match[2] ?? '';
                return $match[1];
            }
        }

        $matched = preg_match( self::ASSET_PATTERN, basename( path: $path ), $match );
        if ( false === $matched ) {
            return null;
        }
        if ( 1 === $matched && in_array( needle: $match[1], haystack: $this->known_slugs(), strict: true ) ) {
            return $match[1];
        }

        return '';
    }

    /**
     * Verify download checksum before installation.
     *
     * Ownership is decided first: a package belongs to the family when the
     * upgrader names a member plugin (`$hook_extra['plugin']`, set for every
     * update) or when an install by URL is claimed (see claimed_slug()).
     * Anything else passes through untouched. For a family package nothing is
     * trusted without a hash match against the manifest, including a file an
     * earlier filter already returned.
     *
     * @param mixed $reply      Whether to bail without returning the package (default false).
     * @param mixed $package    The package file name or URL.
     * @param mixed $upgrader   The WP_Upgrader instance.
     * @param mixed $hook_extra Extra arguments passed to hooked filters.
     * @return mixed Path to the verified package, $reply when the package is not
     *               ours, WP_Error if verification fails.
     */
    public function verify_download_checksum( mixed $reply, mixed $package, mixed $upgrader = null, mixed $hook_extra = [] ): mixed {
        if ( ! $this->is_leader() ) {
            return $reply;
        }

        $members    = $this->members();
        $slug       = '';
        $manifest   = '';
        $url        = '';
        $tag        = '';
        $is_install = false;
        $plugin     = is_array( value: $hook_extra ) && is_string( value: $hook_extra['plugin'] ?? null ) ? $hook_extra['plugin'] : '';

        if ( '' !== $plugin && isset( $members[ $plugin ] ) && $members[ $plugin ]['frozen'] ) {
            // Never update a version-control checkout or a renamed folder, even
            // through a stale row someone else wrote. Core's own wording.
            if ( is_wp_error( $reply ) ) {
                return $reply;
            }
            $strings = is_object( value: $upgrader ) ? ( get_object_vars( $upgrader )['strings'] ?? null ) : null;
            $message = is_array( value: $strings ) && is_string( value: $strings['no_package'] ?? null ) ? $strings['no_package'] : 'Update package not available.';
            return new \WP_Error( 'no_package', $message );
        } elseif ( '' !== $plugin && isset( $members[ $plugin ] ) ) {
            // An update of a member: installs what the manifest vouches for.
            $slug     = $members[ $plugin ]['slug'];
            $manifest = $members[ $plugin ]['manifest'];
        } elseif ( '' !== $plugin && $this->runs_old_copy( $plugin ) ) {
            // An older copy inside that plugin serves it against its own cache,
            // at priority 10. Step in only when it declined to supply a package
            // (unknown URL, or a generation without a gate), and then verify the
            // URL that is actually offered.
            if ( false !== $reply || ! is_string( value: $package ) || '' === $package ) {
                return $reply;
            }
            $slug     = basename( path: $plugin, suffix: '.php' );
            $manifest = sprintf( self::MANIFEST_URL_FORMAT, $slug );
            $url      = $package;
        } elseif ( is_string( value: $package ) && '' !== $package && is_a( $upgrader, 'Plugin_Upgrader' ) ) {
            // An install (no plugin name in hook_extra), claimed by URL.
            $claimed = $this->claimed_slug( $package, $tag );
            if ( null === $claimed ) {
                return $this->checksum_error( '(pattern error)' );
            }
            if ( '' === $claimed ) {
                return $reply;
            }
            $slug = $claimed;
            $file = $slug . '/' . $slug . '.php';
            if ( false !== $reply && $this->runs_old_copy( $file ) ) {
                // The plugin's older copy supplied (and verified) the file.
                return $reply;
            }
            $manifest   = isset( $members[ $file ] ) ? $members[ $file ]['manifest'] : sprintf( self::MANIFEST_URL_FORMAT, $slug );
            $url        = $package;
            $is_install = true;
        } else {
            return $reply;
        }

        if ( is_wp_error( $reply ) ) {
            return $reply; // An earlier filter already refused this package.
        }

        // ---- From here on this download is ours, and it is gated. ----------

        // A claimed URL that is not https is refused before anything is fetched:
        // the bytes behind it are unpacked into wp-content/plugins and run as
        // PHP, and a downgrade to http is not something a link gets to choose.
        if ( '' !== $url && ! $this->is_https_url( $url ) ) {
            return $this->insecure_package_error( $url );
        }

        // Fail closed. A manifest without a checksum is an error, not a legacy
        // case: anyone able to tamper with the manifest could otherwise disable
        // the integrity check by dropping a single field.
        //
        // An install by URL is a rare, deliberate act, and its URL may name a
        // release published after the cache was filled (the cache lives up to
        // 30 h): it is checked against a fresh manifest, and against the cached
        // one only when no fresh one can be had.
        $fresh  = $is_install ? $this->get_remote_manifest( $slug, $manifest, 'action', true ) : null;
        $remote = $fresh ?? ( $is_install ? $this->cached_manifest( $slug ) : $this->get_remote_manifest( $slug, $manifest ) );
        if ( ! $remote ) {
            return $this->manifest_unavailable_error();
        }

        // The manifest carries the checksum of exactly one release. A tagged
        // release URL naming another version (a rollback, or a tag the cached
        // manifest does not know yet) cannot be verified: refused with its own
        // message instead of a checksum mismatch that reads like tampering.
        if ( '' !== $tag && 1 === preg_match( self::VERSION_TAG_PATTERN, $tag, $tag_match ) ) {
            $current = $this->text( $remote->version ?? null );
            if ( '' !== $current && strtolower( $current ) !== $tag_match[1] ) {
                return null === $fresh ? $this->manifest_unavailable_error() : $this->release_not_current_error( $current );
            }
        }

        $expected_hash = strtolower( trim( $this->manifest_string( $remote->checksum_sha256 ?? null ) ) );
        if ( 1 !== preg_match( '/^[0-9a-f]{64}$/', $expected_hash ) ) {
            $error_msg = __( 'Security verification failed: the update manifest carries no usable SHA-256 checksum for this package.', 'creationell-captcha' );
            $this->log( $error_msg );

            return new \WP_Error( 'checksum_missing', $error_msg );
        }

        if ( false !== $reply ) {
            // Someone already supplied the package: an older copy's verified temp
            // file, or a third party's cache. Either way, hash what will be
            // installed. Not ours to delete on a mismatch.
            if ( ! is_string( value: $reply ) || ! is_file( $reply ) || ! is_readable( $reply ) ) {
                return $this->checksum_error( '(invalid package)', $expected_hash );
            }
            $calculated_hash = hash_file( 'sha256', $reply );
            if ( ! is_string( value: $calculated_hash ) || ! hash_equals( $expected_hash, $calculated_hash ) ) {
                return $this->checksum_error( is_string( value: $calculated_hash ) ? $calculated_hash : '(hash failed)', $expected_hash );
            }
            return $reply;
        }

        // An update installs what the manifest vouches for, whatever URL the
        // stored transient holds (it is empty after strip_packages()). An install
        // by URL downloads that URL and must match the same checksum.
        if ( '' === $url ) {
            $url = $this->package_url( $remote, $slug );
            if ( '' === $url ) {
                $offered = $this->manifest_string( $remote->download_url ?? null );
                if ( '' !== $offered && ! $this->is_https_url( $offered ) ) {
                    return $this->insecure_package_error( $offered );
                }
                return $this->manifest_unavailable_error();
            }
        }

        // Download package temporarily
        $temp_file = download_url( $url );
        if ( is_wp_error( $temp_file ) ) {
            return new \WP_Error(
                'download_failed',
                sprintf(
                    /* translators: %s: Error message from the failed download */
                    __( 'Download failed: %s', 'creationell-captcha' ),
                    $temp_file->get_error_message()
                )
            );
        }

        // Calculate SHA256 hash
        $calculated_hash = hash_file( 'sha256', $temp_file );

        // Verify checksum (timing-safe).
        if ( ! is_string( value: $calculated_hash ) || ! hash_equals( $expected_hash, $calculated_hash ) ) {
            wp_delete_file( $temp_file );
            return $this->checksum_error( is_string( value: $calculated_hash ) ? $calculated_hash : '(hash failed)', $expected_hash );
        }

        $this->log( sprintf( 'Checksum verification successful for %s', $slug ) );

        // Hand the *verified* file to WP_Upgrader instead of returning $reply.
        //
        // Returning false here would let WP_Upgrader::download_package() fetch
        // the package a second time and install those bytes: the ones just
        // hashed would be discarded, so the check verified something other than
        // what gets installed (TOCTOU), at the cost of a duplicate download.
        // Any non-false return value is used as the package, and because the
        // returned path differs from $package, WP_Upgrader::run() sets
        // $delete_package = true and removes this temp file after unpacking.
        return $temp_file;
    }

    /**
     * Whether a Creationell plugin's own pre-2.0 updater copy runs in this request:
     * the plugin is loaded, not registered, and an updater file from its folder
     * is loaded.
     *
     * @param string $file Plugin file.
     * @return bool
     */
    private function runs_old_copy( string $file ): bool {
        return isset( $this->discovered()[ $file ] )
            && $this->is_plugin_loaded( $file )
            && ! $this->is_registered_file( $file )
            && $this->old_updater_loaded( $file );
    }

    /**
     * Whether a plugin file belongs to a registered (2.0+) copy.
     *
     * @param string $file Plugin file.
     * @return bool
     */
    private function is_registered_file( string $file ): bool {
        foreach ( $this->registry() as $entry ) {
            if ( $entry['file'] === $file ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Refusal of a package that is not served over https.
     *
     * @param string $url The refused URL (logged, not shown).
     * @return \WP_Error
     */
    private function insecure_package_error( string $url ): \WP_Error {
        $error_msg = __( 'Security verification failed: the update package must be downloaded over HTTPS.', 'creationell-captcha' );
        $this->log( $error_msg . ' URL: ' . $url );

        return new \WP_Error( 'insecure_package_url', $error_msg );
    }

    /**
     * Refusal of an install by URL whose release tag is not the manifest's.
     *
     * @param string $current Version the manifest names.
     * @return \WP_Error
     */
    private function release_not_current_error( string $current ): \WP_Error {
        $error_msg = sprintf(
            /* translators: %s: version number of the current release, e.g. 1.3.0 */
            __( 'Installation by URL refused: only the current release (version %s) can be installed by URL, because the update manifest carries the checksum of that release only.', 'creationell-captcha' ),
            $current
        );
        $this->log( $error_msg );

        return new \WP_Error( 'release_not_current', $error_msg );
    }

    /**
     * Refusal when no manifest is at hand to verify against.
     *
     * Own error code: "manifest unreachable" and "manifest without checksum" are
     * different problems for whoever reads the message, and the first one is
     * usually temporary (host down, or another request holds the fetch lock).
     *
     * @return \WP_Error
     */
    private function manifest_unavailable_error(): \WP_Error {
        $error_msg = __( 'Security verification failed: the update manifest could not be loaded, so the package cannot be verified. Please try again later.', 'creationell-captcha' );
        $this->log( $error_msg );

        return new \WP_Error( 'manifest_unavailable', $error_msg );
    }

    /**
     * Checksum mismatch error.
     *
     * @param string $calculated Calculated hash or a placeholder.
     * @param string $expected   Expected hash.
     * @return \WP_Error
     */
    private function checksum_error( string $calculated, string $expected = '' ): \WP_Error {
        $error_msg = sprintf(
            /* translators: 1: expected SHA-256 hash, 2: calculated SHA-256 hash */
            __( 'Security verification failed: Plugin checksum mismatch. Expected: %1$s, Got: %2$s', 'creationell-captcha' ),
            $expected,
            $calculated
        );

        $this->log( $error_msg );

        return new \WP_Error( 'checksum_mismatch', $error_msg );
    }

    /**
     * Write a log line in WP_DEBUG mode.
     *
     * @param string $message Message.
     * @return void
     */
    private function log( string $message ): void {
        if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            error_log( 'Creationell Plugin Updater: ' . $message );
        }
    }
}
