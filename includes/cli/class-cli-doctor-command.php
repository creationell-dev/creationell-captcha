<?php
/**
 * WP-CLI: runs a diagnostic checklist over the CreaCaptcha installation.
 *
 * @package Creationell\Captcha
 */

declare(strict_types=1);

namespace Creationell\Captcha\CLI;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use Creationell\Captcha\Diagnostics;
use WP_CLI;

/**
 * `wp creacaptcha doctor`
 *
 * Die Prüfungen selbst liegen seit 1.3.0 in `Creationell\Captcha\Diagnostics`
 * (includes/class-diagnostics.php), damit die Ability
 * `creationell-captcha/diagnose` dieselbe Implementierung liest. Dieser Befehl
 * ist nur noch die WP-CLI-Hülle: sammeln, Drittanbieter-Filter, ausgeben,
 * Exit-Code.
 */
class Doctor_Command {

    /**
     * Runs the diagnostic checklist and prints a status table.
     *
     * Exit code 1 if at least one check is `error`, 0 otherwise.
     *
     * `doctor` only reads. It checks that files, options, the event-log
     * table, cron events and PHP extensions exist and are reachable, checks
     * some consistency between switches, and compares the stored settings
     * with what the settings sanitizer would store, so a value written
     * around the plugin (for example `algorithm=bogus` via
     * `wp option patch`) is reported. It does not judge whether a valid value
     * makes sense (for example a syntactically valid but unreachable
     * Cloudflare IP target). "ok" therefore means "this check found nothing",
     * not "the installation is configured correctly".
     *
     * The output is not redacted: messages name paths, list entries and IP
     * addresses where the diagnosis needs them. Anyone who can run `wp` on
     * the server can read these values anyway. The ability
     * `creationell-captcha/diagnose` returns the same checks redacted.
     *
     * Third-party modules can extend the list via the
     * `creationell_captcha_doctor_checks` filter. Filter receives the array
     * of checks (each `[id => string, check => string, status =>
     * 'ok'|'warn'|'error', meldung => string]`; `id` since 1.3.0) and must
     * return the same shape. The filter applies to this command only, not to
     * the ability.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : Output format (table, json, yaml, csv). WP-CLI 3 cuts table and csv
     *   cells longer than 2048 bytes; json and yaml show complete messages.
     *
     * ## EXAMPLES
     *
     *     wp creacaptcha doctor
     *
     * @when after_wp_load
     *
     * @param array<int, string>    $args       Positional arguments.
     * @param array<string, string> $assoc_args Associative arguments.
     */
    public function __invoke( array $args, array $assoc_args ): void {
        // Grenze des Werkzeugs (CLI-10): `doctor` liest ausschließlich. Den
        // Abgleich des gespeicherten Wertesatzes gegen den Sanitizer (rein
        // lesend) macht seit der Nachlese des Audits Check 9; die Grenze
        // steht in der Hilfe oben.
        $format = $assoc_args['format'] ?? 'table';

        $checks = Diagnostics::collect(
            [
                'redact'           => false,
                'live_remote_addr' => isset( $_SERVER['REMOTE_ADDR'] ) ? (string) $_SERVER['REMOTE_ADDR'] : '',
            ]
        );

        /**
         * Filters the doctor-checklist. Third-party modules can append their
         * own checks. Each entry must follow the shape
         * `['check' => string, 'status' => 'ok'|'warn'|'error', 'meldung' => string]`
         * (the plugin's own rows also carry a stable `id` since 1.3.0).
         * Applied by `wp creacaptcha doctor` only — the ability
         * `creationell-captcha/diagnose` never returns rows from this filter.
         *
         * @param array<int, array<string, string>> $checks Checklist rows.
         */
        $checks = (array) apply_filters( 'creationell_captcha_doctor_checks', $checks );

        $has_error = false;
        foreach ( $checks as $row ) {
            if ( 'error' === ( $row['status'] ?? '' ) ) {
                $has_error = true;
                break;
            }
        }

        \WP_CLI\Utils\format_items( $format, $checks, [ 'check', 'status', 'meldung' ] );

        if ( $has_error ) {
            WP_CLI::halt( 1 );
        }
    }
}
