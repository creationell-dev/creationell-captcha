<?php
/**
 * WordPress Abilities API: die Ability `creationell-captcha/diagnose`.
 *
 * Eine rein lesende Ability: die Checkliste von `wp creacaptcha doctor`
 * (Creationell\Captcha\Diagnostics::collect()), in geschwärzter Form — keine
 * absoluten Pfade, keine Listeneinträge, keine IP-Adressen, kein frei gesetzter
 * Optionswert. Sie ist über die REST-API und für MCP-Clients sichtbar
 * (`meta.mcp.public`), ausführen darf sie nur, wer die Capability aus
 * creationell_captcha_ability_capability_name() hat (Standard `manage_options`).
 *
 * Label und Beschreibungen sind englisch, wie bei den Abilities der übrigen
 * Plugins der Agentur: sie werden von MCP-Clients und Agenten gelesen. Die
 * Meldungen der einzelnen Prüfungen bleiben die deutschen Texte von `doctor`,
 * damit CLI und Ability nicht auseinanderlaufen; für Maschinen trägt jede Zeile
 * eine stabile englische `id`.
 *
 * Der Kill-Switch CREATIONELL_CAPTCHA_DISABLE unterdrückt die Registrierung
 * NICHT: die Diagnose ist der Weg, zu sehen, dass er gesetzt ist. Abschalten
 * lässt sich die Ability über den Filter `creationell_captcha_register_abilities`.
 *
 * @package Creationell\Captcha
 * @since   1.3.0
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Name der Ability.
 *
 * @since 1.3.0
 */
const CREATIONELL_CAPTCHA_ABILITY_DIAGNOSE = 'creationell-captcha/diagnose';

/**
 * Ability-Kategorie. Kategorien sind global und die Registrierung ist
 * FIRST-WINS, deshalb läuft sie über wp_has_ability_category().
 *
 * @since 1.3.0
 */
const CREATIONELL_CAPTCHA_ABILITY_CATEGORY = 'creationell-captcha';

/**
 * Ob die Ability registriert werden soll.
 *
 * Nur ab WordPress 6.9 (die Abilities-API fehlt davor) und nur, solange der
 * Filter `creationell_captcha_register_abilities` nicht `false` liefert. Der
 * Filter wird beim Registrieren gelesen (`wp_abilities_api_init`, frühestens
 * während `init`), ein Callback aus einem Plugin, einem MU-Plugin oder der
 * functions.php des Themes greift also.
 *
 * @since 1.3.0
 *
 * @return bool True, wenn registriert werden soll.
 */
function creationell_captcha_abilities_enabled(): bool {
    if ( ! function_exists( 'wp_register_ability' ) || ! function_exists( 'wp_register_ability_category' ) ) {
        return false;
    }

    /**
     * Filters whether CreaCaptcha registers its ability
     * `creationell-captcha/diagnose` (and its category).
     *
     * Return false to keep the ability out of the REST API and away from MCP
     * clients entirely. Only a boolean false switches it off.
     *
     * @since 1.3.0
     *
     * @param bool $register Whether to register the ability. Default true.
     */
    return false !== apply_filters( 'creationell_captcha_register_abilities', true );
}

/**
 * Capability, die das Ausführen einer Ability verlangt — nach dem Filter.
 *
 * Die eine Stelle, an der der Capability-Filter gelesen wird: der
 * Permission-Callback fragt sie bei jedem Aufruf ab, und ab WordPress 7.2 wird
 * dieselbe Capability als `required_capabilities` der Ability deklariert
 * (creationell_captcha_ability_required_capabilities()).
 *
 * Ein leerer oder nur aus Leerzeichen bestehender Filterwert wird zu
 * `do_not_allow`. `current_user_can( '' )` allein sperrt nicht alle: Auf
 * Multisite hat ein Super-Admin in WP_User::has_cap() jede Capability, die
 * map_meta_cap() nicht auf `do_not_allow` abbildet — auch die leere.
 * `do_not_allow` verweigert der Kern auch ihm, und als nicht leerer String ist
 * es ab 7.2 ein gültiger Eintrag für `required_capabilities`.
 *
 * @since 1.3.0
 *
 * @param string $ability Name der Ability.
 * @return string Capability, nie leer.
 */
function creationell_captcha_ability_capability_name( string $ability ): string {

    /**
     * Filters the capability required to run a CreaCaptcha ability.
     *
     * The answer describes how the site is protected (configuration an
     * administrator owns), hence the default. A value that is not a string
     * falls back to the default; an empty or whitespace-only string lets
     * nobody run the ability, multisite super admins included (it becomes
     * `do_not_allow`).
     *
     * @since 1.3.0
     *
     * @param string $capability Capability, default `manage_options`.
     * @param string $ability    Ability name.
     */
    $capability = apply_filters( 'creationell_captcha_ability_capability', 'manage_options', $ability );

    if ( ! is_string( $capability ) ) {
        return 'manage_options';
    }

    return '' === trim( $capability ) ? 'do_not_allow' : $capability;
}

/**
 * Ob der aktuelle Benutzer eine Ability ausführen darf.
 *
 * @since 1.3.0
 *
 * @param string $ability Name der Ability.
 * @return bool True, wenn der Benutzer die Capability hat.
 */
function creationell_captcha_ability_user_can( string $ability ): bool {
    return current_user_can( creationell_captcha_ability_capability_name( $ability ) );
}

/**
 * Capabilities, die die Ability als `required_capabilities` deklariert
 * (WordPress 7.2).
 *
 * Ab 7.2 prüft der Kern jede davon mit current_user_can() VOR dem
 * Permission-Callback, und seine REST-Liste nennt sie, sodass ein Client nur die
 * Abilities abfragen kann, die der aktuelle Benutzer ausführen darf
 * (`has_required_capabilities`). Der Wert ist die Capability, die der
 * Permission-Callback prüft, einmal beim Registrieren gelesen; der
 * Permission-Callback bleibt, beide müssen bestehen.
 *
 * Leer vor 7.2: WP_Ability kennt die Eigenschaft dort nicht und meldet sie über
 * _doing_it_wrong(). Ab 7.2 nie leer und nie mit leerem Eintrag — der Kern
 * verwürfe eine solche Liste und mit ihr die ganze Registrierung;
 * creationell_captcha_ability_capability_name() liefert für einen leeren
 * Filterwert `do_not_allow`.
 *
 * @since 1.3.0
 *
 * @param string $ability Name der Ability.
 * @return list<string> Capabilities, oder eine leere Liste.
 */
function creationell_captcha_ability_required_capabilities( string $ability ): array {
    if ( ! class_exists( 'WP_Ability', false ) || ! method_exists( 'WP_Ability', 'get_required_capabilities' ) ) {
        return [];
    }

    return [ creationell_captcha_ability_capability_name( $ability ) ];
}

/**
 * Permission-Callback von `creationell-captcha/diagnose`.
 *
 * @since 1.3.0
 *
 * @param mixed $input Validierte Eingabe, ungenutzt.
 * @return bool True, wenn der aktuelle Benutzer die Ability ausführen darf.
 */
function creationell_captcha_ability_permission( mixed $input = null ): bool {
    return creationell_captcha_ability_user_can( CREATIONELL_CAPTCHA_ABILITY_DIAGNOSE );
}

/**
 * Formt die Zeilen von Diagnostics::collect() in die Antwort der Ability.
 *
 * Reicht nur die vier bekannten Felder je Zeile weiter und nur die drei
 * bekannten Status; eine Zeile mit anderem Status kann collect() nicht liefern,
 * würde hier aber als `error` gezählt statt die Ausgabeprüfung des Kerns zu
 * verletzen (ein Verstoß gegen `output_schema` lässt den Kern den ganzen Aufruf
 * verwerfen).
 *
 * @since 1.3.0
 *
 * @param array<int, array<string, string>> $rows Zeilen aus Diagnostics::collect().
 * @return array{healthy: bool, counts: array{ok: int, warn: int, error: int}, checks: list<array{id: string, label: string, status: string, message: string}>, plugin_version: string}
 */
function creationell_captcha_ability_diagnose_result( array $rows ): array {
    $counts = [
        'ok'    => 0,
        'warn'  => 0,
        'error' => 0,
    ];
    $checks = [];

    foreach ( $rows as $row ) {
        $status = (string) ( $row['status'] ?? '' );
        if ( ! isset( $counts[ $status ] ) ) {
            $status = 'error';
        }
        ++$counts[ $status ];

        $checks[] = [
            'id'      => (string) ( $row['id'] ?? '' ),
            'label'   => (string) ( $row['check'] ?? '' ),
            'status'  => $status,
            'message' => (string) ( $row['meldung'] ?? '' ),
        ];
    }

    return [
        'healthy'        => 0 === $counts['error'],
        'counts'         => $counts,
        'checks'         => $checks,
        'plugin_version' => defined( 'CREATIONELL_CAPTCHA_VERSION' ) ? (string) CREATIONELL_CAPTCHA_VERSION : '',
    ];
}

/**
 * Execute-Callback von `creationell-captcha/diagnose`.
 *
 * Geschwärzt (`redact`), ohne den Filter `creationell_captcha_doctor_checks`
 * und ohne die Adresse des Aufrufers. Ein Throwable wird zu einem WP_Error mit
 * Status 500: auf dem 6.9-Boden fängt der Kern es nicht ab (der Wrapper kam erst
 * mit 7.0), es wäre dort ein Fatal.
 *
 * @since 1.3.0
 *
 * @param mixed $input Eingabe der Ability (ein leeres Objekt), ungenutzt.
 * @return array<string, mixed>|WP_Error Diagnose oder Fehler.
 */
function creationell_captcha_ability_diagnose( mixed $input = null ): array|WP_Error {
    try {
        return creationell_captcha_ability_diagnose_result(
            \Creationell\Captcha\Diagnostics::collect(
                [
                    'redact'           => true,
                    'live_remote_addr' => '',
                ]
            )
        );
    } catch ( \Throwable $e ) {
        creationell_captcha_log( 'Ability diagnose failed: ' . get_class( $e ) . ': ' . $e->getMessage() );

        return new WP_Error(
            'creationell_captcha_diagnose_failed',
            __( 'The CreaCaptcha diagnosis could not be completed on this site. This is a condition on the site, not a problem with the request, so repeating the call unchanged will not help. Run `wp creacaptcha doctor` on the server for details.', 'creationell-captcha' ),
            [ 'status' => 500 ]
        );
    }
}

/**
 * Die Registrierungsargumente jeder Ability.
 *
 * Liest keinen WordPress-Zustand und berührt keine Registry, damit die Tests
 * die Form ohne WordPress prüfen können.
 *
 * @since 1.3.0
 *
 * @return array<string, array<string, mixed>> Name der Ability => Argumente.
 */
function creationell_captcha_get_ability_definitions(): array {
    $statuses = [ 'ok', 'warn', 'error' ];

    return [
        CREATIONELL_CAPTCHA_ABILITY_DIAGNOSE => [
            'label'               => __( 'Diagnose CreaCaptcha', 'creationell-captcha' ),
            'description'         => __( 'Runs the CreaCaptcha self-check on this site (the same checks as `wp creacaptcha doctor`) and returns one row per check with a stable id, a status (ok, warn, error) and a message. It covers the bundled library, HMAC secrets, the event-log table, cron schedules, the kill switch, conflicting captcha plugins, PHP extensions, stored settings that deviate from the field specification, form coverage, exclusion patterns, legacy configuration, proxy settings and the under-attack mode. The answer is redacted: no file system paths, no list entries (only list names and counts), no IP addresses and no secrets. Messages are in German. Read-only; it changes nothing. healthy is false when at least one check reports error.', 'creationell-captcha' ),
            'category'            => CREATIONELL_CAPTCHA_ABILITY_CATEGORY,
            'input_schema'        => [
                'type'                 => 'object',
                // Top level, deliberately: normalize_input() substitutes this value
                // when the input is exactly null (a REST GET without `input`) and
                // nothing else does. An object rather than [], because the MCP
                // adapter publishes the schema verbatim.
                'default'              => (object) [],
                // NO `properties` key, and additionalProperties false. An empty
                // stdClass there is an anonymous fatal (core does an array offset
                // on it) and an empty array is invalid JSON Schema.
                'additionalProperties' => false,
            ],
            'output_schema'       => [
                'type'                 => 'object',
                'required'             => [ 'healthy', 'counts', 'checks', 'plugin_version' ],
                'additionalProperties' => false,
                'properties'           => [
                    'healthy'        => [
                        'type'        => 'boolean',
                        'description' => __( 'False when at least one check reports error, otherwise true. Warnings do not make the site unhealthy.', 'creationell-captcha' ),
                    ],
                    'counts'         => [
                        'type'                 => 'object',
                        'description'          => __( 'Number of checks per status.', 'creationell-captcha' ),
                        'required'             => $statuses,
                        'additionalProperties' => false,
                        'properties'           => [
                            'ok'    => [ 'type' => 'integer', 'minimum' => 0 ],
                            'warn'  => [ 'type' => 'integer', 'minimum' => 0 ],
                            'error' => [ 'type' => 'integer', 'minimum' => 0 ],
                        ],
                    ],
                    'checks'         => [
                        'type'        => 'array',
                        'description' => __( 'One entry per check, in a fixed order.', 'creationell-captcha' ),
                        'items'       => [
                            'type'                 => 'object',
                            'required'             => [ 'id', 'label', 'status', 'message' ],
                            'additionalProperties' => false,
                            'properties'           => [
                                'id'      => [
                                    'type'        => 'string',
                                    'description' => __( 'Stable identifier of the check, for example hmac_secrets or legacy_configuration.', 'creationell-captcha' ),
                                ],
                                'label'   => [
                                    'type'        => 'string',
                                    'description' => __( 'Name of the check, in German.', 'creationell-captcha' ),
                                ],
                                'status'  => [
                                    'type' => 'string',
                                    'enum' => $statuses,
                                ],
                                'message' => [
                                    'type'        => 'string',
                                    'description' => __( 'What the check found, in German. ok means the check found nothing, not that the configuration is right.', 'creationell-captcha' ),
                                ],
                            ],
                        ],
                    ],
                    'plugin_version' => [
                        'type'        => 'string',
                        'description' => __( 'The running CreaCaptcha version.', 'creationell-captcha' ),
                    ],
                ],
            ],
            'execute_callback'    => 'creationell_captcha_ability_diagnose',
            'permission_callback' => 'creationell_captcha_ability_permission',
            'meta'                => [
                'show_in_rest' => true,
                'public'       => true,
                'mcp'          => [ 'public' => true ],
                // All three explicit: they default to null, and the REST run
                // controller derives the HTTP method from them — readonly makes
                // the run route GET.
                'annotations'  => [
                    'readonly'    => true,
                    'destructive' => false,
                    'idempotent'  => true,
                ],
            ],
        ],
    ];
}

/**
 * Registriert die Kategorie, sofern kein anderes Plugin es schon getan hat.
 *
 * @since 1.3.0
 */
function creationell_captcha_register_ability_category(): void {
    if ( ! creationell_captcha_abilities_enabled() ) {
        return;
    }

    if ( function_exists( 'wp_has_ability_category' ) && wp_has_ability_category( CREATIONELL_CAPTCHA_ABILITY_CATEGORY ) ) {
        return;
    }

    $category = wp_register_ability_category(
        CREATIONELL_CAPTCHA_ABILITY_CATEGORY,
        [
            'label'       => __( 'CreaCaptcha', 'creationell-captcha' ),
            'description' => __( 'Read-only diagnostics of the CreaCaptcha plugin on this site.', 'creationell-captcha' ),
        ]
    );

    if ( null === $category ) {
        creationell_captcha_log( 'Ability category ' . CREATIONELL_CAPTCHA_ABILITY_CATEGORY . ' could not be registered.' );
    }
}

/**
 * Registriert die Abilities.
 *
 * wp_register_ability() liefert bei jedem Fehler null und meldet ihn nur über
 * _doing_it_wrong(), auf einer Produktivseite also lautlos. Der Rückgabewert wird
 * deshalb geprüft und ein Fehlschlag über das Debug-Log des Plugins gemeldet
 * (nur bei WP_DEBUG).
 *
 * @since 1.3.0
 */
function creationell_captcha_register_abilities(): void {
    if ( ! creationell_captcha_abilities_enabled() ) {
        return;
    }

    foreach ( creationell_captcha_get_ability_definitions() as $name => $args ) {
        $required = creationell_captcha_ability_required_capabilities( $name );
        if ( [] !== $required ) {
            $args['required_capabilities'] = $required;
        }

        if ( null === wp_register_ability( $name, $args ) ) {
            creationell_captcha_log( 'Ability ' . $name . ' could not be registered (wp_register_ability() returned null).' );
        }
    }
}

add_action( 'wp_abilities_api_categories_init', 'creationell_captcha_register_ability_category' );
add_action( 'wp_abilities_api_init', 'creationell_captcha_register_abilities' );
