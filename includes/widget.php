<?php
/**
 * Widget rendering, asset loading and request verification.
 *
 * @package Creationell\Captcha
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Registers the widget script and — for Argon2id — its worker registration.
 *
 * Runs on `init` and on demand from creationell_captcha_enqueue_widget_assets();
 * whichever comes second does nothing.
 */
function creationell_captcha_register_assets(): void {
    if ( creationell_captcha_is_disabled() ) {
        return;
    }

    // wp_add_inline_script() below appends on every call: a second run would
    // print both inline scripts twice.
    if ( wp_script_is( 'creationell-captcha-altcha', 'registered' ) ) {
        return;
    }

    wp_register_script(
        'creationell-captcha-altcha',
        CREATIONELL_CAPTCHA_PLUGIN_URL . 'assets/js/altcha.min.js',
        [],
        CREATIONELL_CAPTCHA_VERSION,
        true
    );

    // ALTCHA's own base stylesheet — default CSS variables, display-mode
    // positioning (floating/overlay/bar/bottomsheet/invisible) and styling for
    // checkbox/switch/popover/spinner. The dist/main bundle (altcha.min.js)
    // also injects the same rules itself, as <style id="altcha-css"> at the
    // end of <head>, when no element with that id exists yet; the link below
    // has a different id, so the rules are present twice — harmless, both
    // copies come from the same release. The file is still registered: the
    // theme stylesheets and widget.css depend on this handle for their order,
    // it styles the widget before the footer bundle has run, and it still
    // applies where a Content-Security-Policy blocks the injected inline
    // <style>. Update JS and CSS together (DEVELOPMENT.md §3).
    wp_register_style(
        'creationell-captcha-altcha-base',
        CREATIONELL_CAPTCHA_PLUGIN_URL . 'assets/css/altcha.css',
        [],
        CREATIONELL_CAPTCHA_VERSION
    );

    // Plugin overrides — must load AFTER altcha-base so display:block and the
    // block-end spacing take precedence over ALTCHA's defaults. (The accent
    // colour binding is inline, see creationell_captcha_build_widget_markup().)
    wp_register_style(
        'creationell-captcha-widget',
        CREATIONELL_CAPTCHA_PLUGIN_URL . 'assets/css/widget.css',
        [ 'creationell-captcha-altcha-base' ],
        CREATIONELL_CAPTCHA_VERSION
    );

    // Argon2id worker registration plus the memory-budget cap on the solver
    // workers (includes/argon2id-budget.php). 'after' = right behind the
    // widget bundle, before any widget on the page starts solving.
    $inline = creationell_captcha_argon2id_worker_script();
    if ( '' !== $inline ) {
        wp_add_inline_script( 'creationell-captcha-altcha', $inline, 'after' );
    }

    // Error texts for the widget (formatError) — always, independent of the
    // algorithm. Kept apart from the Argon2id script above, which is empty
    // without Argon2id.
    wp_add_inline_script( 'creationell-captcha-altcha', creationell_captcha_widget_error_script(), 'after' );
}
add_action( 'init', 'creationell_captcha_register_assets' );

/**
 * Inline JS that sets the widget's `formatError` via `$altcha.defaults`.
 *
 * Since altcha 3.6.0 the widget shows the raw English message of a failed
 * request (`Error: Server responded with 401 - invalid_code`) instead of its
 * translated `error` string — unless `formatError` is configured: then it
 * shows that function's return value, and falls back to `strings.error`
 * (the locale bundle's text or the admin's strings override) when it returns
 * null. Source: altcha 3.8.0, dist/main/altcha.umd.cjs — `requestJson()`
 * wraps every failure in a `RequestError` carrying the original message,
 * `validateResponse()` builds `Server responded with ${status} -
 * ${json.error}`, `setError()` stores `formatError(err) || null`, and the
 * template renders `errorMessage || strings.error`.
 *
 * The function maps the two errors of the image-code stage
 * (includes/code-challenge.php: 401 `invalid_code`, 410 `token_expired`) to
 * texts of their own and returns null for everything else, so all other
 * failures (rate limit, firewall, network) show the familiar error text again.
 * It depends on the upstream message format — checked when vendoring a new
 * widget (DEVELOPMENT.md §3) and pinned by tests/test-widget-format-error.php.
 *
 * Functions cannot travel in the `configuration` JSON attribute, hence the
 * defaults store; a `formatError` a site sets via `widget.configure()` still
 * wins (user configuration is merged after the defaults). Shared by the form
 * widget (wp_add_inline_script 'after') and the under-attack interstitial
 * (<head>, right after the widget bundle).
 *
 * @return string JS; never empty.
 */
function creationell_captcha_widget_error_script(): string {
    $texts = [
        /* translators: Error shown in the captcha widget when the code typed from the image was wrong. The widget starts a new check with a new image when the visitor clicks it again. */
        'invalid_code'  => __( 'Der eingegebene Code ist nicht korrekt. Bitte starten Sie die Sicherheitsabfrage erneut.', 'creationell-captcha' ),
        /* translators: Error shown in the captcha widget when the check (image code or proof of work) has expired or is no longer valid. */
        'token_expired' => __( 'Die Sicherheitsabfrage ist abgelaufen. Bitte starten Sie sie erneut.', 'creationell-captcha' ),
    ];

    // JSON_HEX_TAG/AMP: the result is printed raw inside <script> — a
    // translation containing `</script>` or `<!--` must not end or alter it.
    // A translation that cannot be encoded (invalid UTF-8) drops both texts;
    // the widget then shows its regular error text.
    $json = wp_json_encode( $texts, JSON_HEX_TAG | JSON_HEX_AMP );
    if ( ! is_string( $json ) ) {
        $json = '{}';
    }

    return sprintf(
        '(function(){var a=window.$altcha;if(!a||!a.defaults||"function"!==typeof a.defaults.set){return;}var t=%s;a.defaults.set("formatError",function(e){var m=e&&"string"===typeof e.message?/^Server responded with \d+ - (invalid_code|token_expired)$/.exec(e.message):null;return m&&t[m[1]]?t[m[1]]:null;});})();',
        $json
    );
}

/**
 * Macht eine gespeicherte CSS-Zeichenkette sicher für die Ausgabe in einem
 * `<style>`-Element.
 *
 * Gemeinsame Ausgabe-Härtung für beide Stellen, an denen Nutzer-CSS in einen
 * `<style>`-Block geschrieben wird: das Widget (`widget_custom_css`) und die
 * Under-Attack-Interstitial-Seite (`underattack_custom_css`).
 *
 * Warum an der AUSGABE und nicht (nur) im Schreibpfad: Der Sanitizer räumt
 * `widget_custom_css`/`underattack_custom_css` zwar per wp_strip_all_tags() auf,
 * aber mindestens drei Schreibwege erreichen ihn nie — `wp option patch`, fremde
 * `update_option()`-Aufrufe außerhalb des Admin-Kontexts und die eigenen
 * CLI-Befehle `reset`/`load-defaults` (W2 der Befunddatei). Was in der Option
 * steht, ist also nicht garantiert sanitisiert; die Ausgabe muss unabhängig
 * davon sicher sein.
 *
 * @param string $css Rohes CSS aus den Einstellungen.
 * @return string CSS, das den umgebenden `<style>`-Block nicht verlassen kann.
 */
function creationell_captcha_safe_inline_css( string $css ): string {
    // NUL-Bytes zuerst entfernen: HTML-Parser ersetzen U+0000 durch U+FFFD,
    // eine eingestreute 0x00 darf die Erkennung unten also nicht aushebeln.
    $css = str_replace( "\0", '', $css );

    // Ein `<style>`-Element ist RAWTEXT: Es endet ausschließlich an „</" gefolgt
    // vom Tag-Namen. Entfernt wird deshalb jedes „<", das unmittelbar ein Tag
    // eröffnen könnte — „</", „<x", „<!" und „<?". Damit ist der Ausbruch
    // unmöglich, unabhängig vom Inhalt der Option, und im Quelltext bleibt auch
    // keine irreführende Tag-Attrappe stehen.
    //
    // Bewusst NICHT entfernt: „>" (CSS-Kindkombinator `.a > .b`) und ein „<",
    // auf das Leerraum, eine Ziffer oder „=" folgt — das ist die Range-Syntax
    // moderner Media-Queries (`@media (width < 600px)`, `(400px <= width)`).
    // Einzige verbleibende Einbuße: ein „<" direkt vor einem Bezeichner ohne
    // Leerzeichen (`(width <calc(1px))`) verliert das Zeichen.
    $css = (string) preg_replace( '#<(?=[!/?a-zA-Z])#', '', $css );

    return $css;
}

/**
 * Enqueues everything the ALTCHA widget needs in the browser: the widget
 * script, the locale bundle matching the site language, and the base, theme
 * and plugin stylesheets. Prints nothing.
 *
 * Called by creationell_captcha_build_widget_markup() and — ahead of any
 * markup — by integrations whose forms arrive later over AJAX (Forminator's
 * "Load form using AJAX"): an enqueue inside that AJAX request never reaches
 * the page, so the assets have to be queued while the page itself renders.
 * Enqueuing twice is harmless; WordPress prints each handle once.
 *
 * @return string|null The widget language code whose bundle was enqueued, or
 *                     null when the site locale has no vendored bundle.
 */
function creationell_captcha_enqueue_widget_assets(): ?string {
    if ( creationell_captcha_is_disabled() ) {
        return null;
    }

    // Plugins that move the login page may serve it early on `init` and exit
    // (JPKCom Hide Login: priority 1), so the registration on `init` 10 never
    // runs there. Without the script nobody could log in.
    creationell_captcha_register_assets();

    wp_enqueue_script( 'creationell-captcha-altcha' );
    wp_enqueue_style( 'creationell-captcha-altcha-base' );

    $settings = creationell_captcha_get_settings();

    // Theme stylesheet — registered lazily so we only pay for the file the
    // user has actually selected. Whitelist guards against an unexpected
    // setting value sneaking in (sanitize_settings already restricts to the
    // valid options, but this keeps the file-system access defensive).
    $theme        = (string) ( $settings['widget_theme'] ?? 'default' );
    $valid_themes = [ 'aqua', 'business', 'caramel', 'cupcake', 'cyberpunk', 'lime', 'wireframe' ];
    if ( in_array( $theme, $valid_themes, true ) ) {
        $theme_handle = 'creationell-captcha-altcha-theme-' . $theme;
        if ( ! wp_style_is( $theme_handle, 'registered' ) ) {
            wp_register_style(
                $theme_handle,
                CREATIONELL_CAPTCHA_PLUGIN_URL . 'assets/css/altcha-themes/' . $theme . '.css',
                [ 'creationell-captcha-altcha-base' ],
                CREATIONELL_CAPTCHA_VERSION
            );
        }
        wp_enqueue_style( $theme_handle );
    }

    // Plugin overrides go last so they win over base and theme.
    wp_enqueue_style( 'creationell-captcha-widget' );

    // Auto-detect widget language from get_locale(). When the WP locale is
    // mapped to a vendored ALTCHA bundle, register that bundle on demand
    // (analogous to the theme stylesheet pattern above) and return the
    // resolved code so the widget builder can set it as the `language` HTML
    // attribute. Locales without a mapping skip both steps — the
    // widget then runs ALTCHA's own detection from <html lang> /
    // navigator.languages and ultimately falls back to its built-in EN.
    //
    // Normalise an empty string to null — a third-party filter on
    // `creationell_captcha_widget_locale` may legitimately wish to
    // "suppress" the locale; the documented way is to return null, but
    // accept '' too so a buggy filter cannot 404 the page on a missing
    // `assets/js/altcha-i18n/.js`.
    $locale = creationell_captcha_resolve_widget_locale();
    if ( '' === $locale ) {
        $locale = null;
    }
    if ( null !== $locale ) {
        $i18n_handle = 'creationell-captcha-altcha-i18n-' . $locale;
        if ( ! wp_script_is( $i18n_handle, 'registered' ) ) {
            wp_register_script(
                $i18n_handle,
                CREATIONELL_CAPTCHA_PLUGIN_URL . 'assets/js/altcha-i18n/' . $locale . '.js',
                [ 'creationell-captcha-altcha' ],
                CREATIONELL_CAPTCHA_VERSION,
                true
            );
        }
        wp_enqueue_script( $i18n_handle );
    }

    return $locale;
}

/**
 * Builds the ALTCHA widget markup as a plain string. Enqueues the widget
 * assets as a side effect (creationell_captcha_enqueue_widget_assets()).
 *
 * Safe to call from inside an `ob_start` callback because it does not use
 * output-buffering itself — unlike the legacy `creationell_captcha_get_widget_markup`
 * wrapper that this function now powers.
 *
 * Reads eight widget-customization settings (display, type, auto_trigger,
 * theme, hide_branding, primary_color, custom_css, strings_override) and
 * maps them to the corresponding v3 attributes. Boolean attributes are
 * emitted as empty-string values per HTML5 convention.
 */
function creationell_captcha_build_widget_markup(): string {
    if ( creationell_captcha_is_disabled() ) {
        return '';
    }

    $locale   = creationell_captcha_enqueue_widget_assets();
    $settings = creationell_captcha_get_settings();
    $theme    = (string) ( $settings['widget_theme'] ?? 'default' );

    // The <altcha-widget> custom element (npm `altcha` v3) only recognises a
    // fixed set of HTML attributes: auto, challenge, configuration, display,
    // language, name, theme, type, workers. Everything else (verifyUrl,
    // codeChallengeDisplay, floating*, hideFooter, hideLogo, strings, …) must
    // be passed via the `configuration` attribute as a JSON blob.
    //
    // Source: npm package `altcha@3.0.10`, dist/main/altcha.umd.cjs lines
    // 7344-7354 — the customElements.define() prop dictionary.
    //
    // `workers` is deliberately NOT set here: as an attribute it is a fixed
    // count that replaces the widget's CPU/memory heuristic. The Argon2id
    // memory budget caps it via $altcha.defaults instead — see
    // creationell_captcha_argon2id_worker_script().
    $attrs = [
        'challenge' => esc_url( rest_url( 'creationell-captcha/v1/challenge' ) ),
        'name'      => 'altcha',
        'display'   => (string) ( $settings['widget_display'] ?? 'standard' ),
        'type'      => (string) ( $settings['widget_type'] ?? 'checkbox' ),
    ];

    // Set language only when a matching locale bundle was actually enqueued
    // (creationell_captcha_enqueue_widget_assets()). The widget treats
    // `language` as an authoritative override of its own auto-detection.
    if ( null !== $locale ) {
        $attrs['language'] = $locale;
    }

    $auto = (string) ( $settings['widget_auto_trigger'] ?? 'none' );
    if ( 'none' !== $auto ) {
        $attrs['auto'] = $auto;
    }

    if ( 'default' !== $theme ) {
        $attrs['theme'] = $theme;
    }

    // All non-recognised props go into the configuration JSON blob.
    //
    // verifyUrl steers the widget into ALTCHA's server-side-verify mode
    // (POST to /code-verify after every solved PoW). Emit it only when the
    // code-challenge feature is actually on — otherwise the widget would
    // hit /code-verify for every plain PoW request and bypass the
    // client-only verify path the widget would normally take. /code-verify
    // does still handle the plain payload-only body shape (defense in
    // depth), but skipping the roundtrip in the common case is the clean
    // default.
    $config = [];
    if ( ! empty( $settings['code_challenge_enabled'] ) ) {
        $config['verifyUrl'] = rest_url( 'creationell-captcha/v1/code-verify' );
    }

    // Floating-Modus-Konfiguration: nur wenn display="floating" gewählt ist
    // und mindestens eine der drei Floating-Optionen vom Default abweicht.
    if ( 'floating' === ( $settings['widget_display'] ?? 'standard' ) ) {
        $anchor = trim( (string) ( $settings['widget_floating_anchor'] ?? '' ) );
        if ( '' !== $anchor ) {
            $config['floatingAnchor'] = $anchor;
        }
        $placement = (string) ( $settings['widget_floating_placement'] ?? 'auto' );
        if ( 'auto' !== $placement ) {
            $config['floatingPlacement'] = $placement;
        }
        $offset = (int) ( $settings['widget_floating_offset'] ?? 12 );
        if ( 12 !== $offset ) {
            $config['floatingOffset'] = $offset;
        }
    }

    // Code-Challenge-Display-Modus.
    $cc_display = (string) ( $settings['widget_code_challenge_display'] ?? 'standard' );
    if ( 'standard' !== $cc_display ) {
        $config['codeChallengeDisplay'] = $cc_display;
    }

    if ( ! empty( $settings['widget_hide_branding'] ) ) {
        $config['hideFooter'] = true;
        $config['hideLogo']   = true;
    }

    $strings_raw = trim( (string) ( $settings['widget_strings_override'] ?? '' ) );
    if ( '' !== $strings_raw ) {
        $parsed = json_decode( $strings_raw, true );
        if ( is_array( $parsed ) ) {
            $config['strings'] = $parsed;
        }
    }

    $config_json = wp_json_encode( $config );
    if ( is_string( $config_json ) ) {
        $attrs['configuration'] = $config_json;
    }

    $html = '<altcha-widget';
    foreach ( $attrs as $key => $value ) {
        $html .= ' ' . esc_attr( $key ) . '="' . esc_attr( $value ) . '"';
    }
    $html .= '></altcha-widget>';
    $html .= '<noscript><div class="creationell-captcha-noscript">'
        . esc_html__( 'Für die Sicherheitsabfrage muss JavaScript aktiviert sein.', 'creationell-captcha' )
        . '</div></noscript>';

    // Inline-<style> für Primary-Color und User-CSS, davor gestellt damit
    // das Widget die Styles vom ersten Render an kennt.
    $inline_css = '';
    $primary    = trim( (string) ( $settings['widget_primary_color'] ?? '' ) );
    if ( '' !== $primary ) {
        $inline_css .= ':root{--creationell-captcha-primary:' . esc_attr( $primary ) . ';}';
        // Akzentfarbe an die Variablen des Widgets v3 binden: Häkchen-Kästchen
        // und Schalter (--altcha-color-success), Fokusrahmen
        // (--altcha-checkbox-outline-color), Typ „native" (accent-color) sowie
        // Schaltflächen und Eingabefokus der Bild-Code-Abfrage
        // (--altcha-color-primary). NICHT --altcha-color-base — das ist in v3
        // der Hintergrund. Nur hier, nur bei gesetzter Farbe: Ein statisches
        // `var( --creationell-captcha-primary, … )` in widget.css kann nicht auf
        // den Theme-Wert zurückfallen (siehe dort).
        //
        // `:root altcha-widget[theme]` (Spezifität 0,2,1) schlägt die
        // Theme-Selektoren `altcha-widget[theme=…]` (0,1,1) unabhängig davon,
        // ob das Theme-Stylesheet vor oder — bei spät eingereihten Styles im
        // Footer — nach diesem Block gedruckt wird: Die gesetzte Farbe
        // überschreibt laut Hilfetext auch die des Themes. Ohne Theme genügt
        // `altcha-widget`; eigenes CSS folgt dahinter und gewinnt dort.
        //
        // `html:root`: Bei Code-Challenge-Anzeige „overlay" und „bottomsheet"
        // hängt das Widget das Bild-Code-Popover an <body>; dort erreicht es
        // keine Regel auf <altcha-widget>, es erbt von <html>. `html:root`
        // (0,1,1) schlägt ALTCHAs `:root{--altcha-color-primary:…}` (0,1,0)
        // auch dann, wenn altcha.css im Footer nach diesem Block steht. Im
        // Widget selbst gilt weiter die Regel auf <altcha-widget>.
        $inline_css .= 'html:root,altcha-widget,:root altcha-widget[theme]{'
            . '--altcha-color-primary:var(--creationell-captcha-primary);'
            . '--altcha-color-success:var(--creationell-captcha-primary);'
            . '--altcha-checkbox-outline-color:var(--creationell-captcha-primary);'
            . '--altcha-checkbox-native-accent-color:var(--creationell-captcha-primary);'
            . '}';
    }
    $user_css = trim( (string) ( $settings['widget_custom_css'] ?? '' ) );
    if ( '' !== $user_css ) {
        // AF-2: Härtung an der Ausgabestelle — der Wert in der Option ist nicht
        // garantiert durch den Sanitizer gelaufen (siehe
        // creationell_captcha_safe_inline_css()).
        $inline_css .= creationell_captcha_safe_inline_css( $user_css );
    }
    if ( '' !== $inline_css ) {
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $primary is hex-validated by sanitize_settings (case 'color'), $user_css passed through creationell_captcha_safe_inline_css() above.
        $html = '<style>' . $inline_css . '</style>' . $html;
    }

    return $html;
}

/**
 * Renders the ALTCHA widget markup and enqueues its assets.
 */
function creationell_captcha_render_widget(): void {
    echo creationell_captcha_build_widget_markup(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built from escaped parts in creationell_captcha_build_widget_markup().
}

/**
 * Verifies a raw base64 ALTCHA payload string.
 *
 * Shared by the POST-based request helper and the third-party form
 * integrations, which read the payload from their plugin's submission data.
 *
 * @param string $raw The raw `altcha` payload.
 */
function creationell_captcha_verify_payload( string $raw ): bool {
    if ( creationell_captcha_is_disabled() ) {
        return true;
    }

    if ( '' === $raw ) {
        return false;
    }

    // ALTCHA payloads are base64 — reject anything outside that alphabet early.
    if ( ! preg_match( '#^[A-Za-z0-9+/]+={0,2}$#', $raw ) ) {
        return false;
    }

    return creationell_captcha_engine()->verify( $raw );
}

/**
 * Reads and verifies the ALTCHA payload from the current POST request.
 *
 * The ALTCHA payload itself is the anti-bot token — no separate WordPress
 * nonce applies here.
 */
function creationell_captcha_verify_request(): bool {
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the payload is the token.
    $raw = isset( $_POST['altcha'] ) ? wp_unslash( $_POST['altcha'] ) : '';

    return creationell_captcha_verify_payload( is_string( $raw ) ? $raw : '' );
}

/**
 * Public template tag — renders the ALTCHA widget.
 *
 * For use in theme templates or custom-form markup; the call must sit inside
 * the <form> element so the hidden `altcha` field is submitted with the form.
 */
function creationell_captcha_widget(): void {
    creationell_captcha_render_widget();
}

/**
 * Returns the ALTCHA widget markup as a string.
 *
 * Used by the shortcode and by the third-party form integrations, which embed
 * the widget into another plugin's form markup. Implementation routes through
 * the underlying string builder rather than ob_start so the function is safe
 * to call from inside other output-buffer callbacks (e.g. Modul 12's
 * auto-inject buffer).
 *
 * @return string The widget markup.
 */
function creationell_captcha_get_widget_markup(): string {
    return creationell_captcha_build_widget_markup();
}

/**
 * Shortcode handler for [creationell_captcha].
 *
 * Place the shortcode inside a <form> element so the hidden `altcha` field is
 * submitted with the form.
 *
 * @return string The widget markup.
 */
function creationell_captcha_widget_shortcode(): string {
    return creationell_captcha_get_widget_markup();
}
add_shortcode( 'creationell_captcha', 'creationell_captcha_widget_shortcode' );
