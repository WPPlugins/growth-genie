<?php
/**
 * Native WordPress administration.
 *
 * @package GrowthGenie
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Capability and nonce checks protect writes; saved secrets never enter HTML. */
final class GGAT_Admin {
	/** Register a per-site settings screen and authenticated form handler. */
	public static function boot() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_post_ggat_save', array( __CLASS__, 'save' ) );
		add_action( 'admin_post_ggat_refresh', array( __CLASS__, 'refresh_now' ) );
	}

	/** Use WordPress's existing controls and styling. */
	public static function menu() {
		add_options_page( __( 'Growth Genie', 'growth-genie' ), __( 'Growth Genie', 'growth-genie' ), 'manage_options', 'ggat', array( __CLASS__, 'render' ) );
	}

	/**
	 * Enforce capability before nonce verification or any secret access.
	 *
	 * @param string $action Nonce action.
	 */
	public static function authorize( $action = 'ggat_save' ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You need permission to manage this site.', 'growth-genie' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( $action );
	}

	/** Strictly validate all input before saving. Blank key preserves existing ciphertext. */
	public static function save() {
		self::authorize();
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- authorize() enforces capability and check_admin_referer before accessing POST.
		// A valid key has no tags, whitespace or percent octets, so sanitizing never changes one; GGAT_Secret::valid() then checks the exact format.
		$key = isset( $_POST['ggat_key'] ) && is_string( $_POST['ggat_key'] ) ? sanitize_text_field( wp_unslash( $_POST['ggat_key'] ) ) : '';
		$raw = isset( $_POST['ggat_proxies'] ) && is_string( $_POST['ggat_proxies'] ) ? sanitize_textarea_field( wp_unslash( $_POST['ggat_proxies'] ) ) : '';
		$net = preg_split( '/[\s,]+/', trim( $raw ), -1, PREG_SPLIT_NO_EMPTY );
		$ok  = count( $net ) <= 32;
		foreach ( $net as $cidr ) {
			$ok = $ok && GGAT_Metadata::cidr( $cidr );
		}
		$ok     = $ok && ( '' === $key || GGAT_Secret::valid( $key ) );
		$queued = false;
		if ( $ok ) {
			if ( isset( $_POST['ggat_remove'] ) ) {
				delete_option( GGAT_Secret::OPTION );
			} elseif ( '' !== $key ) {
				$ok = GGAT_Secret::save( $key );
			}
			if ( $ok ) {
				update_option( GGAT_Plugin::PROXIES, array_values( $net ), false );
				if ( isset( $_POST['ggat_remove'] ) ) {
					GGAT_DNS::clear( true );
				} else {
					$queued = GGAT_DNS::request_refresh();
				}
			}
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		wp_safe_redirect( admin_url( 'options-general.php?page=ggat&saved=' . ( $ok ? 'yes' : 'no' ) . ( $queued ? '&ggat_lookup=1' : '' ) ) );
		exit;
	}

	/**
	 * Queue a lookup and return at once. No spawn_cron(): its loopback resolves the
	 * site's own hostname, and cURL waits for that resolver even past its timeout.
	 */
	public static function refresh_now() {
		self::authorize( 'ggat_refresh' );
		$queued = GGAT_DNS::request_refresh();
		wp_safe_redirect( admin_url( 'options-general.php?page=ggat' . ( $queued ? '&ggat_lookup=1' : '' ) ) );
		exit;
	}

	/** Proxy disclosure from the same decision delivery uses. */
	private static function proxy_line() {
		$url = GGAT_Plugin::endpoint();
		if ( null === $url ) {
			return '';
		}
		$proxy = new WP_HTTP_Proxy();
		if ( ! $proxy->is_enabled() ) {
			return __( 'No WordPress HTTP proxy is configured. If WP_PROXY_HOST and WP_PROXY_PORT are set, delivery is skipped unless WordPress bypasses the proxy for the endpoint host, for example through WP_PROXY_BYPASS_HOSTS. Proxy environment variables are ignored.', 'growth-genie' );
		}
		if ( GGAT_Plugin::proxied( $url ) ) {
			return __( 'Delivery skipped: WordPress would send the endpoint through its configured HTTP proxy (WP_PROXY_HOST), and a proxy resolves the endpoint itself. Add the endpoint host to WP_PROXY_BYPASS_HOSTS to deliver directly.', 'growth-genie' );
		}
		return __( 'A WordPress HTTP proxy is configured, but WordPress bypasses it for the endpoint host (WP_PROXY_BYPASS_HOSTS, localhost, this site\'s own host or the pre_http_send_through_proxy filter). Delivery connects directly to the cached addresses.', 'growth-genie' );
	}

	/** Render only presence, never a key, suffix, ciphertext or submitted form value. */
	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$mode    = GGAT_Plugin::delivery_mode();
		$has_key = null !== GGAT_Secret::load();
		$proxies = get_option( GGAT_Plugin::PROXIES, array() );
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Growth Genie: AI traffic', 'growth-genie' ); ?></h1>
			<p><?php esc_html_e( 'Partial coverage: CDN and page-cache hits and static files served before WordPress are invisible. Only requests that execute WordPress can be reported.', 'growth-genie' ); ?></p>
			<p><?php esc_html_e( 'Delivery is best effort: one attempt, no retries, no saved events. Only AI bot requests and AI-referred visits attempt delivery. Ordinary noncandidate visits do no network work.', 'growth-genie' ); ?></p>
			<p>
			<?php
			if ( 'fpm' === $mode ) {
				esc_html_e( 'Detected runtime: PHP-FPM bounded attempt (up to about 100 ms on AI requests).', 'growth-genie' );
			} elseif ( 'lsapi' === $mode ) {
				esc_html_e( 'Detected runtime: LiteSpeed bounded attempt (up to about 100 ms on AI requests).', 'growth-genie' );
			} elseif ( 'apache' === $mode ) {
				esc_html_e( 'Detected runtime: Apache bounded attempt (up to about 100 ms on AI requests).', 'growth-genie' );
			} else {
				esc_html_e( 'Reporting unavailable: this installation sends no events. Delivery requires a supported runtime and cURL 7.59 or newer with address pinning.', 'growth-genie' );
			}
			?>
			</p>
			<?php if ( ! $has_key ) : ?>
				<p><?php esc_html_e( 'Nothing is looked up or sent to Growth Genie until you save a key.', 'growth-genie' ); ?></p>
			<?php endif; ?>
			<?php foreach ( array_filter( array_merge( $has_key ? GGAT_DNS::lines() : array(), array( self::proxy_line() ) ) ) as $line ) : ?>
				<p><?php echo esc_html( $line ); ?></p>
			<?php endforeach; ?>
			<?php
			$url    = GGAT_Plugin::endpoint();
			$status = null === $url || ! $has_key ? null : GGAT_DNS::lookup_state( $url );
			if ( isset( $_GET['ggat_lookup'] ) && null !== $status && 'pending' === $status['state'] ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only decides whether to run already-queued cron work.
				// The browser is the runner: it reaches this site without server-side DNS.
				wp_print_inline_script_tag( 'fetch(' . wp_json_encode( site_url( 'wp-cron.php', 'admin' ) ) . ',{mode:"no-cors",credentials:"omit",cache:"no-store",keepalive:true}).catch(function(){});' );
				$lock = (float) get_transient( 'doing_cron' );
				?>
				<p><?php esc_html_e( 'Lookup queued. Your browser has asked WordPress cron (wp-cron.php) to run it. Reload this page to see the result.', 'growth-genie' ); ?></p>
				<?php if ( $lock + WP_CRON_LOCK_TIMEOUT > microtime( true ) ) : // The same lock test wp-cron.php applies to a direct request. ?>
					<?php /* translators: %s: UTC time when WordPress's cron lock expires. */ ?>
					<p><?php echo esc_html( sprintf( __( 'WordPress cron started less than a minute ago and holds its lock until %s UTC, so wp-cron.php may skip this request. If the lookup is still pending after that, use Refresh now again or an external cron runner.', 'growth-genie' ), gmdate( 'H:i:s', (int) ( $lock + WP_CRON_LOCK_TIMEOUT ) ) ) ); ?></p>
				<?php endif; ?>
			<?php endif; ?>
			<?php if ( $has_key ) : ?>
				<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
					<input type="hidden" name="action" value="ggat_refresh">
					<?php wp_nonce_field( 'ggat_refresh' ); ?>
					<?php submit_button( __( 'Refresh now', 'growth-genie' ), 'secondary' ); ?>
				</form>
			<?php endif; ?>
			<p><?php esc_html_e( 'Tested: WordPress 6.8.3 and 7.2.0; PHP 7.4 and 8.3 on Apache; PHP 8.3 on FPM; PHP 8.2 on OpenLiteSpeed/LSAPI. See the plugin readme for coverage and latency checks.', 'growth-genie' ); ?></p>
			<p><?php esc_html_e( 'Create the key in Growth Genie: open AI traffic, choose Connect your site, then WordPress, for this site\'s exact hostname. A Manual setup key for this site also works; a Vercel key does not. Multisite needs a separate key for every site.', 'growth-genie' ); ?></p>
			<p><?php echo $has_key ? esc_html__( 'A key is stored for this site.', 'growth-genie' ) : esc_html__( 'No readable key is stored. Enter a key to configure delivery.', 'growth-genie' ); ?></p>
			<?php $saved = isset( $_GET['saved'] ) && is_string( $_GET['saved'] ) ? sanitize_key( wp_unslash( $_GET['saved'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Fixed feedback text only. ?>
			<?php if ( 'yes' === $saved ) : ?>
				<p><?php esc_html_e( 'Settings saved.', 'growth-genie' ); ?></p>
			<?php elseif ( 'no' === $saved ) : ?>
				<p><?php esc_html_e( 'Nothing was saved. Paste the complete key from Growth Genie (it starts with gg_ai_), list at most 32 trusted proxy addresses or CIDR ranges, and make sure PHP has the OpenSSL extension.', 'growth-genie' ); ?></p>
			<?php endif; ?>
			<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post" autocomplete="off">
				<input type="hidden" name="action" value="ggat_save">
				<?php wp_nonce_field( 'ggat_save' ); ?>
				<p><label for="ggat_key"><?php esc_html_e( 'New ingest key (leave blank to keep the current key)', 'growth-genie' ); ?></label></p>
				<input id="ggat_key" name="ggat_key" type="password" value="" class="regular-text" autocomplete="new-password">
				<p><label><input type="checkbox" name="ggat_remove" value="1"> <?php esc_html_e( 'Remove the stored key', 'growth-genie' ); ?></label></p>
				<p><label for="ggat_proxies"><?php esc_html_e( 'Trusted proxy CIDRs (one per line; leave empty unless your proxy overwrites forwarded headers)', 'growth-genie' ); ?></label></p>
				<textarea id="ggat_proxies" name="ggat_proxies" rows="5" class="large-text"><?php echo esc_textarea( is_array( $proxies ) ? implode( "\n", $proxies ) : '' ); ?></textarea>
				<p><?php esc_html_e( 'Untrusted X-Forwarded-For is ignored. Trusted chains are checked from right to left. Country remains unknown; public country headers are not trusted.', 'growth-genie' ); ?></p>
				<?php submit_button( __( 'Save settings', 'growth-genie' ) ); ?>
			</form>
		</div>
		<?php
	}
}
