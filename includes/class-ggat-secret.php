<?php
/**
 * Site-bound secret storage.
 *
 * @package GrowthGenie
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** No Settings API/REST registration, plaintext option, or autoload. */
final class GGAT_Secret {
	const OPTION = 'ggat_secret';

	/**
	 * Validate the complete A1b credential without modifying it.
	 *
	 * @param string $key Complete credential.
	 */
	public static function valid( $key ) {
		return is_string( $key ) && 1 === preg_match( '/^gg_ai_[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\.[a-f0-9]{32}_[A-Za-z0-9_-]{43}$/D', $key );
	}

	/** Salt rotation deliberately invalidates stored keys. */
	private static function encryption_key() {
		return hash( 'sha256', wp_salt( 'auth' ) . '|ggat-v1|' . get_current_blog_id(), true );
	}

	/**
	 * Encrypt with authenticated encryption before writing a non-autoloaded site option.
	 *
	 * @param string $key Complete credential.
	 */
	public static function save( $key ) {
		if ( ! self::valid( $key ) || ! function_exists( 'openssl_encrypt' ) ) {
			return false;
		}
		$iv         = random_bytes( 12 );
		$tag        = '';
		$ciphertext = openssl_encrypt( $key, 'aes-256-gcm', self::encryption_key(), OPENSSL_RAW_DATA, $iv, $tag, 'ggat-v1' );
		if ( false === $ciphertext ) {
			return false;
		}
		$sealed = bin2hex( $iv . $tag . $ciphertext );
		update_option( self::OPTION, $sealed, false );
		return get_option( self::OPTION ) === $sealed;
	}

	/** Decrypt only in server memory, never render this return value. */
	public static function load() {
		if ( ! function_exists( 'openssl_decrypt' ) ) {
			return null;
		}
		$sealed = get_option( self::OPTION, '' );
		// Hex is checked first: hex2bin() warns on anything else.
		$bytes = is_string( $sealed ) && 1 === preg_match( '/^(?:[a-f0-9]{2})+$/D', $sealed ) ? hex2bin( $sealed ) : false;
		if ( false === $bytes || strlen( $bytes ) < 29 ) {
			return null;
		}
		$key = openssl_decrypt( substr( $bytes, 28 ), 'aes-256-gcm', self::encryption_key(), OPENSSL_RAW_DATA, substr( $bytes, 0, 12 ), substr( $bytes, 12, 16 ), 'ggat-v1' );
		return self::valid( $key ) ? $key : null;
	}
}
