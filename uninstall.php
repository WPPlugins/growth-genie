<?php
/**
 * Remove every site option, including encrypted credentials.
 *
 * @package GrowthGenie
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

if ( is_multisite() ) {
	$ggat_offset = 0;
	do {
		$ggat_sites = get_sites(
			array(
				'fields' => 'ids',
				'number' => 100,
				'offset' => $ggat_offset,
			)
		);
		foreach ( $ggat_sites as $ggat_blog_id ) {
			switch_to_blog( $ggat_blog_id );
			delete_option( 'ggat_secret' );
			delete_option( 'ggat_trusted_proxies' );
			delete_option( 'ggat_endpoint_addresses' );
			delete_option( 'ggat_endpoint_lookup' );
			wp_clear_scheduled_hook( 'ggat_refresh_endpoint' );
			wp_clear_scheduled_hook( 'ggat_lookup_endpoint' );
			restore_current_blog();
		}
		$ggat_count   = count( $ggat_sites );
		$ggat_offset += $ggat_count;
	} while ( 100 === $ggat_count );
} else {
	delete_option( 'ggat_secret' );
	delete_option( 'ggat_trusted_proxies' );
	delete_option( 'ggat_endpoint_addresses' );
	delete_option( 'ggat_endpoint_lookup' );
	wp_clear_scheduled_hook( 'ggat_refresh_endpoint' );
	wp_clear_scheduled_hook( 'ggat_lookup_endpoint' );
}
